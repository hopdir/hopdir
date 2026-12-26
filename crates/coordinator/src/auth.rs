//! Sign-in methods for the web pages (README §5.6, §5.7): built-in
//! passwords (Argon2id), OpenID Connect (Google and self-hosted providers),
//! GitHub OAuth, Sign in with Apple, and e-mail sign-in links.
//!
//! OAuth flows use the authorization-code grant with PKCE (S256), a random
//! `state` kept in memory for 10 minutes, and, for OpenID Connect, a nonce
//! checked in the signed ID token. Only verified e-mail addresses are used.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use argon2::{Argon2, PasswordHash, PasswordHasher as _, PasswordVerifier as _};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, jwk::JwkSet};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::{
    config::{AppleConfig, ConfigError, EmailConfig, OAuthApp, OidcProvider},
    secret,
};

/// A sign-in that failed.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// Network or provider failure.
    #[error("sign-in provider: {0}")]
    Provider(String),
    /// The answer did not check out.
    #[error("sign-in refused: {0}")]
    Refused(String),
    /// Misconfiguration.
    #[error(transparent)]
    Config(#[from] ConfigError),
}

impl From<reqwest::Error> for AuthError {
    fn from(e: reqwest::Error) -> Self {
        Self::Provider(e.to_string())
    }
}

// ---- passwords --------------------------------------------------------------

/// Hashes a password with Argon2id (default parameters), as a PHC string.
pub fn hash_password(password: &str) -> Result<String, AuthError> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| AuthError::Provider(e.to_string()))
}

/// Checks a password against a PHC string.
pub fn verify_password(password: &str, phc: &str) -> bool {
    PasswordHash::new(phc).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    })
}

/// A hash to verify against when the account does not exist, so the answer
/// takes as long either way.
pub fn dummy_hash() -> &'static str {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DUMMY.get_or_init(|| hash_password("not a password").unwrap_or_default())
}

// ---- HTTP client ------------------------------------------------------------

/// The HTTPS client for providers: rustls with ring and the Mozilla roots.
pub fn http_client() -> reqwest::Client {
    client(false)
}

/// The same for a service that speaks only HTTP/2.
pub(crate) fn http2_client() -> reqwest::Client {
    client(true)
}

fn client(http2: bool) -> reqwest::Client {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let tls = rustls::ClientConfig::builder_with_provider(crate::tls_provider())
        .with_safe_default_protocol_versions()
        .map(|b| b.with_root_certificates(roots).with_no_client_auth());
    let mut b = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(concat!("hopdir-server/", env!("CARGO_PKG_VERSION")));
    if http2 {
        b = b.http2_prior_knowledge();
    }
    if let Ok(mut tls) = tls {
        if http2 {
            tls.alpn_protocols = vec![b"h2".to_vec()];
        }
        b = b.tls_backend_preconfigured(tls);
    }
    b.build().unwrap_or_default()
}

// ---- OAuth state ------------------------------------------------------------

/// What we remember between sending the browser to a provider and its return.
#[derive(Clone, Debug)]
pub struct Pending {
    /// Provider id.
    pub provider: String,
    /// PKCE verifier.
    pub verifier: String,
    /// OpenID Connect nonce.
    pub nonce: String,
    /// Page to go back to (a local path).
    pub return_to: String,
    /// The account to delete when the user comes back (ADR 0096), instead of
    /// signing in.
    pub delete: Option<String>,
    created: Instant,
}

/// In-memory OAuth states.
#[derive(Clone, Debug, Default)]
pub struct States(Arc<Mutex<HashMap<String, Pending>>>);

const STATE_TTL: Duration = Duration::from_secs(600);

impl States {
    /// Starts a flow: returns `(state, pending)`.
    pub fn begin(&self, provider: &str, return_to: &str) -> (String, Pending) {
        self.start(provider, return_to, None)
    }

    /// Starts a flow that ends with deleting `account_id` (ADR 0096).
    pub fn begin_delete(&self, provider: &str, account_id: &str) -> (String, Pending) {
        self.start(provider, "/", Some(account_id.to_owned()))
    }

    fn start(&self, provider: &str, return_to: &str, delete: Option<String>) -> (String, Pending) {
        let p = Pending {
            provider: provider.to_owned(),
            verifier: secret::token(""),
            nonce: secret::token(""),
            return_to: return_to.to_owned(),
            delete,
            created: Instant::now(),
        };
        let state = secret::token("");
        let mut m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        m.retain(|_, v| v.created.elapsed() < STATE_TTL);
        m.insert(state.clone(), p.clone());
        (state, p)
    }

    /// Ends a flow; `None` if unknown, used or expired.
    pub fn take(&self, state: &str) -> Option<Pending> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(state)
            .filter(|p| p.created.elapsed() < STATE_TTL)
    }
}

fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Who signed in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// Provider id (`github`, `apple`, an OIDC id).
    pub provider: String,
    /// Stable user id at the provider.
    pub subject: String,
    /// Verified e-mail address.
    pub email: String,
}

/// What a provider let us do for a user, to be handed back with
/// [`Oidc::revoke`]. Never stored (ADR 0096).
pub struct Grant {
    /// Stable user id at the provider.
    pub subject: String,
    client_id: String,
    token: String,
    /// `refresh_token` or `access_token`.
    kind: &'static str,
}

impl std::fmt::Debug for Grant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Grant")
            .field("client_id", &self.client_id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

// ---- OpenID Connect ---------------------------------------------------------

#[derive(Clone, Debug, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    revocation_endpoint: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IdClaims {
    sub: String,
    #[serde(default)]
    email: Option<String>,
    /// Bool, or the string "true" (Apple).
    #[serde(default)]
    email_verified: Option<serde_json::Value>,
    #[serde(default)]
    nonce: Option<String>,
}

/// An OpenID Connect provider (also used for Apple).
#[derive(Clone, Debug)]
pub struct Oidc {
    /// Id in URLs.
    pub id: String,
    /// Button text.
    pub label: String,
    issuer: String,
    client_id: String,
    secret: ClientSecret,
    /// Apple wants the answer posted back (`response_mode=form_post`).
    form_post: bool,
    /// Audiences accepted for tokens that apps got natively (Apple).
    app_ids: Vec<String>,
    discovery: Arc<tokio::sync::OnceCell<Discovery>>,
}

#[derive(Clone, Debug)]
enum ClientSecret {
    Fixed(String),
    Apple {
        team_id: String,
        key_id: String,
        key_pem: Vec<u8>,
    },
}

impl Oidc {
    /// A configured OIDC provider.
    pub fn new(p: &OidcProvider) -> Result<Self, AuthError> {
        Ok(Self {
            id: p.id.clone(),
            label: p.label.clone(),
            issuer: p.issuer.trim_end_matches('/').to_owned(),
            client_id: p.client_id.clone(),
            secret: ClientSecret::Fixed(p.client_secret.value()?),
            form_post: false,
            app_ids: Vec::new(),
            discovery: Arc::default(),
        })
    }

    /// Sign in with Apple.
    pub fn apple(c: &AppleConfig) -> Result<Self, AuthError> {
        let key_pem = std::fs::read(&c.private_key_file)
            .map_err(|e| AuthError::Config(ConfigError::Read(c.private_key_file.clone(), e)))?;
        EncodingKey::from_ec_pem(&key_pem)
            .map_err(|e| AuthError::Provider(format!("Apple key: {e}")))?;
        Ok(Self {
            id: "apple".into(),
            label: "Apple".into(),
            issuer: "https://appleid.apple.com".into(),
            client_id: c.client_id.clone(),
            secret: ClientSecret::Apple {
                team_id: c.team_id.clone(),
                key_id: c.key_id.clone(),
                key_pem,
            },
            form_post: true,
            app_ids: c.app_ids.clone(),
            discovery: Arc::default(),
        })
    }

    /// Points at another issuer (tests).
    pub(crate) fn set_issuer(&mut self, issuer: &str) {
        issuer.trim_end_matches('/').clone_into(&mut self.issuer);
        self.discovery = Arc::default();
    }

    async fn discovery(&self, http: &reqwest::Client) -> Result<&Discovery, AuthError> {
        self.discovery
            .get_or_try_init(|| async {
                let url = format!("{}/.well-known/openid-configuration", self.issuer);
                let d: Discovery = http
                    .get(&url)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                if d.issuer.trim_end_matches('/') != self.issuer {
                    return Err(AuthError::Refused(format!(
                        "issuer mismatch: configured {}, provider says {}",
                        self.issuer, d.issuer
                    )));
                }
                Ok(d)
            })
            .await
    }

    /// The secret for `client_id`: one of the app ids, or the web pages' own.
    fn client_secret(&self, client_id: &str) -> Result<String, AuthError> {
        match &self.secret {
            ClientSecret::Fixed(s) => Ok(s.clone()),
            ClientSecret::Apple {
                team_id,
                key_id,
                key_pem,
            } => {
                #[derive(serde::Serialize)]
                struct C<'a> {
                    iss: &'a str,
                    iat: i64,
                    exp: i64,
                    aud: &'a str,
                    sub: &'a str,
                }
                let now = crate::now();
                let mut h = Header::new(Algorithm::ES256);
                h.kid = Some(key_id.clone());
                let key = EncodingKey::from_ec_pem(key_pem)
                    .map_err(|e| AuthError::Provider(e.to_string()))?;
                jsonwebtoken::encode(
                    &h,
                    &C {
                        iss: team_id,
                        iat: now,
                        exp: now + 300,
                        aud: "https://appleid.apple.com",
                        sub: client_id,
                    },
                    &key,
                )
                .map_err(|e| AuthError::Provider(e.to_string()))
            }
        }
    }

    /// Where to send the browser.
    pub async fn authorize_url(
        &self,
        http: &reqwest::Client,
        redirect_uri: &str,
        state: &str,
        p: &Pending,
    ) -> Result<String, AuthError> {
        let d = self.discovery(http).await?;
        let mut url = url::Url::parse(&d.authorization_endpoint)
            .map_err(|e| AuthError::Provider(e.to_string()))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", &self.client_id)
                .append_pair("redirect_uri", redirect_uri)
                .append_pair("scope", "openid email")
                .append_pair("state", state)
                .append_pair("nonce", &p.nonce)
                .append_pair("code_challenge", &pkce_challenge(&p.verifier))
                .append_pair("code_challenge_method", "S256");
            if self.form_post {
                q.append_pair("response_mode", "form_post");
            }
        }
        Ok(url.into())
    }

    /// Exchanges the code and checks the ID token.
    pub async fn finish(
        &self,
        http: &reqwest::Client,
        redirect_uri: &str,
        code: &str,
        p: &Pending,
    ) -> Result<Identity, AuthError> {
        let (id_token, _) = self
            .exchange(
                http,
                &self.client_id,
                code,
                &[
                    ("redirect_uri", redirect_uri),
                    ("code_verifier", &p.verifier),
                ],
            )
            .await?;
        self.check_id_token(
            http,
            &id_token,
            std::slice::from_ref(&self.client_id),
            &p.nonce,
        )
        .await
    }

    /// Exchanges an authorization code for an ID token and, if the provider
    /// gives one, a token to revoke later: `(token, kind)`.
    async fn exchange(
        &self,
        http: &reqwest::Client,
        client_id: &str,
        code: &str,
        more: &[(&str, &str)],
    ) -> Result<(String, Option<(String, &'static str)>), AuthError> {
        let d = self.discovery(http).await?;
        let secret = self.client_secret(client_id)?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", client_id),
            ("client_secret", &secret),
        ];
        form.extend_from_slice(more);
        let t: TokenResponse = http
            .post(&d.token_endpoint)
            .form(&form)
            .send()
            .await?
            .json()
            .await?;
        let id_token = t
            .id_token
            .ok_or_else(|| AuthError::Refused(t.error.unwrap_or_else(|| "no ID token".into())))?;
        let token = t
            .refresh_token
            .map(|t| (t, "refresh_token"))
            .or(t.access_token.map(|t| (t, "access_token")));
        Ok((id_token, token))
    }

    /// Exchanges the code of a flow that ends with deleting an account
    /// (ADR 0096): who came back, and what to revoke.
    pub async fn finish_grant(
        &self,
        http: &reqwest::Client,
        redirect_uri: &str,
        code: &str,
        p: &Pending,
    ) -> Result<Grant, AuthError> {
        let more = [
            ("redirect_uri", redirect_uri),
            ("code_verifier", &p.verifier),
        ];
        self.grant(http, &self.client_id, code, &more, Some(&p.nonce))
            .await
    }

    /// Exchanges an authorization code that an app got from Apple's own
    /// sheet (ADR 0096). Such a code has no redirect URI and belongs to one
    /// of the configured app ids.
    pub async fn app_grant(&self, http: &reqwest::Client, code: &str) -> Result<Grant, AuthError> {
        let mut failed = AuthError::Refused("this server accepts no app tokens".into());
        for id in &self.app_ids {
            match self.grant(http, id, code, &[], None).await {
                Ok(g) => return Ok(g),
                Err(e) => failed = e,
            }
        }
        Err(failed)
    }

    async fn grant(
        &self,
        http: &reqwest::Client,
        client_id: &str,
        code: &str,
        more: &[(&str, &str)],
        nonce: Option<&str>,
    ) -> Result<Grant, AuthError> {
        let (id_token, token) = self.exchange(http, client_id, code, more).await?;
        let claims = self
            .check_claims(http, &id_token, &[client_id.to_owned()], nonce)
            .await?;
        let (token, kind) =
            token.ok_or_else(|| AuthError::Refused("the provider gave no token".into()))?;
        Ok(Grant {
            subject: claims.sub,
            client_id: client_id.to_owned(),
            token,
            kind,
        })
    }

    /// Ends the access the user gave (RFC 7009, Apple's `/auth/revoke`).
    pub async fn revoke(&self, http: &reqwest::Client, g: &Grant) -> Result<(), AuthError> {
        let d = self.discovery(http).await?;
        let url = d
            .revocation_endpoint
            .clone()
            .unwrap_or_else(|| format!("{}/auth/revoke", self.issuer));
        let secret = self.client_secret(&g.client_id)?;
        http.post(url)
            .form(&[
                ("client_id", g.client_id.as_str()),
                ("client_secret", &secret),
                ("token", &g.token),
                ("token_type_hint", g.kind),
            ])
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// Checks an identity token that an app got from the provider itself
    /// (Sign in with Apple on iPhone, ADR 0064): its audience must be one
    /// of the configured app ids and its nonce `nonce`.
    pub async fn app_token(
        &self,
        http: &reqwest::Client,
        id_token: &str,
        nonce: &str,
    ) -> Result<Identity, AuthError> {
        if self.app_ids.is_empty() {
            return Err(AuthError::Refused(
                "this server accepts no app tokens".into(),
            ));
        }
        self.check_id_token(http, id_token, &self.app_ids, nonce)
            .await
    }

    /// Checks an ID token's signature, issuer, audience, expiry and nonce,
    /// and that it carries a verified e-mail address.
    async fn check_id_token(
        &self,
        http: &reqwest::Client,
        id_token: &str,
        audiences: &[String],
        nonce: &str,
    ) -> Result<Identity, AuthError> {
        let claims = self
            .check_claims(http, id_token, audiences, Some(nonce))
            .await?;
        let verified = match &claims.email_verified {
            Some(serde_json::Value::Bool(b)) => *b,
            Some(serde_json::Value::String(s)) => s == "true",
            _ => false,
        };
        match claims.email {
            Some(email) if verified => Ok(Identity {
                provider: self.id.clone(),
                subject: claims.sub,
                email,
            }),
            _ => Err(AuthError::Refused(
                "the provider gave no verified e-mail address".into(),
            )),
        }
    }

    /// Checks an ID token's signature, issuer, audience, expiry and, if
    /// given, nonce.
    async fn check_claims(
        &self,
        http: &reqwest::Client,
        id_token: &str,
        audiences: &[String],
        nonce: Option<&str>,
    ) -> Result<IdClaims, AuthError> {
        let d = self.discovery(http).await?;
        let header =
            jsonwebtoken::decode_header(id_token).map_err(|e| AuthError::Refused(e.to_string()))?;
        let jwks: JwkSet = http
            .get(&d.jwks_uri)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let jwk = match &header.kid {
            Some(kid) => jwks.find(kid),
            None => jwks.keys.first(),
        }
        .ok_or_else(|| AuthError::Refused("unknown signing key".into()))?;
        let key = DecodingKey::from_jwk(jwk).map_err(|e| AuthError::Refused(e.to_string()))?;
        if !matches!(
            header.alg,
            Algorithm::RS256 | Algorithm::ES256 | Algorithm::EdDSA
        ) {
            return Err(AuthError::Refused(format!(
                "unexpected algorithm {:?}",
                header.alg
            )));
        }
        let mut v = Validation::new(header.alg);
        v.set_audience(audiences);
        v.set_issuer(&[&d.issuer]);
        v.leeway = 60;
        let claims = jsonwebtoken::decode::<IdClaims>(id_token, &key, &v)
            .map_err(|e| AuthError::Refused(format!("ID token: {e}")))?
            .claims;
        if let Some(want) = nonce
            && claims
                .nonce
                .as_deref()
                .is_none_or(|n| !secret::equal(n, want))
        {
            return Err(AuthError::Refused("nonce mismatch".into()));
        }
        Ok(claims)
    }
}

// ---- GitHub -----------------------------------------------------------------

/// GitHub OAuth (not OpenID Connect).
#[derive(Clone, Debug)]
pub struct GitHub {
    client_id: String,
    client_secret: String,
    /// `https://github.com`, or a test server.
    pub web: String,
    /// `https://api.github.com`, or a test server.
    pub api: String,
}

impl GitHub {
    /// From the configuration.
    pub fn new(app: &OAuthApp) -> Result<Self, AuthError> {
        Ok(Self {
            client_id: app.client_id.clone(),
            client_secret: app.client_secret.value()?,
            web: "https://github.com".into(),
            api: "https://api.github.com".into(),
        })
    }

    /// Where to send the browser.
    pub fn authorize_url(&self, redirect_uri: &str, state: &str, p: &Pending) -> String {
        let mut url = url::Url::parse(&format!("{}/login/oauth/authorize", self.web))
            .unwrap_or_else(|_| {
                url::Url::parse("https://github.com/login/oauth/authorize").expect("static URL")
            });
        url.query_pairs_mut()
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", "user:email")
            .append_pair("state", state)
            .append_pair("code_challenge", &pkce_challenge(&p.verifier))
            .append_pair("code_challenge_method", "S256");
        url.into()
    }

    /// Exchanges the code; reads the user id and primary verified e-mail.
    pub async fn finish(
        &self,
        http: &reqwest::Client,
        redirect_uri: &str,
        code: &str,
        p: &Pending,
    ) -> Result<Identity, AuthError> {
        #[derive(Deserialize)]
        struct User {
            id: u64,
        }
        #[derive(Deserialize)]
        struct Email {
            email: String,
            primary: bool,
            verified: bool,
        }
        let t: TokenResponse = http
            .post(format!("{}/login/oauth/access_token", self.web))
            .header("accept", "application/json")
            .form(&[
                ("client_id", self.client_id.as_str()),
                ("client_secret", &self.client_secret),
                ("code", code),
                ("redirect_uri", redirect_uri),
                ("code_verifier", &p.verifier),
            ])
            .send()
            .await?
            .json()
            .await?;
        let token = t.access_token.ok_or_else(|| {
            AuthError::Refused(t.error.unwrap_or_else(|| "no access token".into()))
        })?;
        let get = |path: &str| {
            http.get(format!("{}{path}", self.api))
                .bearer_auth(&token)
                .header("accept", "application/vnd.github+json")
        };
        let user: User = get("/user")
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let emails: Vec<Email> = get("/user/emails")
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let email = emails
            .into_iter()
            .find(|e| e.primary && e.verified)
            .ok_or_else(|| AuthError::Refused("no verified primary e-mail on GitHub".into()))?;
        Ok(Identity {
            provider: "github".into(),
            subject: user.id.to_string(),
            email: email.email,
        })
    }
}

// ---- e-mail links -----------------------------------------------------------

/// Sends sign-in links.
#[derive(Clone)]
pub struct Mailer {
    transport: lettre::AsyncSmtpTransport<lettre::Tokio1Executor>,
    from: lettre::message::Mailbox,
}

impl std::fmt::Debug for Mailer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mailer").field("from", &self.from).finish()
    }
}

impl Mailer {
    /// From the configuration.
    pub fn new(c: &EmailConfig) -> Result<Self, AuthError> {
        let transport =
            lettre::AsyncSmtpTransport::<lettre::Tokio1Executor>::from_url(&c.smtp_url.value()?)
                .map_err(|e| AuthError::Provider(format!("smtp_url: {e}")))?
                .build();
        let from = c
            .from
            .parse()
            .map_err(|e| AuthError::Provider(format!("from: {e}")))?;
        Ok(Self { transport, from })
    }

    /// Sends a sign-in link.
    pub async fn send_link(&self, to: &str, link: &str) -> Result<(), AuthError> {
        use lettre::AsyncTransport as _;
        let to = to
            .parse()
            .map_err(|_| AuthError::Refused("invalid e-mail address".into()))?;
        let msg = lettre::Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject("Sign in to Hopdir")
            .body(format!(
                "Open this link to sign in to Hopdir. It works once, for 15 minutes.\n\n{link}\n\n\
                 If you did not ask for it, ignore this e-mail.\n"
            ))
            .map_err(|e| AuthError::Provider(e.to_string()))?;
        self.transport
            .send(msg)
            .await
            .map(|_| ())
            .map_err(|e| AuthError::Provider(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords() {
        let h = hash_password("correct horse").unwrap_or_default();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("correct horse", &h));
        assert!(!verify_password("wrong", &h));
        assert!(!verify_password("x", "not a hash"));
        assert!(!verify_password("x", dummy_hash()));
    }

    #[test]
    fn pkce_matches_rfc_7636_example() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn states_work_once() {
        let s = States::default();
        let (state, p) = s.begin("github", "/activate");
        assert_eq!(s.take(&state).map(|x| x.verifier), Some(p.verifier));
        assert!(s.take(&state).is_none());
    }
}
