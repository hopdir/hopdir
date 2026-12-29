//! The browser side: sign-in, approving a device by its code (`/activate`),
//! and the account's device list with revoke buttons. Plain HTML forms
//! that work without JavaScript; only the approval page has a script
//! (`web.js`), for its "Close this tab". Sessions are a random cookie (stored hashed);
//! forms carry a token derived from it against cross-site requests.

use std::{collections::HashMap, fmt::Write as _};

use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use hopdir_proto::coord::PlanState;
use serde::Deserialize;

use crate::{
    App, api, now, secret,
    store::{Account, StoreError},
};

const COOKIE: &str = "hopdir_session";
const SESSION_TTL_S: i64 = 30 * 24 * 3600;
const LINK_TTL_S: i64 = 15 * 60;
/// Makes the browser forget its session.
const NO_COOKIE: &str = "hopdir_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0";
/// Wrong codes allowed per account per hour.
const CODE_ATTEMPTS_PER_HOUR: u32 = 20;

/// A page or a redirect, or an error page.
pub type Page = Result<Response, Response>;

/// An email address on a page: escaped, and between the comments that tell
/// Cloudflare's Email Address Obfuscation to leave it alone, which would
/// otherwise show "[email protected]" in its place.
fn email(s: &str) -> String {
    format!("<!--email_off-->{}<!--/email_off-->", esc(s))
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// The pages' styles, after hopdir.com's.
const CSS: &str = include_str!("web.css");

/// The icons a browser asks for, the same files as on hopdir.com.
const FAVICON_ICO: &[u8] = include_bytes!("icons/favicon.ico");
const FAVICON_SVG: &[u8] = include_bytes!("icons/favicon.svg");
const TOUCH_ICON: &[u8] = include_bytes!("icons/apple-touch-icon.png");

/// The logo, as on hopdir.com.
const LOGO: &str = "<svg viewBox='0 0 32 32' aria-hidden=true>\
    <defs><linearGradient id=g x1=0 y1=0 x2=1 y2=0><stop offset=0 stop-color='#7c5cff'/>\
    <stop offset=1 stop-color='#22d3ee'/></linearGradient></defs>\
    <path d='M2 6a2 2 0 0 1 2-2h3.5l1.8 1.8H13a2 2 0 0 1 2 2V14a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2z' fill='#7c5cff'/>\
    <path d='M17 6a2 2 0 0 1 2-2h3.5l1.8 1.8H28a2 2 0 0 1 2 2V14a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2z' fill='#22d3ee'/>\
    <path d='M8.5 18.5C9.5 27 22.5 27 23.3 20.4' fill=none stroke='url(#g)' stroke-width=2.4 stroke-linecap=round />\
    <path d='M20.4 20.4L26.4 21L23.8 16.9Z' fill='#22d3ee' stroke='#22d3ee' stroke-width=.8 stroke-linejoin=round /></svg>";

/// Apple's logo, as its sign-in button guidelines show it and as the apps draw
/// it on their Apple button (ADR 0064).
const APPLE_LOGO: &str = "<svg viewBox='0 0 170 170' aria-hidden=true>\
    <path fill='currentColor' d='M150.37 130.25c-2.45 5.66-5.35 10.87-8.71 15.66-4.58 6.53-8.33 11.05-11.22 13.56-4.48 4.12-9.28 6.23-14.42 6.35-3.69 0-8.14-1.05-13.32-3.18-5.2-2.12-9.97-3.17-14.34-3.17-4.58 0-9.49 1.05-14.75 3.17-5.27 2.13-9.51 3.24-12.76 3.35-4.93.21-9.84-1.96-14.75-6.52-3.13-2.73-7.05-7.41-11.74-14.04-5.03-7.08-9.17-15.29-12.41-24.65-3.47-10.11-5.21-19.9-5.21-29.38 0-10.86 2.35-20.22 7.05-28.07 3.69-6.3 8.61-11.27 14.75-14.92s12.79-5.51 19.95-5.63c3.92 0 9.06 1.21 15.43 3.59 6.35 2.39 10.42 3.6 12.21 3.6 1.33 0 5.87-1.42 13.57-4.24 7.28-2.62 13.42-3.7 18.45-3.28 13.63 1.1 23.87 6.47 30.68 16.15-12.19 7.39-18.22 17.73-18.1 31 .11 10.34 3.86 18.94 11.23 25.77 3.34 3.17 7.07 5.62 11.22 7.36-.9 2.61-1.85 5.11-2.86 7.51zM119.11 7.24c0 8.1-2.96 15.67-8.86 22.67-7.12 8.32-15.73 13.13-25.07 12.37-.12-.97-.19-2-.19-3.07 0-7.78 3.39-16.1 9.4-22.9 3-3.44 6.82-6.31 11.45-8.6 4.62-2.26 8.99-3.51 13.1-3.72.12 1.08.17 2.16.17 3.24z'/></svg>";

/// Google's "G", as its sign-in button guidelines ask for it: full colour on
/// a white button (ADR 0097).
const GOOGLE_LOGO: &str = "<svg viewBox='0 0 48 48' aria-hidden=true>\
    <path fill='#EA4335' d='M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z'/>\
    <path fill='#4285F4' d='M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z'/>\
    <path fill='#FBBC05' d='M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z'/>\
    <path fill='#34A853' d='M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z'/></svg>";

/// GitHub's mark, from its Octicons, in white on a dark button (ADR 0100).
const GITHUB_LOGO: &str = "<svg viewBox='0 0 24 24' aria-hidden=true><path fill='currentColor' d='M10.226 17.284c-2.965-.36-5.054-2.493-5.054-5.256 0-1.123.404-2.336 1.078-3.144-.292-.741-.247-2.314.09-2.965.898-.112 2.111.36 2.83 1.01.853-.269 1.752-.404 2.853-.404 1.1 0 1.999.135 2.807.382.696-.629 1.932-1.1 2.83-.988.315.606.36 2.179.067 2.942.72.854 1.101 2 1.101 3.167 0 2.763-2.089 4.852-5.098 5.234.763.494 1.28 1.572 1.28 2.807v2.336c0 .674.561 1.056 1.235.786 4.066-1.55 7.255-5.615 7.255-10.646C23.5 6.188 18.334 1 11.978 1 5.62 1 .5 6.188.5 12.545c0 4.986 3.167 9.12 7.435 10.669.606.225 1.19-.18 1.19-.786V20.63a2.9 2.9 0 0 1-1.078.224c-1.483 0-2.359-.808-2.987-2.313-.247-.607-.517-.966-1.034-1.033-.27-.023-.359-.135-.359-.27 0-.27.45-.471.898-.471.652 0 1.213.404 1.797 1.235.45.651.921.943 1.483.943.561 0 .92-.202 1.437-.719.382-.381.674-.718.944-.943'/></svg>";

fn page(title: &str, body: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=en><head><meta charset=utf-8>\
         <meta name=viewport content='width=device-width,initial-scale=1'>\
         <meta name=theme-color content='#0b0d12'>\
         <link rel=icon href='/favicon.ico' sizes=48x48>\
         <link rel=icon href='/favicon.svg' type='image/svg+xml'>\
         <link rel=apple-touch-icon href='/apple-touch-icon.png'>\
         <title>{t} · Hopdir</title><style>{CSS}</style></head>\
         <body><a class=brand href='/'>{LOGO}hopdir</a><main><h1>{t}</h1>{body}</main></body></html>",
        t = esc(title)
    );
    let mut r = Html(html).into_response();
    r.headers_mut().insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'"),
    );
    r.headers_mut()
        .insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    r
}

/// A [`page`] that also runs `web.js`, and may load nothing else: no inline
/// script, and `data:` only for the pictures the script draws.
fn page_with_script(title: &str, body: &str) -> Response {
    let mut r = page(
        title,
        &format!("{body}<script src='/web.js' defer></script>"),
    );
    r.headers_mut().insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'"),
    );
    r
}

/// `GET /web.js`. Asked for anew each time, so that a page never runs the
/// script of an older server.
pub async fn script() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        include_str!("web.js"),
    )
        .into_response()
}

fn icon(kind: &'static str, bytes: &'static [u8]) -> Response {
    (
        [
            (header::CONTENT_TYPE, kind),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        bytes,
    )
        .into_response()
}

/// `GET /favicon.ico`.
pub async fn favicon_ico() -> Response {
    icon("image/x-icon", FAVICON_ICO)
}

/// `GET /favicon.svg`.
pub async fn favicon_svg() -> Response {
    icon("image/svg+xml", FAVICON_SVG)
}

/// `GET /apple-touch-icon.png`.
pub async fn touch_icon() -> Response {
    icon("image/png", TOUCH_ICON)
}

fn error_page(status: StatusCode, msg: &str) -> Response {
    let mut r = page(
        "Something went wrong",
        &format!(
            "<p class=error>{}</p><p><a href='/'>Start over</a></p>",
            esc(msg)
        ),
    );
    *r.status_mut() = status;
    r
}

/// A device's system as people write it.
fn os_name(os: &str) -> &str {
    match os {
        "windows" => "Windows",
        "macos" => "macOS",
        "linux" => "Linux",
        "ios" => "iOS",
        "android" => "Android",
        "tvos" => "Apple TV",
        other => other,
    }
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "web page failure");
    error_page(
        StatusCode::INTERNAL_SERVER_ERROR,
        "The server had a problem. Try again.",
    )
}

impl From<StoreError> for Response {
    fn from(e: StoreError) -> Self {
        internal(e)
    }
}

/// Only local paths, so sign-in cannot be used to send people elsewhere.
fn safe_return(to: Option<&str>) -> String {
    match to {
        Some(p) if p.starts_with('/') && !p.starts_with("//") && !p.contains('\\') => p.to_owned(),
        _ => "/devices".to_owned(),
    }
}

fn cookie_value(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| {
            kv.trim()
                .strip_prefix(&format!("{COOKIE}="))
                .map(str::to_owned)
        })
}

fn csrf_for(session: &str) -> String {
    secret::hash(&format!("csrf:{session}"))
}

/// The signed-in browser user.
struct Session {
    account: Account,
    csrf: String,
}

async fn session(app: &App, headers: &HeaderMap) -> Result<Option<Session>, StoreError> {
    let Some(token) = cookie_value(headers) else {
        return Ok(None);
    };
    Ok(app
        .store
        .session_account(&secret::hash(&token), now())
        .await?
        .map(|account| Session {
            account,
            csrf: csrf_for(&token),
        }))
}

fn check_csrf(s: &Session, sent: &str) -> Result<(), Response> {
    if secret::equal(&s.csrf, sent) {
        Ok(())
    } else {
        Err(error_page(
            StatusCode::FORBIDDEN,
            "This form expired. Go back, reload and try again.",
        ))
    }
}

async fn require(app: &App, headers: &HeaderMap, here: &str) -> Result<Session, Response> {
    match session(app, headers).await? {
        Some(s) => Ok(s),
        None => {
            Err(Redirect::to(&format!("/signin?return_to={}", urlencode(here))).into_response())
        }
    }
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Starts a browser session for an account and goes to `return_to`.
async fn sign_in(app: &App, account: &Account, return_to: &str) -> Page {
    let token = secret::token("hds_");
    app.store
        .add_session(&secret::hash(&token), &account.id, now() + SESSION_TTL_S)
        .await?;
    tracing::info!(account = %account.id, "web sign-in");
    let secure = if app.config.https() { "; Secure" } else { "" };
    let cookie = format!(
        "{COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_S}{secure}"
    );
    let mut r = Redirect::to(return_to).into_response();
    r.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(internal)?,
    );
    Ok(r)
}

// ---- pages --------------------------------------------------------------------

/// `GET /`.
pub async fn home() -> Redirect {
    Redirect::to("/devices")
}

#[derive(Deserialize)]
pub struct ReturnTo {
    return_to: Option<String>,
}

/// `GET /signin`.
pub async fn signin_page(State(app): State<App>, Query(q): Query<ReturnTo>) -> Response {
    let rt = esc(&safe_return(q.return_to.as_deref()));
    let mut body = String::new();
    // Apple's, Google's and GitHub's buttons first and in this order, looking
    // and reading as in the apps.
    let mut providers: Vec<(&str, &str)> = app
        .oidc
        .iter()
        .map(|p| (p.id.as_str(), p.label.as_str()))
        .collect();
    if app.github.is_some() {
        providers.push(("github", "GitHub"));
    }
    providers.sort_by_key(|(id, _)| match *id {
        "apple" => 0,
        "google" => 1,
        "github" => 2,
        _ => 3,
    });
    for (id, label) in providers {
        let (class, logo, verb) = match id {
            "apple" => ("'btn apple'", APPLE_LOGO, "Sign in"),
            "google" => ("'btn google'", GOOGLE_LOGO, "Sign in"),
            "github" => ("'btn github'", GITHUB_LOGO, "Sign in"),
            _ => ("btn", "", "Continue"),
        };
        let _ = write!(
            body,
            "<a class={class} href='/auth/{id}/start?return_to={r}'>{logo}{verb} with {l}</a>",
            id = esc(id),
            l = esc(label),
            r = urlencode(&safe_return(q.return_to.as_deref()))
        );
    }
    if !body.is_empty() && (app.mailer.is_some() || app.config.sign_in.local) {
        body.push_str("<p class=or>or sign in with e-mail</p>");
    }
    if app.mailer.is_some() {
        let _ = write!(
            body,
            "<form method=post action='/signin/email'><input type=hidden name=return_to value='{rt}'>\
            <label>E-mail<input type=email name=email required></label><button class=primary>Send me a sign-in link</button></form>"
        );
    }
    if app.config.sign_in.local {
        let _ = write!(
            body,
            "<form method=post action='/signin/local'><input type=hidden name=return_to value='{rt}'>\
            <label>E-mail<input type=email name=email required autocomplete=username></label>\
            <label>Password<input type=password name=password required autocomplete=current-password></label>\
            <button class=primary>Sign in</button></form>"
        );
    }
    page("Sign in to Hopdir", &body)
}

#[derive(Deserialize)]
pub struct LocalForm {
    email: String,
    password: String,
    return_to: Option<String>,
}

/// `POST /signin/local`.
pub async fn signin_local(State(app): State<App>, Form(f): Form<LocalForm>) -> Page {
    if !app.config.sign_in.local {
        return Err(error_page(
            StatusCode::NOT_FOUND,
            "Password sign-in is off on this server.",
        ));
    }
    let found = app.store.password_for(&f.email).await?;
    let ok = match &found {
        Some((_, hash)) => crate::auth::verify_password(&f.password, hash),
        None => {
            // Same work either way.
            let _ = crate::auth::verify_password(&f.password, crate::auth::dummy_hash());
            false
        }
    };
    match found {
        Some((account, _)) if ok => {
            sign_in(&app, &account, &safe_return(f.return_to.as_deref())).await
        }
        _ => Err(error_page(
            StatusCode::UNAUTHORIZED,
            "Wrong e-mail address or password.",
        )),
    }
}

#[derive(Deserialize)]
pub struct EmailForm {
    email: String,
    return_to: Option<String>,
}

/// `POST /signin/email`: sends a one-time link (and says the same whether
/// or not an account exists).
pub async fn signin_email(State(app): State<App>, Form(f): Form<EmailForm>) -> Page {
    let Some(mailer) = &app.mailer else {
        return Err(error_page(
            StatusCode::NOT_FOUND,
            "E-mail sign-in is off on this server.",
        ));
    };
    let email = f.email.trim().to_lowercase();
    if !email.contains('@') || email.len() > 254 {
        return Err(error_page(
            StatusCode::BAD_REQUEST,
            "That is not an e-mail address.",
        ));
    }
    let token = secret::token("hdm_");
    app.store
        .add_magic_link(&secret::hash(&token), &email, now() + LINK_TTL_S)
        .await?;
    let link = format!(
        "{}/signin/link?token={token}&return_to={}",
        app.config.public_url,
        urlencode(&safe_return(f.return_to.as_deref()))
    );
    if let Err(e) = mailer.send_link(&email, &link).await {
        tracing::warn!(error = %e, "sending a sign-in link failed");
        return Err(error_page(
            StatusCode::BAD_GATEWAY,
            "The e-mail could not be sent. Try again later.",
        ));
    }
    Ok(page(
        "Check your e-mail",
        "<p>We sent you a sign-in link. It works once, for 15 minutes.</p>",
    ))
}

#[derive(Deserialize)]
pub struct LinkQuery {
    token: String,
    return_to: Option<String>,
}

/// `GET /signin/link`.
pub async fn signin_link(State(app): State<App>, Query(q): Query<LinkQuery>) -> Page {
    let Some(email) = app
        .store
        .take_magic_link(&secret::hash(&q.token), now())
        .await?
    else {
        return Err(error_page(
            StatusCode::GONE,
            "This link was used already or has expired.",
        ));
    };
    let account = app.store.account_for_email(&email, now()).await?;
    sign_in(&app, &account, &safe_return(q.return_to.as_deref())).await
}

/// `GET /auth/{provider}/start`.
pub async fn oauth_start(
    State(app): State<App>,
    Path(provider): Path<String>,
    Query(q): Query<ReturnTo>,
) -> Page {
    let (state, pending) = app
        .states
        .begin(&provider, &safe_return(q.return_to.as_deref()));
    let redirect_uri = app.callback_uri(&provider);
    let url = if provider == "github" {
        let gh = app
            .github
            .as_ref()
            .ok_or_else(|| error_page(StatusCode::NOT_FOUND, "Unknown sign-in method."))?;
        gh.authorize_url(&redirect_uri, &state, &pending)
    } else {
        let p = app
            .oidc
            .iter()
            .find(|p| p.id == provider)
            .ok_or_else(|| error_page(StatusCode::NOT_FOUND, "Unknown sign-in method."))?;
        p.authorize_url(&app.http, &redirect_uri, &state, &pending)
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, provider, "sign-in provider unavailable");
                error_page(
                    StatusCode::BAD_GATEWAY,
                    "The sign-in provider is not reachable. Try again later.",
                )
            })?
    };
    Ok(Redirect::to(&url).into_response())
}

#[derive(Deserialize)]
pub struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn oauth_finish(app: App, provider: String, cb: Callback) -> Page {
    let pending = cb
        .state
        .as_deref()
        .and_then(|s| app.states.take(s))
        .filter(|p| p.provider == provider)
        .ok_or_else(|| {
            error_page(
                StatusCode::BAD_REQUEST,
                "This sign-in expired. Start again.",
            )
        })?;
    let code = match (cb.code, cb.error) {
        (Some(c), _) => c,
        (None, e) => {
            let why = e.unwrap_or_else(|| "no code".into());
            if pending.delete.is_some() {
                return Err(error_page(
                    StatusCode::UNAUTHORIZED,
                    "Apple did not confirm, so nothing was deleted.",
                ));
            }
            return Err(error_page(
                StatusCode::UNAUTHORIZED,
                &format!("Sign-in was not completed ({why})."),
            ));
        }
    };
    let redirect_uri = app.callback_uri(&provider);
    if let Some(account_id) = &pending.delete {
        return delete_with_apple(&app, account_id, &redirect_uri, &code, &pending).await;
    }
    let identity = if provider == "github" {
        match &app.github {
            Some(gh) => gh.finish(&app.http, &redirect_uri, &code, &pending).await,
            None => return Err(error_page(StatusCode::NOT_FOUND, "Unknown sign-in method.")),
        }
    } else {
        match app.oidc.iter().find(|p| p.id == provider) {
            Some(p) => p.finish(&app.http, &redirect_uri, &code, &pending).await,
            None => return Err(error_page(StatusCode::NOT_FOUND, "Unknown sign-in method.")),
        }
    }
    .map_err(|e| {
        tracing::warn!(error = %e, provider, "sign-in failed");
        error_page(StatusCode::UNAUTHORIZED, &e.to_string())
    })?;
    let account = app
        .store
        .account_for_identity(
            &identity.provider,
            &identity.subject,
            &identity.email,
            now(),
        )
        .await?;
    sign_in(&app, &account, &pending.return_to).await
}

/// `GET /auth/{provider}/callback`.
pub async fn oauth_callback_get(
    State(app): State<App>,
    Path(provider): Path<String>,
    Query(cb): Query<Callback>,
) -> Page {
    oauth_finish(app, provider, cb).await
}

/// `POST /auth/{provider}/callback` (Apple's `form_post`).
pub async fn oauth_callback_post(
    State(app): State<App>,
    Path(provider): Path<String>,
    Form(cb): Form<Callback>,
) -> Page {
    oauth_finish(app, provider, cb).await
}

#[derive(Deserialize)]
pub struct CodeQuery {
    code: Option<String>,
    /// A sign-in method's id (`apple`, `google`, `github`): when not signed
    /// in, go straight there instead of the sign-in page (the apps' buttons,
    /// ADR 0064, ADR 0097, ADR 0100). Ignored if not offered here.
    via: Option<String>,
    /// `app`: the app that opened the page, on the same phone, takes
    /// [`RETURN_LINK`], so the page ends with a way back to it.
    back: Option<String>,
}

/// Opens the Hopdir app on the phone that shows the page, and nothing more.
const RETURN_LINK: &str = "hopdir://signed-in";

/// `GET /activate`: approve a device by its code.
pub async fn activate_page(
    State(app): State<App>,
    headers: HeaderMap,
    Query(q): Query<CodeQuery>,
) -> Page {
    let back = q.back.as_deref() == Some("app");
    let here = match &q.code {
        Some(c) => format!(
            "/activate?code={}{}",
            urlencode(c),
            if back { "&back=app" } else { "" }
        ),
        None => "/activate".to_owned(),
    };
    // The id comes from the configuration, never from the address.
    let via = q.via.as_deref().and_then(|v| {
        let oidc = app.oidc.iter().map(|p| p.id.as_str());
        oidc.chain(app.github.as_ref().map(|_| "github"))
            .find(|id| *id == v)
    });
    if let Some(id) = via
        && session(&app, &headers).await?.is_none()
    {
        return Err(
            Redirect::to(&format!("/auth/{id}/start?return_to={}", urlencode(&here)))
                .into_response(),
        );
    }
    let s = require(&app, &headers, &here).await?;
    let code = q
        .code
        .as_deref()
        .map(secret::normalize_code)
        .unwrap_or_default();
    let mut body = format!(
        "<p class=muted>Signed in as {}.</p>",
        email(&s.account.email)
    );
    let found = if code.is_empty() {
        None
    } else {
        app.store.login_by_code(&code, now()).await?
    };
    match found.filter(|l| l.status == "pending") {
        Some(l) => {
            let _ = write!(
                body,
                "<p>Add this device to your account?</p><div class=device><b>{name}</b> <span class=muted>{os}</span>\
                 <span class=id>Device id {key}…</span></div>\
                 <p class=muted>Check that the device shows this code:</p><p class=code>{code}</p>\
                 <p class=muted>Approve only a device you are signing in right now. It will be able to reach your other devices.</p>{phone}\
                 <form method=post action='/activate'><input type=hidden name=csrf value='{csrf}'>\
                 <input type=hidden name=code value='{code}'>{back}\
                 <div class=choice><button name=decision value=deny>Deny</button>\
                 <button class=primary name=decision value=approve>Approve</button></div></form>",
                name = esc(&l.name),
                os = esc(os_name(&l.os)),
                key = esc(l.device_public_key.get(..16).unwrap_or("")),
                phone = if crate::phones::is_phone_login(&l) {
                    let what = if l.os == "tvos" {
                        "an Apple TV"
                    } else {
                        "a phone"
                    };
                    format!(
                        "<p class=muted>This is {what}. It connects to your computers itself, \
                         end-to-end encrypted. This server cannot see your files or their names.</p>"
                    )
                } else {
                    String::new()
                },
                csrf = s.csrf,
                code = esc(&code),
                back = if back {
                    "<input type=hidden name=back value=app>"
                } else {
                    ""
                }
            );
        }
        None => {
            if !code.is_empty() {
                body.push_str("<p class=error>That code is unknown or expired. Check the code your device shows.</p>");
            }
            let _ = write!(
                body,
                "<form method=get action='/activate'><label>Code shown by your device<input class=code type=text name=code \
                 autocomplete=off autofocus placeholder='XXXX-XXXX' value='{}'></label><button class=primary>Continue</button></form>",
                esc(&code)
            );
        }
    }
    let _ = write!(
        body,
        "<p class=foot><a href='/devices'>Your devices</a></p>"
    );
    Ok(page_with_script("Sign in a device", &body))
}

#[derive(Deserialize)]
pub struct ActivateForm {
    code: String,
    decision: String,
    csrf: String,
    /// See [`CodeQuery::back`].
    back: Option<String>,
}

/// `POST /activate`.
pub async fn activate_post(
    State(app): State<App>,
    headers: HeaderMap,
    Form(f): Form<ActivateForm>,
) -> Page {
    let s = require(&app, &headers, "/activate").await?;
    check_csrf(&s, &f.csrf)?;
    if !app.code_attempt_allowed(&s.account.id) {
        return Err(error_page(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many wrong codes. Wait an hour and try again.",
        ));
    }
    let code = secret::normalize_code(&f.code);
    let approve = f.decision == "approve";
    if !app
        .store
        .decide_login(&code, &s.account.id, approve, now())
        .await?
    {
        app.code_attempt_failed(&s.account.id);
        return Err(error_page(
            StatusCode::NOT_FOUND,
            "That code is unknown or expired.",
        ));
    }
    // Back in the app instead of closing the tab, which may leave the user in
    // the browser. A link, not a redirect: browsers open apps on a tap.
    let end = if f.back.as_deref() == Some("app") {
        format!("<a class='btn primary' href='{RETURN_LINK}'>Back to Hopdir</a>")
    } else if approve {
        "<button type=button class=primary id=close hidden>Close this tab</button>".to_owned()
    } else {
        String::new()
    };
    let msg = if approve {
        "<p>Done. Your device is signing in now; you can close this page.</p>\
         <p class=muted>If you have other devices, approve it on one of them too: open Hopdir there and compare the codes.</p>"
    } else {
        "<p>The device was refused.</p>"
    };
    Ok(page_with_script(
        if approve {
            "Device approved"
        } else {
            "Device refused"
        },
        &format!("{msg}{end}<p class=foot><a href='/devices'>Your devices</a></p>"),
    ))
}

/// `GET /devices`.
pub async fn devices_page(State(app): State<App>, headers: HeaderMap) -> Page {
    let s = require(&app, &headers, "/devices").await?;
    let devices = app.store.devices(&s.account.id).await?;
    let mut body = format!(
        "<p class=muted>Signed in as {}.</p>",
        email(&s.account.email)
    );
    let access =
        crate::billing::access(&app.store, &app.config.billing, &s.account.id, crate::now())
            .await?;
    if let Some(line) = plan_line(&access) {
        body.push_str(&line);
    }
    if devices.is_empty() {
        body.push_str("<p>No devices yet. Run <code>hopdir login</code> on a computer.</p>");
    } else {
        body.push_str("<table>");
        for d in &devices {
            let _ = write!(
                body,
                "<tr><td><b>{name}</b> <span class=muted>{os} · {state}</span></td><td class=end>\
                 <form method=post action='/devices/{id}/revoke'><input type=hidden name=csrf value='{csrf}'>\
                 <button>Remove</button></form></td></tr>",
                name = esc(&d.name),
                os = esc(os_name(&d.os)),
                state = match d.kind.as_str() {
                    _ if d.waiting => "waits for your approval on another device",
                    "phone" => "signed in",
                    "gateway" => "update the Hopdir app on it",
                    _ if app.presence.is_online(&s.account.id, &d.id) => "online",
                    _ => "offline",
                },
                id = esc(&d.id),
                csrf = s.csrf
            );
        }
        body.push_str("</table><p class=muted>Removing a device signs it out and cuts it off from your other devices at once.</p>");
    }
    let _ = write!(
        body,
        "<form method=post action='/signout'><input type=hidden name=csrf value='{}'><button>Sign out</button></form>\
        <p class=foot><a href='/activate'>Sign in a device with a code</a> · <a href='/account/delete'>Delete account</a></p>",
        s.csrf
    );
    Ok(page("Your devices", &body))
}

/// The account's trial or subscription, for the devices page (ADR 0083).
fn plan_line(access: &crate::billing::Access) -> Option<String> {
    use crate::billing::Access;
    let link = |url: &Option<String>, text: &str| {
        url.as_deref()
            .map(|u| format!(" <a href='{}'>{text}</a>", esc(u)))
            .unwrap_or_default()
    };
    match access {
        Access::Free => None,
        Access::Ended(why) => Some(format!("<p class=err>{}.</p>", esc(why))),
        Access::Plan(p) => {
            let days = p
                .until
                .map(|u| ((u - crate::now()).max(0) + 86_399) / 86_400)
                .unwrap_or_default();
            Some(match p.state {
                PlanState::Trial => format!(
                    "<p>Free trial: {days} {} left.{}</p>",
                    if days == 1 { "day" } else { "days" },
                    link(&p.manage_url, "Subscribe")
                ),
                PlanState::Paid => format!(
                    "<p>{}ubscription active.{}</p>",
                    match &p.name {
                        Some(name) => format!("{} s", esc(name)),
                        None => "S".into(),
                    },
                    link(&p.manage_url, "Manage")
                ),
            })
        }
    }
}

#[derive(Deserialize)]
pub struct CsrfForm {
    csrf: String,
}

/// `POST /devices/{id}/revoke`.
pub async fn devices_revoke(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<CsrfForm>,
) -> Page {
    let s = require(&app, &headers, "/devices").await?;
    check_csrf(&s, &f.csrf)?;
    api::revoke(&app, &s.account.id, &id)
        .await
        .map_err(|_| error_page(StatusCode::NOT_FOUND, "No such device."))?;
    Ok(Redirect::to("/devices").into_response())
}

/// `POST /signout`.
pub async fn signout(State(app): State<App>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Page {
    if let Some(s) = session(&app, &headers).await? {
        check_csrf(&s, &f.csrf)?;
    }
    if let Some(token) = cookie_value(&headers) {
        app.store.delete_session(&secret::hash(&token)).await?;
    }
    let mut r = Redirect::to("/signin").into_response();
    r.headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_static(NO_COOKIE));
    Ok(r)
}

// ---- deleting the account (ADR 0096) ------------------------------------------

/// `GET /account/delete`: what goes, and the button.
pub async fn delete_page(State(app): State<App>, headers: HeaderMap) -> Page {
    let s = require(&app, &headers, "/account/delete").await?;
    let apple = api::apple_of(&app, &s.account.id).await?.is_some();
    let access =
        crate::billing::access(&app.store, &app.config.billing, &s.account.id, now()).await?;
    let mut body = format!(
        "<p class=muted>Signed in as {}.</p>\
         <p>This deletes your account on this server: your e-mail address, your ways to sign in and the list of your \
         devices. All your devices are signed out at once.</p>\
         <p>The files on your computers stay where they are. This cannot be undone.</p>",
        email(&s.account.email)
    );
    if let Some(p) = access.plan().filter(|p| p.state == PlanState::Paid) {
        let _ = write!(
            body,
            "<p class=error>Deleting the account does not cancel your subscription. Cancel it first{}.</p>",
            p.manage_url
                .map(|u| format!(" <a href='{}'>here</a>", esc(&u)))
                .unwrap_or_default()
        );
    }
    let form = |how: &str, class: &str, label: &str| {
        format!(
            "<form method=post action='/account/delete'><input type=hidden name=csrf value='{}'>\
             <button class='{class}' name=how value={how}>{label}</button></form>",
            s.csrf
        )
    };
    if apple {
        body.push_str(
            "<p class=muted>You sign in with Apple. Apple asks you to confirm, and Hopdir then also gives up its access \
             to your Apple Account.</p>",
        );
        body.push_str(&form("apple", "danger", "Confirm with Apple and delete"));
        body.push_str(&form("plain", "", "Delete without Apple"));
    } else {
        body.push_str(&form("plain", "danger", "Delete my account"));
    }
    body.push_str("<p class=foot><a href='/devices'>Keep my account</a></p>");
    Ok(page("Delete account", &body))
}

#[derive(Deserialize)]
pub struct DeleteForm {
    csrf: String,
    /// `apple`: confirm there first; `plain`: delete now.
    how: String,
}

/// `POST /account/delete`.
pub async fn delete_post(
    State(app): State<App>,
    headers: HeaderMap,
    Form(f): Form<DeleteForm>,
) -> Page {
    let s = require(&app, &headers, "/account/delete").await?;
    check_csrf(&s, &f.csrf)?;
    if f.how != "apple" {
        return delete_now(&app, &s.account.id, None).await;
    }
    let Some(apple) = api::apple_of(&app, &s.account.id).await? else {
        return Err(error_page(
            StatusCode::BAD_REQUEST,
            "This account does not sign in with Apple.",
        ));
    };
    let (state, pending) = app.states.begin_delete("apple", &s.account.id);
    let url = apple
        .authorize_url(&app.http, &app.callback_uri("apple"), &state, &pending)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "Apple unavailable");
            error_page(
                StatusCode::BAD_GATEWAY,
                "Apple is not reachable, so nothing was deleted. Try again later.",
            )
        })?;
    Ok(Redirect::to(&url).into_response())
}

/// Back from Apple. Its answer is a cross-site POST without our cookie, so
/// the account comes from the flow that the signed-in form started.
async fn delete_with_apple(
    app: &App,
    account_id: &str,
    redirect_uri: &str,
    code: &str,
    pending: &crate::auth::Pending,
) -> Page {
    let Some(apple) = api::apple_of(app, account_id).await? else {
        return Err(error_page(
            StatusCode::GONE,
            "This account is gone already.",
        ));
    };
    let grant = apple
        .finish_grant(&app.http, redirect_uri, code, pending)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "Apple's answer for deleting an account refused");
            error_page(
                StatusCode::UNAUTHORIZED,
                "Apple did not confirm, so nothing was deleted. Try again.",
            )
        })?;
    if !api::is_own_grant(app, account_id, &grant).await? {
        return Err(error_page(
            StatusCode::CONFLICT,
            "That is another Apple Account than the one you sign in to Hopdir with. Nothing was deleted.",
        ));
    }
    delete_now(app, account_id, Some(grant)).await
}

async fn delete_now(app: &App, account_id: &str, grant: Option<crate::auth::Grant>) -> Page {
    let apple_left = api::delete_account(app, account_id, grant)
        .await
        .map_err(|_| internal("deleting an account failed"))?;
    let mut body =
        "<p>Your account is deleted and your devices are signed out. You can close this page.</p>"
            .to_owned();
    if apple_left {
        body.push_str(
            "<p class=muted>Your Apple Account still lists Hopdir. To remove it, open Settings on your iPhone, tap your \
             name, then Sign in with Apple, choose Hopdir and tap Delete.</p>",
        );
    }
    let mut r = page("Account deleted", &body);
    r.headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_static(NO_COOKIE));
    Ok(r)
}

/// Failed code attempts per account in the current hour.
#[derive(Debug, Default)]
pub struct Attempts(std::sync::Mutex<HashMap<String, (u32, std::time::Instant)>>);

impl Attempts {
    pub(crate) fn allowed(&self, account: &str) -> bool {
        let mut m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        m.retain(|_, (_, t)| t.elapsed().as_secs() < 3600);
        m.get(account)
            .is_none_or(|(n, _)| *n < CODE_ATTEMPTS_PER_HOUR)
    }

    pub(crate) fn failed(&self, account: &str) {
        let mut m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        m.entry(account.to_owned())
            .or_insert((0, std::time::Instant::now()))
            .0 += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_and_return_paths() {
        assert_eq!(
            esc("<a href='x'>&\""),
            "&lt;a href=&#39;x&#39;&gt;&amp;&quot;"
        );
        assert_eq!(
            email("a<b@x.com"),
            "<!--email_off-->a&lt;b@x.com<!--/email_off-->"
        );
        assert_eq!(safe_return(Some("/activate?code=X")), "/activate?code=X");
        for bad in [
            "//evil.example",
            "https://evil.example",
            "\\\\evil",
            "/\\evil",
        ] {
            assert_eq!(safe_return(Some(bad)), "/devices", "{bad}");
        }
        assert_eq!(safe_return(None), "/devices");
    }

    #[test]
    fn cookies_are_found() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; hopdir_session=abc; b=2"),
        );
        assert_eq!(cookie_value(&h).as_deref(), Some("abc"));
    }
}
