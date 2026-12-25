//! The phone's home-network route (ADR 0037): an HTTPS server in the
//! daemon that answers the app API
//! (`hopdir_ipc::app`), for phones paired with a one-time code.
//!
//! - It answers private, link-local and loopback addresses only.
//! - Its certificate comes from the computer's own, name-constrained
//!   authority ([`tls`]), which the phone installs once at pairing.
//! - During the 10-minute pairing window only, plain HTTP on the next port
//!   serves that authority's certificate.
//! - It runs while a phone is paired or a window is open, or while a phone
//!   signed in to the account is connected.
//! - The account's phones reach it over a QUIC connection of their own, from
//!   anywhere (ADR 0095), with a key only the phone has (ADR 0106): each of
//!   its streams is one HTTP connection here. They open this computer's own
//!   folders only. Pairing is not offered there.

pub mod link;
pub mod store;
pub mod tls;

use std::{
    collections::BTreeSet,
    convert::Infallible,
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use hopdir_ipc::{PhoneInfo, PhonePairing, app};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::Incoming,
    header::{self, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use rand::RngExt as _;
use tokio::{net::TcpListener, task::JoinHandle};

use crate::{Daemon, ops::Refused, stream::Body};
use store::{Phone, Phones};
use tls::{Authority, Current};

/// Default HTTPS port of the phone server; the certificate is served on
/// the next one during pairing.
pub const DEFAULT_PORT: u16 = 47843;
/// How long a pairing window stays open.
pub const PAIR_WINDOW: Duration = Duration::from_secs(600);
/// Wrong codes that close the window.
pub const MAX_WRONG: u32 = 5;
/// How often addresses, the certificate and the window are checked.
const TICK: Duration = Duration::from_secs(15);
/// Largest request body (pairing).
const MAX_BODY: usize = 16 * 1024;
/// Code characters: no 0/O, 1/I/L.
const CODE_CHARS: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

/// Aborts a task when dropped.
#[derive(Debug)]
struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Debug)]
struct Pairing {
    /// Without the dash.
    code: String,
    until: Instant,
    wrong: u32,
    _ca: Task,
}

impl Pairing {
    fn open(&self) -> bool {
        Instant::now() < self.until && self.wrong < MAX_WRONG
    }
}

/// Who a request is from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PhoneClient {
    /// A phone paired on the home network, by its id ([`Phone::id`]).
    Paired {
        /// `phone-…`.
        id: String,
    },
    /// A phone or a TV signed in to the account, by its own key.
    Account(iroh::PublicKey),
}

#[derive(Debug)]
struct State {
    daemon: Weak<Daemon>,
    phones_file: PathBuf,
    phones: Mutex<Phones>,
    /// Open connections of the account's phones.
    connected: AtomicUsize,
    pairing: Mutex<Option<Pairing>>,
    authority: Authority,
    current: Arc<Current>,
    /// Addresses the certificate covers, and when it was issued.
    covered: Mutex<(BTreeSet<IpAddr>, Instant)>,
    /// `<host>.local`, if the host name allows one.
    local_name: Option<String>,
    ca_port: u16,
    stopped: AtomicBool,
    accept: Mutex<Option<Task>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A phone of the account, on its own connection. The connection proves who
/// it is; the token, which the phone's app made up, keeps other apps on that
/// phone from using its local port.
#[derive(Debug)]
struct Far {
    phone: iroh::PublicKey,
    token: String,
}

impl Far {
    fn client_of(&self, req: &Request<Incoming>) -> Option<PhoneClient> {
        constant_time_eq(bearer(req)?.as_bytes(), self.token.as_bytes())
            .then_some(PhoneClient::Account(self.phone))
    }
}

/// What the phone's requests on `conn` will carry: the first thing it sends
/// ([`hopdir_proto::PHONE_ALPN`]).
async fn phone_token(conn: &iroh::endpoint::Connection) -> Option<String> {
    let read = async {
        let mut s = conn.accept_uni().await.ok()?;
        s.read_to_end(hopdir_proto::PHONE_TOKEN_LEN).await.ok()
    };
    let token = tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .ok()??;
    (token.len() == hopdir_proto::PHONE_TOKEN_LEN)
        .then(|| String::from_utf8(token).ok())
        .flatten()
}

/// Counts one connection of a phone of the account while it lives.
struct Connected(Weak<State>);

impl Connected {
    fn new(state: &Arc<State>) -> Self {
        state.connected.fetch_add(1, Ordering::SeqCst);
        Self(Arc::downgrade(state))
    }
}

impl Drop for Connected {
    fn drop(&mut self) {
        if let Some(s) = self.0.upgrade() {
            s.connected.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// The running phone server.
#[derive(Debug)]
pub struct PhoneServer {
    state: Arc<State>,
    port: u16,
    _tick: Task,
}

impl Drop for PhoneServer {
    fn drop(&mut self) {
        self.state.stop();
    }
}

/// `K7QM4XPA` → `K7QM-4XPA`.
fn show_code(code: &str) -> String {
    format!("{}-{}", &code[..4], &code[4..])
}

/// What the user typed, as stored: upper case, no spaces or dashes.
fn clean_code(typed: &str) -> String {
    typed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl PhoneServer {
    /// Starts on `port` (0: any) with the authority and phones kept in
    /// `dir`.
    pub(crate) async fn start(
        daemon: &Arc<Daemon>,
        dir: PathBuf,
        port: u16,
        computer: &str,
    ) -> io::Result<Self> {
        let host = gethostname::gethostname().to_string_lossy().into_owned();
        let authority = Authority::load_or_create(&dir, computer)?;
        let phones_file = dir.join("phones.toml");
        let phones = Phones::load(&phones_file)?;
        let local_name = tls::local_name(&host);
        let current = Arc::new(Current::default());
        let ips = tls::cover(local_ips(daemon).await);
        current.set(authority.issue(&ips, local_name.as_slice())?);
        let listener = bind(port).await?;
        let ca_port = if port == 0 { 0 } else { port.saturating_add(1) };
        let port = listener.local_addr()?.port();
        let state = Arc::new(State {
            daemon: Arc::downgrade(daemon),
            phones_file,
            phones: Mutex::new(phones),
            connected: AtomicUsize::new(0),
            pairing: Mutex::new(None),
            authority,
            current,
            covered: Mutex::new((ips, Instant::now())),
            local_name,
            ca_port,
            stopped: AtomicBool::new(false),
            accept: Mutex::new(None),
        });
        let tls = tls_config(Arc::clone(&state.current));
        *lock(&state.accept) = Some(Task(tokio::spawn(accept_loop(
            listener,
            tls,
            Arc::clone(&state),
        ))));
        let tick = Task(tokio::spawn(tick_loop(Arc::downgrade(&state))));
        tracing::info!(port, "phone server listening");
        Ok(Self {
            state,
            port,
            _tick: tick,
        })
    }

    /// Its HTTPS port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// False once it stopped itself (no phone, no window).
    pub fn running(&self) -> bool {
        !self.state.stopped.load(Ordering::SeqCst)
    }

    /// Opens a pairing window (closing any earlier one).
    pub(crate) async fn pair(&self, computer: &str) -> io::Result<PhonePairing> {
        let code: String = {
            let mut rng = rand::rng();
            (0..8)
                .map(|_| char::from(CODE_CHARS[rng.random_range(0..CODE_CHARS.len())]))
                .collect()
        };
        // Closing an earlier window stops its certificate server, which lets
        // go of its port a moment later: wait for it rather than fail.
        let reopened = lock(&self.state.pairing).take().is_some();
        let mut tries = if reopened { 40 } else { 1 };
        let listener = loop {
            tries -= 1;
            match bind(self.state.ca_port).await {
                Err(e) if e.kind() == io::ErrorKind::AddrInUse && tries > 0 => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                r => break r?,
            }
        };
        let ca_port = listener.local_addr()?.port();
        let ca = Task(tokio::spawn(ca_loop(
            listener,
            Bytes::copy_from_slice(self.state.authority.der()),
            ca_file_name(computer),
        )));
        *lock(&self.state.pairing) = Some(Pairing {
            code: code.clone(),
            until: Instant::now() + PAIR_WINDOW,
            wrong: 0,
            _ca: ca,
        });
        let mut addresses: Vec<String> = lock(&self.state.covered)
            .0
            .iter()
            .filter(|ip| ip.is_ipv4() && !ip.is_loopback())
            .map(ToString::to_string)
            .collect();
        addresses.extend(self.state.local_name.clone());
        let fingerprint = self.state.authority.fingerprint().to_owned();
        let code = show_code(&code);
        let link = link::pair_link(&link::LinkParts {
            computer,
            addresses: &addresses,
            port: self.port,
            ca_port,
            fingerprint: &fingerprint,
            code: &code,
        });
        Ok(PhonePairing {
            computer: computer.to_owned(),
            addresses,
            port: self.port,
            ca_port,
            ca_name: self.state.authority.name().to_owned(),
            fingerprint,
            code,
            expires_in_s: PAIR_WINDOW.as_secs(),
            qr: link::qr_rows(&link),
            link,
        })
    }

    /// The paired phones.
    pub fn phones(&self) -> Vec<PhoneInfo> {
        lock(&self.state.phones)
            .phones
            .iter()
            .map(|p| PhoneInfo {
                name: p.name.clone(),
                os: p.os.clone(),
                created: p.created,
            })
            .collect()
    }

    /// The paired phones' ids and names.
    pub fn entries(&self) -> Vec<(String, String)> {
        lock(&self.state.phones).entries()
    }

    /// Answers a phone of the account on its own connection until it closes.
    pub(crate) fn serve(&self, conn: iroh::endpoint::Connection) {
        let state = Arc::downgrade(&self.state);
        // Counted from now on, so the server does not stop under it.
        let open = Connected::new(&self.state);
        tokio::spawn(async move {
            let _open = open;
            let phone = conn.remote_id();
            let Some(token) = phone_token(&conn).await else {
                tracing::debug!(phone = %phone.fmt_short(), "a phone sent no token");
                conn.close(hopdir_net::close_code::PROTOCOL_ERROR, b"no token");
                return;
            };
            tracing::info!(phone = %phone.fmt_short(), "phone connected");
            let far = Arc::new(Far { phone, token });
            while let Ok((send, recv)) = conn.accept_bi().await {
                let Some(state) = state
                    .upgrade()
                    .filter(|s| !s.stopped.load(Ordering::SeqCst))
                else {
                    break;
                };
                let stream = tokio::io::join(recv, send);
                tokio::spawn(serve_http(stream, state, Some(Arc::clone(&far))));
            }
            conn.close(hopdir_net::close_code::NORMAL, b"");
        });
    }

    /// Cuts `name` off; whether it was paired.
    pub fn remove(&self, name: &str) -> io::Result<bool> {
        self.state.remove(|ps| ps.remove(name))
    }

    /// Stops when no phone is paired and no window is open.
    pub fn stop_if_idle(&self) {
        self.state.stop_if_idle();
    }
}

/// The paired phones in `dir`, without a running server.
pub fn phones_in(dir: &std::path::Path) -> io::Result<Vec<PhoneInfo>> {
    Ok(Phones::load(&dir.join("phones.toml"))?
        .phones
        .into_iter()
        .map(|p| PhoneInfo {
            name: p.name,
            os: p.os,
            created: p.created,
        })
        .collect())
}

/// The ids and names of the phones in `dir`, without a running server.
pub fn entries_in(dir: &std::path::Path) -> io::Result<Vec<(String, String)>> {
    Ok(Phones::load(&dir.join("phones.toml"))?.entries())
}

/// Removes `name` from `dir` without a running server.
pub fn remove_in(dir: &std::path::Path, name: &str) -> io::Result<bool> {
    let file = dir.join("phones.toml");
    let mut ps = Phones::load(&file)?;
    let existed = ps.remove(name);
    if existed {
        ps.save(&file)?;
    }
    Ok(existed)
}

fn ca_file_name(computer: &str) -> String {
    let clean: String = computer
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    format!("hopdir-{}.crt", clean.trim_matches('-'))
}

/// The computer's addresses: its interfaces', and those its node reports.
async fn local_ips(d: &Daemon) -> Vec<IpAddr> {
    let mut ips = netwatch::interfaces::State::new()
        .await
        .local_addresses
        .regular;
    ips.extend(d.instance().node().addr().ip_addrs().map(SocketAddr::ip));
    ips
}

/// Binds on every address: IPv6 with IPv4 too, or IPv4 alone where the OS
/// has no IPv6. Sources are filtered per connection.
async fn bind(port: u16) -> io::Result<TcpListener> {
    match dual_stack(port) {
        Ok(l) => Ok(l),
        Err(_) => TcpListener::bind(("0.0.0.0", port)).await,
    }
}

/// An IPv6 listener that also takes IPv4. Asked for explicitly: Windows
/// makes IPv6 sockets IPv6-only by default, which left phones on IPv4 home
/// networks unable to connect.
fn dual_stack(port: u16) -> io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    s.set_only_v6(false)?;
    // Unix lets a restarted server take its port back at once; on Windows
    // the same option would let another program share the port.
    #[cfg(unix)]
    s.set_reuse_address(true)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)).into())?;
    s.listen(1024)?;
    TcpListener::from_std(s.into())
}

fn tls_config(current: Arc<Current>) -> tokio_rustls::TlsAcceptor {
    #[allow(deprecated)] // ring, as in iroh; see hopdir_coordinator::tls_provider.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    #[allow(clippy::expect_used)] // Fixed, known-good settings.
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default versions")
        .with_no_client_auth()
        .with_cert_resolver(current);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

impl State {
    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        lock(&self.accept).take();
        lock(&self.pairing).take();
    }

    fn idle(&self) -> bool {
        let window = lock(&self.pairing).as_ref().is_some_and(Pairing::open);
        !window
            && lock(&self.phones).phones.is_empty()
            && self.connected.load(Ordering::SeqCst) == 0
    }

    fn stop_if_idle(&self) {
        if self.idle() {
            tracing::info!("no phone paired: phone server stopped");
            self.stop();
        }
    }

    fn remove(&self, f: impl FnOnce(&mut Phones) -> bool) -> io::Result<bool> {
        let mut ps = lock(&self.phones);
        let mut next = ps.clone();
        let existed = f(&mut next);
        if existed {
            next.save(&self.phones_file)?;
            *ps = next;
        }
        Ok(existed)
    }

    /// Closes an expired window, reissues the certificate if the addresses
    /// changed or it is old, and stops when idle.
    async fn tick(&self) {
        {
            let mut p = lock(&self.pairing);
            if p.as_ref().is_some_and(|p| !p.open()) {
                p.take();
            }
        }
        let d = self.daemon.upgrade();
        if let Some(d) = d {
            let ips = tls::cover(local_ips(&d).await);
            let mut covered = lock(&self.covered);
            if covered.0 != ips || covered.1.elapsed() > tls::RENEW_AFTER {
                match self.authority.issue(&ips, self.local_name.as_slice()) {
                    Ok(k) => {
                        self.current.set(k);
                        *covered = (ips, Instant::now());
                        tracing::info!("phone server certificate reissued");
                    }
                    Err(e) => tracing::warn!(error = %e, "cannot reissue the certificate"),
                }
            }
        }
        self.stop_if_idle();
    }
}

async fn tick_loop(state: Weak<State>) {
    loop {
        tokio::time::sleep(TICK).await;
        let Some(s) = state.upgrade() else { return };
        if s.stopped.load(Ordering::SeqCst) {
            return;
        }
        s.tick().await;
    }
}

async fn accept_loop(listener: TcpListener, tls: tokio_rustls::TlsAcceptor, state: Arc<State>) {
    loop {
        let Ok((tcp, from)) = listener.accept().await else {
            continue;
        };
        if !tls::is_private(from.ip()) {
            tracing::debug!(%from, "phone server: public address refused");
            continue;
        }
        let (tls, state) = (tls.clone(), Arc::clone(&state));
        tokio::spawn(async move {
            let Ok(Ok(stream)) =
                tokio::time::timeout(Duration::from_secs(10), tls.accept(tcp)).await
            else {
                return;
            };
            serve_http(stream, state, None).await;
        });
    }
}

/// Answers one HTTP connection: from the home network, or with `far` one of
/// a phone of the account.
async fn serve_http(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    state: Arc<State>,
    far: Option<Arc<Far>>,
) {
    let svc = service_fn(move |req| {
        let (state, far) = (Arc::clone(&state), far.clone());
        async move { Ok::<_, Infallible>(state.handle(req, far.as_deref()).await) }
    });
    if let Err(e) = http1::Builder::new()
        .keep_alive(true)
        .serve_connection(TokioIo::new(stream), svc)
        .await
    {
        tracing::debug!(error = %e, "phone connection");
    }
}

/// Plain HTTP during pairing: the authority's certificate, and a short page
/// that links to it.
async fn ca_loop(listener: TcpListener, der: Bytes, file_name: String) {
    loop {
        let Ok((tcp, from)) = listener.accept().await else {
            continue;
        };
        if !tls::is_private(from.ip()) {
            continue;
        }
        let (der, file_name) = (der.clone(), file_name.clone());
        tokio::spawn(async move {
            let svc = service_fn(move |req: Request<Incoming>| {
                let (der, file_name) = (der.clone(), file_name.clone());
                async move {
                    let r = match req.uri().path() {
                        "/hopdir-ca.crt" => {
                            let mut r = full(StatusCode::OK, der);
                            set(&mut r, header::CONTENT_TYPE, "application/x-x509-ca-cert");
                            set(
                                &mut r,
                                header::CONTENT_DISPOSITION,
                                &format!("attachment; filename=\"{file_name}\""),
                            );
                            r
                        }
                        "/" => {
                            let mut r = full(StatusCode::OK, Bytes::from_static(CA_PAGE));
                            set(&mut r, header::CONTENT_TYPE, "text/html; charset=utf-8");
                            r
                        }
                        _ => crate::stream::empty(StatusCode::NOT_FOUND),
                    };
                    Ok::<_, Infallible>(r)
                }
            });
            // One request per connection: nothing outlives the window.
            let _ = http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(tcp), svc)
                .await;
        });
    }
}

const CA_PAGE: &[u8] = br#"<!doctype html><meta name=viewport content="width=device-width"><title>Hopdir</title>
<body style="font:17px system-ui;margin:2em">
<h2>Pair this phone with Hopdir</h2>
<p><a href="/hopdir-ca.crt">Download this computer's certificate</a>, then install it as the Hopdir app explains.</p>
<p>Check that its name ends with the code your computer shows.</p>
"#;

fn set(r: &mut Response<Body>, name: header::HeaderName, value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        r.headers_mut().insert(name, v);
    }
}

fn full(status: StatusCode, body: Bytes) -> Response<Body> {
    let mut r = Response::new(
        Full::new(body)
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *r.status_mut() = status;
    r
}

fn json<T: serde::Serialize>(status: StatusCode, v: &T) -> Response<Body> {
    let mut r = full(
        status,
        Bytes::from(serde_json::to_vec(v).unwrap_or_default()),
    );
    set(&mut r, header::CONTENT_TYPE, "application/json");
    set(&mut r, header::CACHE_CONTROL, "no-store");
    r
}

fn media_fail(e: &crate::media_relay::MediaFail) -> Response<Body> {
    fail(
        StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_GATEWAY),
        &e.message,
    )
}

fn refused(e: &Refused) -> Response<Body> {
    fail(
        StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_GATEWAY),
        &e.message,
    )
}

fn fail(status: StatusCode, message: &str) -> Response<Body> {
    json(
        status,
        &app::Error {
            error: message.to_owned(),
        },
    )
}

/// `path` from the query string, trimmed of slashes.
fn path_query(req: &Request<Incoming>) -> Option<String> {
    let q = req.uri().query()?;
    q.split('&').find_map(|kv| {
        let v = kv.strip_prefix("path=")?;
        let v = crate::stream::decode(&v.replace('+', " "))?;
        let v = v.trim_matches('/');
        (!v.is_empty()).then(|| v.to_owned())
    })
}

impl State {
    async fn handle(&self, req: Request<Incoming>, far: Option<&Far>) -> Response<Body> {
        let path = req.uri().path().to_owned();
        // At home only: a code is not for guessing from elsewhere.
        if req.method() == Method::POST && path == "/v1/app/pair" && far.is_none() {
            return self.pair(req).await;
        }
        // Players fetch HLS without our header: the session id is the key.
        if let Some(rest) = path.strip_prefix("/v1/app/media/s/")
            && let Some((id, name)) = rest.split_once('/')
            && req.method() == Method::GET
        {
            let Some(d) = self.daemon.upgrade() else {
                return fail(StatusCode::SERVICE_UNAVAILABLE, "Hopdir is stopping.");
            };
            return match d.media_fetch(id, name).await {
                Ok((kind, data)) => {
                    let mut r = full(StatusCode::OK, Bytes::from(data));
                    set(&mut r, header::CONTENT_TYPE, kind);
                    set(&mut r, header::CACHE_CONTROL, "no-store");
                    r
                }
                Err(e) => media_fail(&e),
            };
        }
        let phone = match far {
            Some(f) => f.client_of(&req),
            None => self
                .phone_of(&req)
                .map(|p| PhoneClient::Paired { id: p.id() }),
        };
        let Some(phone) = phone else {
            return fail(
                StatusCode::UNAUTHORIZED,
                "This phone is no longer paired with this computer. Pair it again.",
            );
        };
        let Some(d) = self.daemon.upgrade() else {
            return fail(StatusCode::SERVICE_UNAVAILABLE, "Hopdir is stopping.");
        };
        match (req.method().clone(), path.as_str()) {
            (Method::GET, "/v1/app/devices") => json(StatusCode::OK, &d.phone_devices(&phone)),
            (Method::GET, "/v1/app/list") => {
                let p = match d.phone_path(&phone, &path_query(&req).unwrap_or_default()) {
                    Ok(p) if !p.is_empty() => p,
                    Ok(_) => return fail(StatusCode::BAD_REQUEST, "give a path"),
                    Err(e) => return refused(&e),
                };
                match d.phone_list(&p).await {
                    Ok(entries) => json(StatusCode::OK, &app::Entries { entries }),
                    Err(e) => fail(StatusCode::NOT_FOUND, &e),
                }
            }
            (m @ (Method::GET | Method::HEAD), "/v1/app/file") => {
                let p = match d.phone_path(&phone, &path_query(&req).unwrap_or_default()) {
                    Ok(p) if !p.is_empty() => p,
                    Ok(_) => return fail(StatusCode::BAD_REQUEST, "give a path"),
                    Err(e) => return refused(&e),
                };
                let range = req
                    .headers()
                    .get(header::RANGE)
                    .and_then(|v| v.to_str().ok());
                d.phone_stream(&m, &p, range).await
            }
            (Method::GET, "/v1/app/media/info") => {
                let p = match d.phone_path(&phone, &path_query(&req).unwrap_or_default()) {
                    Ok(p) if !p.is_empty() => p,
                    Ok(_) => return fail(StatusCode::BAD_REQUEST, "give a path"),
                    Err(e) => return refused(&e),
                };
                match d.media_info(&p).await {
                    Ok(info) => json(StatusCode::OK, &info),
                    Err(e) => media_fail(&e),
                }
            }
            (Method::POST, "/v1/app/media/open") => {
                let Ok(body) = Limited::new(req.into_body(), MAX_BODY).collect().await else {
                    return fail(StatusCode::BAD_REQUEST, "request too large");
                };
                let Ok(mut open) = serde_json::from_slice::<app::MediaOpen>(&body.to_bytes())
                else {
                    return fail(
                        StatusCode::BAD_REQUEST,
                        "give a path and the streams to play",
                    );
                };
                open.path = match d.phone_path(&phone, &open.path) {
                    Ok(p) => p,
                    Err(e) => return refused(&e),
                };
                match d.media_open(open).await {
                    Ok(opened) => json(StatusCode::OK, &opened),
                    Err(e) => media_fail(&e),
                }
            }
            (Method::DELETE, p) if p.starts_with("/v1/app/media/s/") => {
                d.media_close(
                    p.trim_start_matches("/v1/app/media/s/")
                        .trim_end_matches('/'),
                )
                .await;
                full(StatusCode::NO_CONTENT, Bytes::new())
            }
            (Method::POST, "/v1/app/upload") => {
                let Some(b) = body::<app::UploadStart>(req).await else {
                    return fail(StatusCode::BAD_REQUEST, "give a path");
                };
                let started = match d.phone_change(&phone, &b.path) {
                    Ok(p) => d.app_upload(&p, b.replace).await,
                    Err(e) => Err(e),
                };
                match started {
                    Ok(id) => json(StatusCode::OK, &app::UploadStarted { id }),
                    Err(e) => refused(&e),
                }
            }
            (Method::PUT, "/v1/app/upload") => {
                let (id, offset) = upload_query(&req);
                let target = path_query(&req).unwrap_or_default();
                let p = match d.phone_change(&phone, &target) {
                    Ok(p) => p,
                    Err(e) => return refused(&e),
                };
                let Ok(b) = Limited::new(req.into_body(), app::UPLOAD_PIECE)
                    .collect()
                    .await
                else {
                    return fail(StatusCode::PAYLOAD_TOO_LARGE, "the piece is too large");
                };
                match d.app_upload_piece(&p, &id, offset, b.to_bytes()).await {
                    Ok(()) => full(StatusCode::NO_CONTENT, Bytes::new()),
                    Err(e) => refused(&e),
                }
            }
            (Method::POST, "/v1/app/upload/finish") => {
                let Some(mut b) = body::<app::UploadFinish>(req).await else {
                    return fail(StatusCode::BAD_REQUEST, "give a path, an id and a size");
                };
                let done = match d.phone_change(&phone, &b.path) {
                    Ok(p) => {
                        b.path = p;
                        d.app_upload_finish(&b).await
                    }
                    Err(e) => Err(e),
                };
                match done {
                    Ok(()) => full(StatusCode::CREATED, Bytes::new()),
                    Err(e) => refused(&e),
                }
            }
            (Method::DELETE, "/v1/app/upload") => {
                let (id, _) = upload_query(&req);
                let target = path_query(&req).unwrap_or_default();
                let done = match d.phone_change(&phone, &target) {
                    Ok(p) => d.app_upload_cancel(&p, &id).await,
                    Err(e) => Err(e),
                };
                match done {
                    Ok(()) => full(StatusCode::NO_CONTENT, Bytes::new()),
                    Err(e) => refused(&e),
                }
            }
            (Method::POST, p @ ("/v1/app/mkdir" | "/v1/app/trash")) => {
                let Some(b) = body::<app::PathBody>(req).await else {
                    return fail(StatusCode::BAD_REQUEST, "give a path");
                };
                let target = match d.phone_change(&phone, &b.path) {
                    Ok(t) => t,
                    Err(e) => return refused(&e),
                };
                let (done, status) = if p == "/v1/app/mkdir" {
                    (d.app_mkdir(&target).await, StatusCode::CREATED)
                } else {
                    (d.app_trash(&target).await, StatusCode::NO_CONTENT)
                };
                match done {
                    Ok(()) => full(status, Bytes::new()),
                    Err(e) => refused(&e),
                }
            }
            (Method::POST, "/v1/app/rename") => {
                let Some(b) = body::<app::RenameBody>(req).await else {
                    return fail(StatusCode::BAD_REQUEST, "give from and to");
                };
                let names = d
                    .phone_change(&phone, &b.from)
                    .and_then(|from| Ok((from, d.phone_change(&phone, &b.to)?)));
                let done = match names {
                    Ok((from, to)) => d.app_rename(&from, &to).await,
                    Err(e) => Err(e),
                };
                match done {
                    Ok(()) => full(StatusCode::NO_CONTENT, Bytes::new()),
                    Err(e) => refused(&e),
                }
            }
            (Method::POST, "/v1/logout") => {
                // A phone of the account signs out at the server.
                let Some(name) = self.phone_of(&req).map(|p| p.name) else {
                    return fail(StatusCode::NOT_FOUND, "no such call");
                };
                match self.remove(|ps| ps.remove(&name)) {
                    Ok(_) => {
                        tracing::info!(phone = %name, "phone signed out");
                        json(StatusCode::OK, &serde_json::json!({}))
                    }
                    Err(e) => fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
                }
            }
            _ => fail(StatusCode::NOT_FOUND, "no such call"),
        }
    }

    fn phone_of(&self, req: &Request<Incoming>) -> Option<Phone> {
        lock(&self.phones).by_token(bearer(req)?).cloned()
    }

    async fn pair(&self, req: Request<Incoming>) -> Response<Body> {
        let Ok(body) = Limited::new(req.into_body(), MAX_BODY).collect().await else {
            return fail(StatusCode::BAD_REQUEST, "request too large");
        };
        let Ok(p) = serde_json::from_slice::<app::Pair>(&body.to_bytes()) else {
            return fail(StatusCode::BAD_REQUEST, "give a code, a name and an os");
        };
        let typed = clean_code(&p.code);
        {
            let mut slot = lock(&self.pairing);
            let Some(w) = slot.as_mut().filter(|w| w.open()) else {
                slot.take();
                return fail(
                    StatusCode::FORBIDDEN,
                    "No pairing is open on this computer. Run “hopdir phone pair” there.",
                );
            };
            if !constant_time_eq(typed.as_bytes(), w.code.as_bytes()) {
                w.wrong += 1;
                let left = MAX_WRONG.saturating_sub(w.wrong);
                tracing::warn!(left, "wrong phone pairing code");
                if left == 0 {
                    slot.take();
                    return fail(
                        StatusCode::FORBIDDEN,
                        "Wrong code. Pairing is closed; start it again on the computer.",
                    );
                }
                return fail(StatusCode::FORBIDDEN, "Wrong code. Check it and try again.");
            }
            // A code works once.
            slot.take();
        }
        let token = new_token("hdh_");
        let os = match p.os.as_str() {
            "ios" | "android" => p.os.clone(),
            _ => "other".to_owned(),
        };
        let mut ps = lock(&self.phones);
        let mut next = ps.clone();
        let name = next.unique_name(&p.name);
        next.phones.push(Phone {
            name: name.clone(),
            os,
            created: now_s(),
            token_sha256: store::hash(&token),
        });
        if let Err(e) = next.save(&self.phones_file) {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
        }
        *ps = next;
        drop(ps);
        tracing::info!(phone = %name, "phone paired");
        let computer = self
            .daemon
            .upgrade()
            .and_then(|d| d.instance().self_name())
            .unwrap_or_default();
        json(
            StatusCode::OK,
            &app::Paired {
                token,
                device_name: name,
                computer,
            },
        )
    }
}

fn new_token(prefix: &str) -> String {
    let bytes: [u8; 32] = rand::rng().random();
    format!("{prefix}{}", hex::encode(bytes))
}

fn bearer(req: &Request<Incoming>) -> Option<&str> {
    req.headers()
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
}

/// A small JSON body.
async fn body<T: serde::de::DeserializeOwned>(req: Request<Incoming>) -> Option<T> {
    let b = Limited::new(req.into_body(), MAX_BODY)
        .collect()
        .await
        .ok()?;
    serde_json::from_slice(&b.to_bytes()).ok()
}

/// `id` and `offset` of `PUT` and `DELETE /v1/app/upload`.
fn upload_query(req: &Request<Incoming>) -> (String, u64) {
    let get = |name: &str| {
        req.uri()
            .query()?
            .split('&')
            .find_map(|kv| kv.strip_prefix(name)?.strip_prefix('='))
    };
    (
        get("id").unwrap_or_default().to_owned(),
        get("offset").and_then(|v| v.parse().ok()).unwrap_or(0),
    )
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        assert_eq!(show_code("K7QM4XPA"), "K7QM-4XPA");
        assert_eq!(clean_code(" k7qm-4xpa "), "K7QM4XPA");
        assert_eq!(ca_file_name("Ana's laptop"), "hopdir-Ana-s-laptop.crt");
    }
}
