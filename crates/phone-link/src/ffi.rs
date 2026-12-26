//! The C interface (`include/hopdir_phone_link.h`), called by the Swift
//! module of the apps. One set of links and one runtime per process. The links
//! start with a key of no use; the app gives the one it keeps.
#![allow(unsafe_code)] // C strings and a callback; each use says why it holds.

use std::{
    ffi::{CStr, CString, c_char, c_void},
    net::IpAddr,
    sync::{Arc, OnceLock, PoisonError, RwLock},
};

use tokio::runtime::Runtime;

use crate::{Computer, LinkError, Links, Way};

fn current() -> &'static RwLock<Arc<Links>> {
    static LINKS: OnceLock<RwLock<Arc<Links>>> = OnceLock::new();
    LINKS.get_or_init(|| RwLock::new(Arc::new(Links::new())))
}

pub(crate) fn links() -> Arc<Links> {
    Arc::clone(&current().read().unwrap_or_else(PoisonError::into_inner))
}

/// Uses the key `secret` from now on; false if it is not one.
pub(crate) fn use_secret(secret: &str) -> bool {
    let Some(new) = Links::from_secret(secret) else {
        return false;
    };
    let mut slot = current().write().unwrap_or_else(PoisonError::into_inner);
    if slot.key() != new.key() {
        *slot = Arc::new(new);
    }
    true
}

fn string(s: &str) -> *mut c_char {
    CString::new(s).unwrap_or_default().into_raw()
}

pub(crate) fn runtime() -> Result<&'static Runtime, LinkError> {
    static RUNTIME: OnceLock<Result<Runtime, String>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("hopdir-link")
                .enable_all()
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| LinkError::Local(e.clone()))
}

/// Told once how [`hopdir_link_open`] ended: the local port, or 0 and why
/// (valid during the call only). Called on a thread of this library.
pub type Done = unsafe extern "C" fn(context: *mut c_void, port: u16, error: *const c_char);

struct Callback {
    done: Done,
    context: *mut c_void,
}

// SAFETY: the header requires `context` to be usable from any thread, and it
// is only handed back, once.
unsafe impl Send for Callback {}

impl Callback {
    fn call(self, result: Result<u16, LinkError>) {
        let (port, error) = match result {
            Ok(port) => (port, None),
            Err(e) => (0, Some(CString::new(e.to_string()).unwrap_or_default())),
        };
        let error = error.as_ref().map_or(std::ptr::null(), |e| e.as_ptr());
        // SAFETY: the caller gave a valid function; `error` outlives the call.
        unsafe { (self.done)(self.context, port, error) }
    }
}

/// # Safety
/// `s` is null or a C string that stays valid for the call.
unsafe fn text(s: *const c_char) -> Option<String> {
    if s.is_null() {
        return None;
    }
    // SAFETY: not null, and the caller's promise.
    let s = unsafe { CStr::from_ptr(s) };
    s.to_str().ok().map(str::to_owned)
}

/// A new secret key, hex, for the device's secure storage. It is not in use
/// before [`hopdir_link_use`]. Free it with [`hopdir_link_free`].
#[unsafe(no_mangle)]
pub extern "C" fn hopdir_link_new_secret() -> *mut c_char {
    string(&Links::new().secret())
}

/// Uses the key `secret` from now on: 1, or 0 if it is not one. Another key
/// than before closes every link.
///
/// # Safety
/// `secret` is null or a valid C string during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopdir_link_use(secret: *const c_char) -> i32 {
    // SAFETY: the caller's promise.
    let secret = unsafe { text(secret) };
    i32::from(secret.is_some_and(|s| use_secret(&s)))
}

/// The public key in use, hex. Free it with [`hopdir_link_free`].
#[unsafe(no_mangle)]
pub extern "C" fn hopdir_link_key() -> *mut c_char {
    string(&links().key())
}

/// The bearer token of requests over the links. Free it with
/// [`hopdir_link_free`].
#[unsafe(no_mangle)]
pub extern "C" fn hopdir_link_token() -> *mut c_char {
    string(links().token())
}

/// The signature of `message` with the key in use, hex. Free it with
/// [`hopdir_link_free`].
///
/// # Safety
/// `message` is null or a valid C string during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopdir_link_sign(message: *const c_char) -> *mut c_char {
    // SAFETY: the caller's promise.
    let message = unsafe { text(message) }.unwrap_or_default();
    string(&links().sign(message.as_bytes()))
}

/// One step of confirming devices ([`Links::trust`]), JSON in and out;
/// `keeper` is null the first time. Free it with [`hopdir_link_free`].
///
/// # Safety
/// The strings are null or valid C strings during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopdir_link_trust(
    keeper: *const c_char,
    input: *const c_char,
) -> *mut c_char {
    // SAFETY: the caller's promise for each.
    let (keeper, input) = unsafe { (text(keeper), text(input)) };
    string(&links().trust(keeper.as_deref(), &input.unwrap_or_default()))
}

/// Frees a string from this library.
///
/// # Safety
/// `s` is null or came from this library, and is not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopdir_link_free(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: made by `CString::into_raw`, freed once.
        drop(unsafe { CString::from_raw(s) });
    }
}

/// Links to the computer with the key `node`, through `relay` (may be null)
/// and `addresses` (one per line, may be null), and tells `done`.
///
/// # Safety
/// The strings are null or valid C strings during the call; `done` may be
/// called with `context` later, from another thread, once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopdir_link_open(
    node: *const c_char,
    relay: *const c_char,
    addresses: *const c_char,
    context: *mut c_void,
    done: Done,
) {
    // SAFETY: the caller's promise for each.
    let (node, relay, addresses) = unsafe { (text(node), text(relay), text(addresses)) };
    let callback = Callback { done, context };
    let computer = Computer::new(
        node.as_deref().unwrap_or_default(),
        relay.as_deref(),
        addresses.as_deref().unwrap_or_default().lines(),
    );
    match (runtime(), computer) {
        (Ok(rt), Ok(computer)) => {
            rt.spawn(async move {
                let result = links().open(computer).await;
                callback.call(result);
            });
        }
        (Err(e), _) | (_, Err(e)) => callback.call(Err(e)),
    }
}

/// Closes the link at the local `port`; nothing happens if there is none.
#[unsafe(no_mangle)]
pub extern "C" fn hopdir_link_close(port: u16) {
    links().close(port);
}

/// How the link at the local `port` runs now: 0 through the relay, 1
/// directly, 2 directly on one network, -1 if there is no such link.
#[unsafe(no_mangle)]
pub extern "C" fn hopdir_link_way(port: u16) -> i32 {
    Way::number(links().way(port))
}

/// Serves `path` of the link at the local `port` to a TV on the network where
/// this device has the address `on` ([`Links::share`]). The address for the
/// player, to be completed with a name, or null if it cannot. Waits a moment
/// for a socket, nothing more. Free it with [`hopdir_link_free`].
///
/// # Safety
/// The strings are null or valid C strings during the call. Not to be called
/// from a callback of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hopdir_link_share(
    port: u16,
    path: *const c_char,
    on: *const c_char,
) -> *mut c_char {
    // SAFETY: the caller's promise for each.
    let (path, on) = unsafe { (text(path), text(on)) };
    let on = on.and_then(|a| a.parse::<IpAddr>().ok());
    let (Ok(rt), Some(path), Some(on)) = (runtime(), path, on) else {
        return std::ptr::null_mut();
    };
    match rt.block_on(links().share(port, &path, on)) {
        Ok(url) => string(&url),
        Err(e) => {
            tracing::info!(error = %e, "cannot share a video");
            std::ptr::null_mut()
        }
    }
}

/// Ends the share, if there is one.
#[unsafe(no_mangle)]
pub extern "C" fn hopdir_link_unshare() {
    links().unshare();
}

/// The app came to the front, or the network changed.
#[unsafe(no_mangle)]
pub extern "C" fn hopdir_link_network_changed() {
    if let Ok(rt) = runtime() {
        rt.spawn(async { links().network_changed().await });
    }
}
