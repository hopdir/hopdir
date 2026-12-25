//! The C interface (`include/hopdir_phone_link.h`), called by the Swift
//! module of the apps. One set of links and one runtime per process.
#![allow(unsafe_code)] // C strings and a callback; each use says why it holds.

use std::{
    ffi::{CStr, CString, c_char, c_void},
    sync::OnceLock,
};

use tokio::runtime::Runtime;

use crate::{Computer, LinkError, Links};

fn links() -> &'static Links {
    static LINKS: OnceLock<Links> = OnceLock::new();
    LINKS.get_or_init(Links::new)
}

fn runtime() -> Result<&'static Runtime, LinkError> {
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

/// This process's public key, hex. Free it with [`hopdir_link_free`].
#[unsafe(no_mangle)]
pub extern "C" fn hopdir_link_key() -> *mut c_char {
    CString::new(links().key()).unwrap_or_default().into_raw()
}

/// Frees a string from this library.
///
/// # Safety
/// `s` is null or came from [`hopdir_link_key`], and is not used again.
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

/// Whether the link at the local `port` runs on a direct path now: 1 if so,
/// 0 if it goes through the relay, -1 if there is no such link.
#[unsafe(no_mangle)]
pub extern "C" fn hopdir_link_is_direct(port: u16) -> i32 {
    links().is_direct(port).map_or(-1, i32::from)
}

/// The app came to the front, or the network changed.
#[unsafe(no_mangle)]
pub extern "C" fn hopdir_link_network_changed() {
    if let Ok(rt) = runtime() {
        rt.spawn(links().network_changed());
    }
}
