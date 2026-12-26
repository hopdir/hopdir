//! The JNI interface, called by the Android app's module
//! (`com.hopdir.tunnel.Native`). The same calls as [`crate::ffi`], but
//! [`open`](Java_com_hopdir_tunnel_Native_open) waits: Kotlin calls it on a
//! thread that may.
#![allow(unsafe_code)] // JNI entry points; each use says why it holds.

use std::sync::Once;

use jni::{
    JNIEnv,
    objects::{JClass, JObject, JString},
    sys::{jboolean, jint, jstring},
};

use crate::{Computer, Links, Way, ffi};

fn text(env: &mut JNIEnv<'_>, s: &JString<'_>) -> Option<String> {
    if s.is_null() {
        return None;
    }
    env.get_string(s).ok().map(Into::into)
}

fn string(env: &JNIEnv<'_>, s: &str) -> jstring {
    // Null only when Java is out of memory, with its exception pending.
    env.new_string(s)
        .map_or(std::ptr::null_mut(), JString::into_raw)
}

/// Lets iroh ask Android which DNS servers to use. `context` is the
/// application's context. Call it before the first `open`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hopdir_tunnel_Native_start<'a>(
    env: JNIEnv<'a>,
    _: JClass<'a>,
    context: JObject<'a>,
) {
    static STARTED: Once = Once::new();
    let (Ok(vm), Ok(context)) = (env.get_java_vm(), env.new_global_ref(context)) else {
        return;
    };
    STARTED.call_once(|| {
        let raw = context.as_obj().as_raw();
        // Kept until the process ends, as the call below requires.
        std::mem::forget(context);
        // SAFETY: the Java VM and the leaked reference live as long as the
        // process, and this runs once.
        unsafe {
            iroh::dns::install_android_jni_context(vm.get_java_vm_pointer().cast(), raw.cast());
        }
    });
}

/// `hopdir_link_new_secret`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hopdir_tunnel_Native_newSecret<'a>(
    env: JNIEnv<'a>,
    _: JClass<'a>,
) -> jstring {
    string(&env, &Links::new().secret())
}

/// `hopdir_link_use`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hopdir_tunnel_Native_use<'a>(
    mut env: JNIEnv<'a>,
    _: JClass<'a>,
    secret: JString<'a>,
) -> jboolean {
    let secret = text(&mut env, &secret).unwrap_or_default();
    jboolean::from(ffi::use_secret(&secret))
}

/// `hopdir_link_key`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hopdir_tunnel_Native_key<'a>(
    env: JNIEnv<'a>,
    _: JClass<'a>,
) -> jstring {
    string(&env, &ffi::links().key())
}

/// `hopdir_link_token`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hopdir_tunnel_Native_token<'a>(
    env: JNIEnv<'a>,
    _: JClass<'a>,
) -> jstring {
    string(&env, ffi::links().token())
}

/// `hopdir_link_sign`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hopdir_tunnel_Native_sign<'a>(
    mut env: JNIEnv<'a>,
    _: JClass<'a>,
    message: JString<'a>,
) -> jstring {
    let message = text(&mut env, &message).unwrap_or_default();
    string(&env, &ffi::links().sign(message.as_bytes()))
}

/// `hopdir_link_trust`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hopdir_tunnel_Native_trust<'a>(
    mut env: JNIEnv<'a>,
    _: JClass<'a>,
    keeper: JString<'a>,
    input: JString<'a>,
) -> jstring {
    let keeper = text(&mut env, &keeper);
    let input = text(&mut env, &input).unwrap_or_default();
    string(&env, &ffi::links().trust(keeper.as_deref(), &input))
}

/// Connects and answers with the local port, or throws an `IOException`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hopdir_tunnel_Native_open<'a>(
    mut env: JNIEnv<'a>,
    _: JClass<'a>,
    node: JString<'a>,
    relay: JString<'a>,
    addresses: JString<'a>,
) -> jint {
    let node = text(&mut env, &node).unwrap_or_default();
    let relay = text(&mut env, &relay);
    let addresses = text(&mut env, &addresses).unwrap_or_default();
    let opened = Computer::new(&node, relay.as_deref(), addresses.lines())
        .and_then(|c| ffi::runtime()?.block_on(ffi::links().open(c)));
    match opened {
        Ok(port) => port.into(),
        Err(e) => {
            let _ = env.throw_new("java/io/IOException", e.to_string());
            0
        }
    }
}

/// `hopdir_link_close`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hopdir_tunnel_Native_close<'a>(
    _: JNIEnv<'a>,
    _: JClass<'a>,
    port: jint,
) {
    if let Ok(port) = u16::try_from(port) {
        ffi::links().close(port);
    }
}

/// `hopdir_link_way`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hopdir_tunnel_Native_way<'a>(
    _: JNIEnv<'a>,
    _: JClass<'a>,
    port: jint,
) -> jint {
    let way = u16::try_from(port).ok().and_then(|p| ffi::links().way(p));
    Way::number(way)
}

/// `hopdir_link_network_changed`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hopdir_tunnel_Native_networkChanged<'a>(
    _: JNIEnv<'a>,
    _: JClass<'a>,
) {
    ffi::hopdir_link_network_changed();
}
