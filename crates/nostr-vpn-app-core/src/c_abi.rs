#[cfg(any(target_os = "android", target_os = "ios"))]
use std::ffi::c_void;
#[cfg(not(target_os = "android"))]
use std::ffi::{CStr, CString, c_char};
#[cfg(any(
    target_os = "android",
    target_os = "ios",
    test,
    all(
        feature = "updater",
        not(any(target_os = "android", target_os = "ios"))
    )
))]
use std::panic;
#[cfg(any(target_os = "android", target_os = "ios", test))]
use std::panic::AssertUnwindSafe;
use std::ptr;
use std::sync::Arc;
#[cfg(target_os = "android")]
use std::sync::OnceLock;

use anyhow::{Context, Result, anyhow};
use image::ImageReader;
#[cfg(target_os = "android")]
use jni::JNIEnv;
#[cfg(target_os = "android")]
use jni::objects::{GlobalRef, JClass, JObject, JString};
#[cfg(target_os = "android")]
use jni::sys::{jboolean, jint, jlong, jstring};
#[cfg(all(feature = "updater", not(target_os = "android")))]
use nostr_vpn_core::updater::{
    ProductUpdateMode, ProductUpdateResult, ProductUpdateSource, check_product_update_blocking,
    check_product_update_blocking_with_config, download_product_update_blocking,
    download_product_update_blocking_with_config,
};
use qrcode::QrCode;
use serde::Serialize;

#[cfg(any(target_os = "ios", test))]
use crate::mobile_tunnel::tunnel_provider_options_config_json;
#[cfg(any(target_os = "android", target_os = "ios", test))]
use crate::mobile_tunnel::{MobileTunnel, mobile_debug_log, tunnel_config_json};
use crate::{FfiApp, NativeAppAction, NativeAppState};

pub struct NvpnAppHandle {
    app: Arc<FfiApp>,
}

#[cfg(any(target_os = "android", target_os = "ios", test))]
pub struct NvpnMobileTunnelHandle {
    tunnel: MobileTunnel,
}

#[cfg(any(target_os = "android", target_os = "ios", test))]
include!("c_abi/mobile_network.rs");
#[cfg(any(target_os = "ios", test))]
include!("c_abi/lan_discovery.rs");
#[cfg(target_os = "ios")]
include!("c_abi/ios_packet_flow.rs");

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct QrMatrixResult {
    width: usize,
    cells: Vec<bool>,
    error: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct QrDecodeResult {
    value: String,
    error: String,
}

#[cfg(all(feature = "updater", not(target_os = "android")))]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateJsonError {
    error: String,
}

#[cfg(not(target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "C" fn nostr_vpn_app_new(
    data_dir: *const c_char,
    app_version: *const c_char,
) -> *mut NvpnAppHandle {
    let data_dir = c_string_lossy(data_dir);
    let app_version = c_string_lossy(app_version);
    Box::into_raw(Box::new(NvpnAppHandle {
        app: FfiApp::new(data_dir, app_version),
    }))
}

/// # Safety
///
/// `handle` must be null or a pointer returned by `nostr_vpn_app_new` that has not already been
/// freed.
#[cfg(not(target_os = "android"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nostr_vpn_app_free(handle: *mut NvpnAppHandle) {
    if handle.is_null() {
        return;
    }
    unsafe {
        drop(Box::from_raw(handle));
    }
}

#[cfg(not(target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "C" fn nostr_vpn_app_state_json(handle: *const NvpnAppHandle) -> *mut c_char {
    let state = app_from_handle(handle).map_or_else(
        |error| error_state(error.to_string()),
        |handle| handle.app.state(),
    );
    json_string(&state)
}

#[cfg(not(target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "C" fn nostr_vpn_app_refresh_json(handle: *const NvpnAppHandle) -> *mut c_char {
    let state = app_from_handle(handle).map_or_else(
        |error| error_state(error.to_string()),
        |handle| handle.app.refresh(),
    );
    json_string(&state)
}

#[cfg(not(target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "C" fn nostr_vpn_app_dispatch_json(
    handle: *const NvpnAppHandle,
    action_json: *const c_char,
) -> *mut c_char {
    let state = app_from_handle(handle).map_or_else(
        |error| error_state(error.to_string()),
        |handle| {
            let action_json = c_string_lossy(action_json);
            match serde_json::from_str::<NativeAppAction>(&action_json) {
                Ok(action) => handle.app.dispatch(action),
                Err(error) => {
                    let mut state = handle.app.state();
                    state.error = format!("invalid native action JSON: {error}");
                    state
                }
            }
        },
    );
    json_string(&state)
}

#[cfg(not(target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "C" fn nostr_vpn_qr_matrix_json(text: *const c_char) -> *mut c_char {
    let result = qr_matrix(&c_string_lossy(text)).unwrap_or_else(|error| QrMatrixResult {
        width: 0,
        cells: Vec::new(),
        error: error.to_string(),
    });
    json_string(&result)
}

#[cfg(not(target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "C" fn nostr_vpn_decode_qr_image_json(path: *const c_char) -> *mut c_char {
    let result = decode_qr_image(&c_string_lossy(path)).map_or_else(
        |error| QrDecodeResult {
            value: String::new(),
            error: error.to_string(),
        },
        |value| QrDecodeResult {
            value,
            error: String::new(),
        },
    );
    json_string(&result)
}

#[cfg(any(target_os = "ios", test))]
#[unsafe(no_mangle)]
pub extern "C" fn nostr_vpn_mobile_tunnel_config_json(data_dir: *const c_char) -> *mut c_char {
    let config_json = tunnel_config_json(&c_string_lossy(data_dir));
    json_raw_string(&config_json)
}

#[cfg(any(target_os = "ios", test))]
#[unsafe(no_mangle)]
pub extern "C" fn nostr_vpn_mobile_tunnel_provider_options_config_json(
    data_dir: *const c_char,
) -> *mut c_char {
    let config_json = tunnel_provider_options_config_json(&c_string_lossy(data_dir));
    json_raw_string(&config_json)
}

/// # Safety
///
/// `handle` must be a live mobile tunnel handle.
#[cfg(any(target_os = "ios", test))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nostr_vpn_mobile_tunnel_runtime_state_json(
    handle: *const NvpnMobileTunnelHandle,
) -> *mut c_char {
    if handle.is_null() {
        return json_raw_string(r#"{"error":"mobile tunnel stopped"}"#);
    }
    let tunnel = unsafe { &*handle };
    match tunnel.tunnel.runtime_state_json() {
        Ok(json) => json_raw_string(&json),
        Err(error) => {
            let json = serde_json::json!({ "error": error.to_string() }).to_string();
            json_raw_string(&json)
        }
    }
}

/// # Safety
///
/// `handle` must be a live mobile tunnel handle.
#[cfg(any(target_os = "ios", test))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nostr_vpn_mobile_tunnel_take_app_config_toml(
    handle: *const NvpnMobileTunnelHandle,
) -> *mut c_char {
    if handle.is_null() {
        return json_raw_string("");
    }
    let tunnel = unsafe { &*handle };
    match tunnel.tunnel.take_app_config_toml() {
        Ok(toml) => json_raw_string(&toml),
        Err(error) => json_raw_string(&format!("# failed to read mobile app config: {error}\n")),
    }
}

/// Acknowledges that the containing app durably persisted the exact config
/// returned by `nostr_vpn_mobile_tunnel_take_app_config_toml`.
///
/// # Safety
///
/// `handle` must be a live mobile tunnel handle and `expected_toml` must be a
/// valid NUL-terminated C string.
#[cfg(any(target_os = "ios", test))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nostr_vpn_mobile_tunnel_ack_app_config_toml(
    handle: *const NvpnMobileTunnelHandle,
    expected_toml: *const c_char,
) -> bool {
    if handle.is_null() {
        return false;
    }
    let tunnel = unsafe { &*handle };
    let expected_toml = c_string_lossy(expected_toml);
    tunnel
        .tunnel
        .acknowledge_app_config_toml(&expected_toml)
        .unwrap_or(false)
}

#[cfg(any(target_os = "ios", test))]
#[unsafe(no_mangle)]
pub extern "C" fn nostr_vpn_mobile_tunnel_new(
    config_json: *const c_char,
) -> *mut NvpnMobileTunnelHandle {
    let config_json = c_string_lossy(config_json);
    start_mobile_tunnel_handle(&config_json)
}

#[cfg(all(feature = "updater", not(target_os = "android")))]
#[unsafe(no_mangle)]
pub extern "C" fn nostr_vpn_update_check_json(
    current_version: *const c_char,
    mode: *const c_char,
    source: *const c_char,
) -> *mut c_char {
    let result = check_product_update_blocking(
        &c_string_lossy(current_version),
        parse_update_mode(&c_string_lossy(mode)),
        parse_update_source(&c_string_lossy(source)),
    );
    update_result_json(result)
}

#[cfg(all(feature = "updater", not(target_os = "android")))]
#[unsafe(no_mangle)]
pub extern "C" fn nostr_vpn_update_check_with_config_json(
    current_version: *const c_char,
    mode: *const c_char,
    source: *const c_char,
    config_path: *const c_char,
) -> *mut c_char {
    let config_path = c_string_lossy(config_path);
    let result = check_product_update_blocking_with_config(
        &c_string_lossy(current_version),
        parse_update_mode(&c_string_lossy(mode)),
        parse_update_source(&c_string_lossy(source)),
        Some(std::path::Path::new(&config_path)),
    );
    update_result_json(result)
}

#[cfg(all(feature = "updater", not(target_os = "android")))]
#[unsafe(no_mangle)]
pub extern "C" fn nostr_vpn_update_download_json(
    current_version: *const c_char,
    mode: *const c_char,
    source: *const c_char,
    download_dir: *const c_char,
) -> *mut c_char {
    let download_dir = c_string_lossy(download_dir);
    let download_dir =
        (!download_dir.trim().is_empty()).then(|| std::path::Path::new(&download_dir));
    let result = download_product_update_blocking(
        &c_string_lossy(current_version),
        parse_update_mode(&c_string_lossy(mode)),
        parse_update_source(&c_string_lossy(source)),
        download_dir,
    );
    update_result_json(result)
}

#[cfg(all(feature = "updater", not(target_os = "android")))]
#[unsafe(no_mangle)]
pub extern "C" fn nostr_vpn_update_download_with_config_json(
    current_version: *const c_char,
    mode: *const c_char,
    source: *const c_char,
    download_dir: *const c_char,
    config_path: *const c_char,
) -> *mut c_char {
    let download_dir = c_string_lossy(download_dir);
    let download_dir =
        (!download_dir.trim().is_empty()).then(|| std::path::Path::new(&download_dir));
    let config_path = c_string_lossy(config_path);
    let result = download_product_update_blocking_with_config(
        &c_string_lossy(current_version),
        parse_update_mode(&c_string_lossy(mode)),
        parse_update_source(&c_string_lossy(source)),
        download_dir,
        Some(std::path::Path::new(&config_path)),
    );
    update_result_json(result)
}

/// Run a desktop update action (`view`, `resume`, `install`, `retry` or a
/// fallback) and return the view JSON for the shell to render.
#[cfg(all(
    feature = "updater",
    not(any(target_os = "android", target_os = "ios"))
))]
#[unsafe(no_mangle)]
pub extern "C" fn nostr_vpn_desktop_update_json(
    action: *const c_char,
    request_json: *const c_char,
) -> *mut c_char {
    let action = c_string_lossy(action);
    let request_json = c_string_lossy(request_json);
    let json =
        panic::catch_unwind(|| crate::desktop_update::desktop_update_json(&action, &request_json))
            .unwrap_or_else(|_| "{}".to_string());
    into_c_string(&json)
}

/// # Safety
///
/// `handle` must be null or a pointer returned by `nostr_vpn_mobile_tunnel_new` that has not
/// already been freed.
#[cfg(any(target_os = "ios", test))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nostr_vpn_mobile_tunnel_free(handle: *mut NvpnMobileTunnelHandle) {
    if handle.is_null() {
        return;
    }
    unsafe {
        drop(Box::from_raw(handle));
    }
}

#[cfg(target_os = "android")]
fn reject_unattached_mobile_tun_fd(fd: std::os::raw::c_int) {
    unsafe {
        libc::close(fd);
    }
}

/// Resolved IPv4 `/32` route for the userspace WG upstream UDP endpoint.
/// iOS adds this to `NEIPv4Settings.excludedRoutes` so encrypted UDP
/// continues to escape after the packet tunnel installs `0.0.0.0/0`.
/// Returns an empty string when WG upstream is not running or resolved
/// to an IPv6 endpoint.
///
/// # Safety
///
/// `handle` must be a live mobile tunnel handle.
#[cfg(any(target_os = "ios", test))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nostr_vpn_mobile_tunnel_wg_excluded_route(
    handle: *const NvpnMobileTunnelHandle,
) -> *mut c_char {
    if handle.is_null() {
        return json_raw_string("");
    }
    let tunnel = unsafe { &*handle };
    json_raw_string(
        &tunnel
            .tunnel
            .wg_upstream_excluded_route()
            .unwrap_or_default(),
    )
}

/// # Safety
///
/// `value` must be null or a pointer returned by this library that has not already been freed.
#[cfg(not(target_os = "android"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nostr_vpn_string_free(value: *mut c_char) {
    if value.is_null() {
        return;
    }
    unsafe {
        drop(CString::from_raw(value));
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_nostrvpn_app_core_NativeCore_initializeAndroidContext(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
    context: JObject<'_>,
) {
    static ANDROID_CONTEXT: OnceLock<Option<GlobalRef>> = OnceLock::new();
    ANDROID_CONTEXT.get_or_init(|| match env.new_global_ref(&context) {
        Ok(global) => {
            let Ok(vm) = env.get_java_vm() else {
                return None;
            };
            unsafe {
                ndk_context::initialize_android_context(
                    vm.get_java_vm_pointer() as *mut c_void,
                    global.as_obj().as_raw() as *mut c_void,
                );
            }
            Some(global)
        }
        Err(_) => None,
    });
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_nostrvpn_app_core_NativeCore_appNew(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    data_dir: JString<'_>,
    app_version: JString<'_>,
) -> jlong {
    let data_dir = jni_string_lossy(&mut env, &data_dir);
    let app_version = jni_string_lossy(&mut env, &app_version);
    Box::into_raw(Box::new(NvpnAppHandle {
        app: FfiApp::new(data_dir, app_version),
    })) as jlong
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_nostrvpn_app_core_NativeCore_appFree(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) {
    if handle == 0 {
        return;
    }
    unsafe {
        drop(Box::from_raw(handle as *mut NvpnAppHandle));
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_nostrvpn_app_core_NativeCore_stateJson(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) -> jstring {
    jni_state_json(env, handle, |handle| handle.app.state())
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_nostrvpn_app_core_NativeCore_refreshJson(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) -> jstring {
    jni_state_json(env, handle, |handle| handle.app.refresh())
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_nostrvpn_app_core_NativeCore_dispatchJson(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
    action_json: JString<'_>,
) -> jstring {
    let state = app_from_jlong(handle).map_or_else(
        |error| error_state(error.to_string()),
        |handle| {
            let action_json = jni_string_lossy(&mut env, &action_json);
            match serde_json::from_str::<NativeAppAction>(&action_json) {
                Ok(action) => handle.app.dispatch(action),
                Err(error) => {
                    let mut state = handle.app.state();
                    state.error = format!("invalid native action JSON: {error}");
                    state
                }
            }
        },
    );
    jni_json_string(env, &state)
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_nostrvpn_app_core_NativeCore_qrMatrixJson(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    text: JString<'_>,
) -> jstring {
    let text = jni_string_lossy(&mut env, &text);
    let result = qr_matrix(&text).unwrap_or_else(|error| QrMatrixResult {
        width: 0,
        cells: Vec::new(),
        error: error.to_string(),
    });
    jni_json_string(env, &result)
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_nostrvpn_app_core_NativeCore_decodeQrImageJson(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    path: JString<'_>,
) -> jstring {
    let path = jni_string_lossy(&mut env, &path);
    let result = decode_qr_image(&path).map_or_else(
        |error| QrDecodeResult {
            value: String::new(),
            error: error.to_string(),
        },
        |value| QrDecodeResult {
            value,
            error: String::new(),
        },
    );
    jni_json_string(env, &result)
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_nostrvpn_app_core_NativeCore_mobileTunnelConfigJson(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    data_dir: JString<'_>,
) -> jstring {
    let data_dir = jni_string_lossy(&mut env, &data_dir);
    jni_raw_string(env, tunnel_config_json(&data_dir))
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_nostrvpn_app_core_NativeCore_mobileTunnelNew(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    config_json: JString<'_>,
) -> jlong {
    let config_json = jni_string_lossy(&mut env, &config_json);
    start_mobile_tunnel_handle(&config_json) as jlong
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_nostrvpn_app_core_NativeCore_mobileTunnelFree(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) {
    if handle == 0 {
        return;
    }
    unsafe {
        drop(Box::from_raw(handle as *mut NvpnMobileTunnelHandle));
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_nostrvpn_app_core_NativeCore_mobileTunnelAttachTunFd(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
    fd: jint,
) -> jboolean {
    if fd < 0 {
        return 0;
    }
    let Some(tunnel) = tunnel_from_jlong(handle) else {
        reject_unattached_mobile_tun_fd(fd);
        return 0;
    };
    u8::from(tunnel.tunnel.attach_tun_fd(fd).is_ok())
}

/// Returns the raw fd of the userspace WG upstream UDP socket so the
/// VpnService can call `protect(fd)` on it. Returns -1 when WG
/// upstream isn't running on this tunnel.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_nostrvpn_app_core_NativeCore_mobileTunnelWgSocketFd(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) -> jint {
    let Some(tunnel) = tunnel_from_jlong(handle) else {
        return -1;
    };
    tunnel.tunnel.wg_upstream_socket_fd()
}

#[cfg(not(target_os = "android"))]
fn app_from_handle<'a>(handle: *const NvpnAppHandle) -> Result<&'a NvpnAppHandle> {
    if handle.is_null() {
        return Err(anyhow!("native app handle is null"));
    }
    Ok(unsafe { &*handle })
}

#[cfg(target_os = "android")]
fn app_from_jlong<'a>(handle: jlong) -> Result<&'a NvpnAppHandle> {
    if handle == 0 {
        return Err(anyhow!("native app handle is null"));
    }
    Ok(unsafe { &*(handle as *const NvpnAppHandle) })
}

#[cfg(target_os = "android")]
fn tunnel_from_jlong<'a>(handle: jlong) -> Option<&'a NvpnMobileTunnelHandle> {
    if handle == 0 {
        return None;
    }
    Some(unsafe { &*(handle as *const NvpnMobileTunnelHandle) })
}

#[cfg(not(target_os = "android"))]
fn c_string_lossy(value: *const c_char) -> String {
    if value.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(value) }
        .to_string_lossy()
        .into_owned()
}

#[cfg(target_os = "android")]
fn jni_string_lossy(env: &mut JNIEnv<'_>, value: &JString<'_>) -> String {
    env.get_string(value).map_or_else(
        |_| String::new(),
        |value| value.to_string_lossy().into_owned(),
    )
}

#[cfg(target_os = "android")]
fn jni_state_json(
    env: JNIEnv<'_>,
    handle: jlong,
    state: impl FnOnce(&NvpnAppHandle) -> NativeAppState,
) -> jstring {
    let state = app_from_jlong(handle).map_or_else(
        |error| error_state(error.to_string()),
        |handle| state(handle),
    );
    jni_json_string(env, &state)
}

#[cfg(target_os = "android")]
fn jni_json_string(env: JNIEnv<'_>, value: &impl Serialize) -> jstring {
    let json =
        serde_json::to_string(value).unwrap_or_else(|error| format!(r#"{{"error":"{error}"}}"#));
    jni_raw_string(env, json)
}

#[cfg(target_os = "android")]
fn jni_raw_string(env: JNIEnv<'_>, value: String) -> jstring {
    env.new_string(value)
        .map_or(ptr::null_mut(), |value| value.into_raw())
}

#[cfg(any(target_os = "android", target_os = "ios", test))]
fn start_mobile_tunnel_handle(config_json: &str) -> *mut NvpnMobileTunnelHandle {
    mobile_debug_log("mobile tunnel start enter");
    match panic::catch_unwind(AssertUnwindSafe(|| MobileTunnel::start(config_json))) {
        Ok(Ok(tunnel)) => {
            mobile_debug_log("mobile tunnel start success");
            Box::into_raw(Box::new(NvpnMobileTunnelHandle { tunnel }))
        }
        Ok(Err(error)) => {
            mobile_debug_log(format!("mobile tunnel start error: {error:#}"));
            ptr::null_mut()
        }
        Err(payload) => {
            mobile_debug_log(format!(
                "mobile tunnel start panic: {}",
                panic_payload_message(&payload)
            ));
            ptr::null_mut()
        }
    }
}

#[cfg(not(target_os = "android"))]
fn json_string(value: &impl Serialize) -> *mut c_char {
    match serde_json::to_string(value) {
        Ok(json) => into_c_string(&json),
        Err(error) => into_c_string(&format!(r#"{{"error":"{error}"}}"#)),
    }
}

#[cfg(any(target_os = "ios", test))]
fn json_raw_string(value: &str) -> *mut c_char {
    into_c_string(value)
}

#[cfg(all(feature = "updater", not(target_os = "android")))]
fn update_result_json(result: Result<ProductUpdateResult>) -> *mut c_char {
    match result {
        Ok(result) => json_string(&result),
        Err(error) => json_string(&UpdateJsonError {
            error: error.to_string(),
        }),
    }
}

#[cfg(all(feature = "updater", not(target_os = "android")))]
fn parse_update_mode(value: &str) -> ProductUpdateMode {
    if value.eq_ignore_ascii_case("app") {
        ProductUpdateMode::App
    } else {
        ProductUpdateMode::Cli
    }
}

#[cfg(all(feature = "updater", not(target_os = "android")))]
fn parse_update_source(value: &str) -> ProductUpdateSource {
    if value.eq_ignore_ascii_case("github") {
        ProductUpdateSource::Github
    } else if value.eq_ignore_ascii_case("hashtree") || value.eq_ignore_ascii_case("htree") {
        ProductUpdateSource::Hashtree
    } else {
        ProductUpdateSource::Auto
    }
}

#[cfg(not(target_os = "android"))]
fn into_c_string(value: &str) -> *mut c_char {
    match CString::new(value.replace('\0', "")) {
        Ok(value) => value.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

fn error_state(error: String) -> NativeAppState {
    NativeAppState {
        error,
        ..NativeAppState::default()
    }
}

fn qr_matrix(text: &str) -> Result<QrMatrixResult> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(QrMatrixResult {
            width: 0,
            cells: Vec::new(),
            error: String::new(),
        });
    }

    let code = QrCode::new(trimmed.as_bytes()).context("failed to encode QR text")?;
    let width = code.width();
    let cells = code
        .to_colors()
        .into_iter()
        .map(|color| matches!(color, qrcode::Color::Dark))
        .collect();
    Ok(QrMatrixResult {
        width,
        cells,
        error: String::new(),
    })
}

fn decode_qr_image(path: &str) -> Result<String> {
    let image = ImageReader::open(path)
        .with_context(|| format!("failed to open QR image {path}"))?
        .decode()
        .with_context(|| format!("failed to decode QR image {path}"))?
        .to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(image);
    let grids = prepared.detect_grids();
    for grid in grids {
        let (_, content) = grid.decode().context("failed to read QR payload")?;
        let trimmed = content.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    Err(anyhow!("no QR code found in image"))
}

#[cfg(any(target_os = "android", target_os = "ios", test))]
fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

#[cfg(test)]
mod tests;
