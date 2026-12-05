//! Zero-dependency native Microsoft Edge WebView2 host for RustKVM.
//!
//! Dynamically loads the pre-installed Windows 10/11 system Edge WebView2 runtime
//! (`EmbeddedBrowserWebView.dll`) directly — keeping `rust-kvm.exe` a single standalone
//! binary with zero bundled loader DLLs while unlocking full Chromium Per-Monitor DPI
//! vector layout, crisp typography, smooth transitions, and zero control misalignment.

#![cfg(windows)]

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::win32::{self, RECT};

const S_OK: i32 = 0;
const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
const COINIT_APARTMENTTHREADED: u32 = 0x2;
const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Guid {
    d1: u32,
    d2: u16,
    d3: u16,
    d4: [u8; 8],
}

const IID_IUNKNOWN: Guid = Guid {
    d1: 0x0000_0000,
    d2: 0x0000,
    d3: 0x0000,
    d4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

// ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler: 4E8A3389-C9D8-4BD2-B6B5-124FEE6CC14D
const IID_ENV_COMPLETED: Guid = Guid {
    d1: 0x4E8A_3389,
    d2: 0xC9D8,
    d3: 0x4BD2,
    d4: [0xB6, 0xB5, 0x12, 0x4F, 0xEE, 0x6C, 0xC1, 0x4D],
};

// ICoreWebView2CreateCoreWebView2ControllerCompletedHandler: 6C4819F3-C9B7-4260-8127-C9F5BDE7F68C
const IID_CTRL_COMPLETED: Guid = Guid {
    d1: 0x6C48_19F3,
    d2: 0xC9B7,
    d3: 0x4260,
    d4: [0x81, 0x27, 0xC9, 0xF5, 0xBD, 0xE7, 0xF6, 0x8C],
};

// ICoreWebView2WebMessageReceivedEventHandler: 57213F19-00E6-49FA-8E07-898EA01ECBD2
const IID_WEB_MSG_RECEIVED: Guid = Guid {
    d1: 0x5721_3F19,
    d2: 0x00E6,
    d3: 0x49FA,
    d4: [0x8E, 0x07, 0x89, 0x8E, 0xA0, 0x1E, 0xCB, 0xD2],
};

// ICoreWebView2Controller2: C979903E-D4CA-4228-92EB-47EE3FA96EAB (for put_DefaultBackgroundColor)
const IID_CONTROLLER2: Guid = Guid {
    d1: 0xC979_903E,
    d2: 0xD4CA,
    d3: 0x4228,
    d4: [0x92, 0xEB, 0x47, 0xEE, 0x3F, 0xA9, 0x6E, 0xAB],
};

// ICoreWebView2WebMessageReceivedEventArgs2: 06FC7AB7-C90C-4297-9389-33CA01CF6D5E (for get_AdditionalObjects)
const IID_WEB_MSG_RECEIVED_ARGS2: Guid = Guid {
    d1: 0x06FC_7AB7,
    d2: 0xC90C,
    d3: 0x4297,
    d4: [0x93, 0x89, 0x33, 0xCA, 0x01, 0xCF, 0x6D, 0x5E],
};

// ICoreWebView2File: F2C19559-6BC1-4583-A757-90021BE9AFEC (for get_Path)
const IID_WEBVIEW2_FILE: Guid = Guid {
    d1: 0xF2C1_9559,
    d2: 0x6BC1,
    d3: 0x4583,
    d4: [0xA7, 0x57, 0x90, 0x02, 0x1B, 0xE9, 0xAF, 0xEC],
};

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoInitializeEx(reserved: *mut c_void, coinit: u32) -> i32;
    fn CoTaskMemFree(pv: *mut c_void);
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(path: *const u16, file: isize, flags: u32) -> isize;
    fn GetProcAddress(hmod: isize, name: *const u8) -> *const c_void;
}

type CreateEnvInternalFn = unsafe extern "system" fn(
    check_running_instance: i32,
    runtime_type: u32,
    user_data_dir: *const u16,
    env_options: *mut c_void,
    handler: *mut c_void,
) -> i32;

#[inline(always)]
unsafe fn vtable_fn(obj: *mut c_void, slot: usize) -> *const c_void {
    unsafe {
        let vt = *(obj as *const *const *const c_void);
        *vt.add(slot)
    }
}

unsafe fn com_release(obj: *mut c_void) {
    if !obj.is_null() {
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(vtable_fn(obj, 2));
            let _ = f(obj);
        }
    }
}

unsafe fn com_add_ref(obj: *mut c_void) {
    if !obj.is_null() {
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(vtable_fn(obj, 1));
            let _ = f(obj);
        }
    }
}

/// Ensure the current UI thread is initialized in COM STA mode (required by WebView2).
pub fn init_com_sta() {
    unsafe {
        let _ = CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED);
    }
}

/// Locate the newest installed Microsoft Edge WebView2 runtime DLL (`EmbeddedBrowserWebView.dll`).
pub fn find_runtime_dll() -> Option<PathBuf> {
    let mut roots = vec![
        PathBuf::from(r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application"),
        PathBuf::from(r"C:\Program Files\Microsoft\EdgeWebView\Application"),
        PathBuf::from(r"C:\Program Files (x86)\Microsoft\Edge\Application"),
        PathBuf::from(r"C:\Program Files\Microsoft\Edge\Application"),
    ];
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        roots.push(Path::new(&local).join(r"Microsoft\EdgeWebView\Application"));
    }

    for root in roots {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        let mut candidates: Vec<(Vec<u32>, PathBuf)> = Vec::new();
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            let parts: Vec<u32> = name
                .split('.')
                .filter_map(|p| p.parse::<u32>().ok())
                .collect();
            if parts.len() >= 3 {
                let dll = ent.path().join(r"EBWebView\x64\EmbeddedBrowserWebView.dll");
                if dll.is_file() {
                    candidates.push((parts, dll));
                }
            }
        }
        candidates.sort_by(|a, b| b.0.cmp(&a.0));
        if let Some((_, best)) = candidates.into_iter().next() {
            return Some(best);
        }
    }
    None
}

/// Check whether the system has a usable Edge WebView2 runtime installed.
pub fn is_available() -> bool {
    find_runtime_dll().is_some()
}

/// Active WebView2 controller + core handle bound to a parent Win32 `HWND`.
pub struct WebViewHost {
    controller: *mut c_void,
    webview: *mut c_void,
    msg_token: i64,
}

impl WebViewHost {
    /// Synchronize WebView2 surface bounds to match the parent window's client rect.
    pub fn resize_to_hwnd(&self, hwnd: isize) {
        if self.controller.is_null() || hwnd == 0 {
            return;
        }
        let rc = win32::get_client_rect(hwnd);
        unsafe {
            // ICoreWebView2Controller::put_Bounds (slot 6)
            let put_bounds: unsafe extern "system" fn(*mut c_void, RECT) -> i32 =
                std::mem::transmute(vtable_fn(self.controller, 6));
            let _ = put_bounds(self.controller, rc);
        }
    }

    /// Notify WebView2 whenever the host window moves so native dropdowns stay anchored.
    pub fn notify_parent_moved(&self) {
        if self.controller.is_null() {
            return;
        }
        unsafe {
            // ICoreWebView2Controller::NotifyParentWindowPositionChanged (slot 23)
            let f: unsafe extern "system" fn(*mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(self.controller, 23));
            let _ = f(self.controller);
        }
    }

    /// Send a UTF-8 JSON payload into JS (`window.chrome.webview.addEventListener('message', ...)`).
    pub fn post_json(&self, json: &str) {
        if self.webview.is_null() {
            return;
        }
        let w = win32::to_wide(json);
        unsafe {
            // ICoreWebView2::PostWebMessageAsJson (slot 32)
            let f: unsafe extern "system" fn(*mut c_void, *const u16) -> i32 =
                std::mem::transmute(vtable_fn(self.webview, 32));
            let _ = f(self.webview, w.as_ptr());
        }
    }

    /// Execute a JavaScript snippet asynchronously inside the loaded page.
    #[allow(dead_code)]
    pub fn eval_js(&self, script: &str) {
        if self.webview.is_null() {
            return;
        }
        let w = win32::to_wide(script);
        unsafe {
            // ICoreWebView2::ExecuteScript (slot 29)
            let f: unsafe extern "system" fn(*mut c_void, *const u16, *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(self.webview, 29));
            let _ = f(self.webview, w.as_ptr(), null_mut());
        }
    }

    /// Capture a PNG screenshot of the live WebView2 page directly to `path` via `CapturePreview`.
    #[cfg(test)]
    pub fn capture_png_to_file(&self, path: &Path) -> bool {
        if self.webview.is_null() {
            return false;
        }
        #[link(name = "shlwapi")]
        unsafe extern "system" {
            fn SHCreateStreamOnFileW(
                psz_file: *const u16,
                grf_mode: u32,
                ppstm: *mut *mut c_void,
            ) -> i32;
        }
        // STGM_CREATE (0x1000) | STGM_WRITE (0x1) | STGM_SHARE_DENY_NONE (0x40)
        const STGM_WRITE_CREATE: u32 = 0x1041;
        let wpath = win32::to_wide(&path.to_string_lossy());
        let mut stream: *mut c_void = null_mut();
        let hr = unsafe { SHCreateStreamOnFileW(wpath.as_ptr(), STGM_WRITE_CREATE, &mut stream) };
        if hr != S_OK || stream.is_null() {
            return false;
        }

        let done = std::rc::Rc::new(std::cell::Cell::new(false));
        let done_cb = std::rc::Rc::clone(&done);
        let handler = CaptureCompletedHandler::new(stream, move || {
            done_cb.set(true);
        });
        unsafe {
            // ICoreWebView2::CapturePreview (slot 30): (self, imageFormat=0 PNG, stream, handler)
            let f: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(self.webview, 30));
            let hr2 = f(self.webview, 0, stream, handler as *mut c_void);
            com_release(handler as *mut c_void);
            if hr2 != S_OK {
                return false;
            }
        }
        // Pump Win32 messages briefly until CapturePreview finishes
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut msg: win32::MSG = unsafe { std::mem::zeroed() };
        while !done.get() && std::time::Instant::now() < deadline {
            unsafe {
                if PeekMessageW(&mut msg, 0, 0, 0, 1) != 0 {
                    let _ = win32::TranslateMessage(&msg);
                    let _ = win32::DispatchMessageW(&msg);
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        }
        done.get()
    }

    pub fn close(&mut self) {
        unsafe {
            if !self.webview.is_null() {
                if self.msg_token != 0 {
                    // ICoreWebView2::remove_WebMessageReceived (slot 35)
                    let rem: unsafe extern "system" fn(*mut c_void, i64) -> i32 =
                        std::mem::transmute(vtable_fn(self.webview, 35));
                    let _ = rem(self.webview, self.msg_token);
                    self.msg_token = 0;
                }
                com_release(self.webview);
                self.webview = null_mut();
            }
            if !self.controller.is_null() {
                // ICoreWebView2Controller::Close (slot 24)
                let close_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                    std::mem::transmute(vtable_fn(self.controller, 24));
                let _ = close_fn(self.controller);
                com_release(self.controller);
                self.controller = null_mut();
            }
        }
    }
}

impl Drop for WebViewHost {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
#[link(name = "user32")]
unsafe extern "system" {
    fn PeekMessageW(msg: *mut win32::MSG, hwnd: isize, min: u32, max: u32, remove: u32) -> i32;
}

// ---------------------------------------------------------------------------
// Minimal COM Callback Objects
// ---------------------------------------------------------------------------

#[repr(C)]
struct GenericHandlerVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    invoke: unsafe extern "system" fn(*mut c_void, isize, *mut c_void) -> i32,
}

#[repr(C)]
struct EnvHandler {
    vtbl: *const GenericHandlerVtbl,
    refs: AtomicU32,
    hwnd: isize,
    html: Option<String>,
    on_ready: Option<Box<dyn FnOnce(Result<WebViewHost, String>)>>,
    on_message: Option<Box<dyn Fn(String, Vec<PathBuf>)>>,
}

static ENV_VTBL: GenericHandlerVtbl = GenericHandlerVtbl {
    query_interface: env_qi,
    add_ref: env_add_ref,
    release: env_release,
    invoke: env_invoke,
};

unsafe extern "system" fn env_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if riid.is_null() || ppv.is_null() {
        return E_NOINTERFACE;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_ENV_COMPLETED {
        unsafe {
            *ppv = this;
            env_add_ref(this);
        }
        S_OK
    } else {
        unsafe { *ppv = null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "system" fn env_add_ref(this: *mut c_void) -> u32 {
    unsafe { (*(this as *mut EnvHandler)).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}

unsafe extern "system" fn env_release(this: *mut c_void) -> u32 {
    let prev = unsafe { (*(this as *mut EnvHandler)).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        unsafe {
            drop(Box::from_raw(this as *mut EnvHandler));
        }
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn env_invoke(this: *mut c_void, hr_raw: isize, env: *mut c_void) -> i32 {
    let hr = hr_raw as i32;
    let me = unsafe { &mut *(this as *mut EnvHandler) };
    if hr != S_OK || env.is_null() {
        if let Some(cb) = me.on_ready.take() {
            cb(Err(format!("WebView2 env failed: 0x{:08X}", hr as u32)));
        }
        return S_OK;
    }
    let ctrl_handler = Box::into_raw(Box::new(CtrlHandler {
        vtbl: &CTRL_VTBL,
        refs: AtomicU32::new(1),
        hwnd: me.hwnd,
        html: me.html.take().unwrap_or_default(),
        on_ready: me.on_ready.take(),
        on_message: me.on_message.take(),
    }));
    unsafe {
        // ICoreWebView2Environment::CreateCoreWebView2Controller (slot 3)
        let create_ctrl: unsafe extern "system" fn(*mut c_void, isize, *mut c_void) -> i32 =
            std::mem::transmute(vtable_fn(env, 3));
        let hr2 = create_ctrl(env, me.hwnd, ctrl_handler as *mut c_void);
        com_release(ctrl_handler as *mut c_void);
        if hr2 != S_OK {
            // Handler might already have been released if Create failed
            let _ = hr2;
        }
    }
    S_OK
}

#[repr(C)]
struct CtrlHandler {
    vtbl: *const GenericHandlerVtbl,
    refs: AtomicU32,
    hwnd: isize,
    html: String,
    on_ready: Option<Box<dyn FnOnce(Result<WebViewHost, String>)>>,
    on_message: Option<Box<dyn Fn(String, Vec<PathBuf>)>>,
}

static CTRL_VTBL: GenericHandlerVtbl = GenericHandlerVtbl {
    query_interface: ctrl_qi,
    add_ref: ctrl_add_ref,
    release: ctrl_release,
    invoke: ctrl_invoke,
};

unsafe extern "system" fn ctrl_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if riid.is_null() || ppv.is_null() {
        return E_NOINTERFACE;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_CTRL_COMPLETED {
        unsafe {
            *ppv = this;
            ctrl_add_ref(this);
        }
        S_OK
    } else {
        unsafe { *ppv = null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "system" fn ctrl_add_ref(this: *mut c_void) -> u32 {
    unsafe { (*(this as *mut CtrlHandler)).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}

unsafe extern "system" fn ctrl_release(this: *mut c_void) -> u32 {
    let prev = unsafe { (*(this as *mut CtrlHandler)).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        unsafe {
            drop(Box::from_raw(this as *mut CtrlHandler));
        }
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn ctrl_invoke(
    this: *mut c_void,
    hr_raw: isize,
    controller: *mut c_void,
) -> i32 {
    let hr = hr_raw as i32;
    let me = unsafe { &mut *(this as *mut CtrlHandler) };
    if hr != S_OK || controller.is_null() {
        if let Some(cb) = me.on_ready.take() {
            cb(Err(format!("WebView2 controller failed: 0x{:08X}", hr as u32)));
        }
        return S_OK;
    }

    unsafe {
        com_add_ref(controller);

        // Set crisp bright mist default background (#F5F7FB) on ICoreWebView2Controller2 to prevent white flash
        let qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32 =
            std::mem::transmute(vtable_fn(controller, 0));
        let mut ctrl2: *mut c_void = null_mut();
        if qi(controller, &IID_CONTROLLER2, &mut ctrl2) == S_OK && !ctrl2.is_null() {
            // ICoreWebView2Controller2::put_DefaultBackgroundColor (slot 27), COREWEBVIEW2_COLOR = {A,R,G,B} packed u32
            let put_bg: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
                std::mem::transmute(vtable_fn(ctrl2, 27));
            let col = u32::from_le_bytes([255, 245, 247, 251]); // A=255, R=245, G=247, B=251 (#F5F7FB)
            let _ = put_bg(ctrl2, col);
            com_release(ctrl2);
        }

        // Get ICoreWebView2 (slot 25)
        let get_wv: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
            std::mem::transmute(vtable_fn(controller, 25));
        let mut webview: *mut c_void = null_mut();
        if get_wv(controller, &mut webview) != S_OK || webview.is_null() {
            com_release(controller);
            if let Some(cb) = me.on_ready.take() {
                cb(Err("get_CoreWebView2 failed".into()));
            }
            return S_OK;
        }

        // Lock down browser chrome (no right-click menu, no zoom, no status bar, no devtools)
        // Note: ICoreWebView2Controller4::AllowExternalDrop defaults to TRUE and is intentionally
        // kept enabled so HTML dragover/drop can invoke postMessageWithAdditionalObjects with Files.
        let get_set: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
            std::mem::transmute(vtable_fn(webview, 3));
        let mut settings: *mut c_void = null_mut();
        if get_set(webview, &mut settings) == S_OK && !settings.is_null() {
            let put_bool = |slot: usize, val: i32| {
                let f: unsafe extern "system" fn(*mut c_void, i32) -> i32 =
                    std::mem::transmute(vtable_fn(settings, slot));
                let _ = f(settings, val);
            };
            put_bool(4, 1); // IsScriptEnabled = true
            put_bool(6, 1); // IsWebMessageEnabled = true
            put_bool(10, 0); // IsStatusBarEnabled = false
            put_bool(12, 0); // AreDevToolsEnabled = false
            put_bool(14, 0); // AreDefaultContextMenusEnabled = false
            put_bool(18, 0); // IsZoomControlEnabled = false
            com_release(settings);
        }

        // Attach WebMessageReceived handler (slot 34)
        let mut msg_token: i64 = 0;
        if let Some(on_msg) = me.on_message.take() {
            let mh = Box::into_raw(Box::new(MsgHandler {
                vtbl: &MSG_VTBL,
                refs: AtomicU32::new(1),
                on_message: on_msg,
            }));
            let add_msg: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut i64) -> i32 =
                std::mem::transmute(vtable_fn(webview, 34));
            let _ = add_msg(webview, mh as *mut c_void, &mut msg_token);
            com_release(mh as *mut c_void);
        }

        // Apply bounds + show
        let rc = win32::get_client_rect(me.hwnd);
        let put_bounds: unsafe extern "system" fn(*mut c_void, RECT) -> i32 =
            std::mem::transmute(vtable_fn(controller, 6));
        let _ = put_bounds(controller, rc);
        let put_vis: unsafe extern "system" fn(*mut c_void, i32) -> i32 =
            std::mem::transmute(vtable_fn(controller, 4));
        let _ = put_vis(controller, 1);

        // NavigateToString (slot 6)
        let whtml = win32::to_wide(&me.html);
        let nav_str: unsafe extern "system" fn(*mut c_void, *const u16) -> i32 =
            std::mem::transmute(vtable_fn(webview, 6));
        let _ = nav_str(webview, whtml.as_ptr());

        if let Some(cb) = me.on_ready.take() {
            cb(Ok(WebViewHost {
                controller,
                webview,
                msg_token,
            }));
        } else {
            let mut h = WebViewHost {
                controller,
                webview,
                msg_token,
            };
            h.close();
        }
    }
    S_OK
}

#[repr(C)]
struct MsgHandler {
    vtbl: *const GenericHandlerVtbl,
    refs: AtomicU32,
    on_message: Box<dyn Fn(String, Vec<PathBuf>)>,
}

static MSG_VTBL: GenericHandlerVtbl = GenericHandlerVtbl {
    query_interface: msg_qi,
    add_ref: msg_add_ref,
    release: msg_release,
    invoke: msg_invoke,
};

unsafe extern "system" fn msg_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if riid.is_null() || ppv.is_null() {
        return E_NOINTERFACE;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_WEB_MSG_RECEIVED {
        unsafe {
            *ppv = this;
            msg_add_ref(this);
        }
        S_OK
    } else {
        unsafe { *ppv = null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "system" fn msg_add_ref(this: *mut c_void) -> u32 {
    unsafe { (*(this as *mut MsgHandler)).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}

unsafe extern "system" fn msg_release(this: *mut c_void) -> u32 {
    let prev = unsafe { (*(this as *mut MsgHandler)).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        unsafe {
            drop(Box::from_raw(this as *mut MsgHandler));
        }
        0
    } else {
        prev - 1
    }
}

/// Extract local file paths attached via `chrome.webview.postMessageWithAdditionalObjects`
/// (`ICoreWebView2WebMessageReceivedEventArgs2::get_AdditionalObjects` -> `ICoreWebView2File::get_Path`).
/// Gracefully returns an empty `Vec` on older WebView2 runtimes or messages without attached files.
unsafe fn extract_additional_file_paths(args: *mut c_void) -> Vec<PathBuf> {
    const MAX_TOTAL_PATHS_UTF16: usize = 2 * 1024 * 1024; // 4 MiB total UTF-16 budget
    unsafe { extract_additional_file_paths_with_budget(args, MAX_TOTAL_PATHS_UTF16) }
}

unsafe fn extract_additional_file_paths_with_budget(
    args: *mut c_void,
    max_total_utf16: usize,
) -> Vec<PathBuf> {
    const MAX_DROPPED_FILES: usize = 4096;
    const MAX_SINGLE_PATH_UTF16: usize = 32_768;
    if args.is_null() || max_total_utf16 == 0 {
        return Vec::new();
    }
    unsafe {
        let qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32 =
            std::mem::transmute(vtable_fn(args, 0));
        let mut args2: *mut c_void = null_mut();
        if qi(args, &IID_WEB_MSG_RECEIVED_ARGS2, &mut args2) != S_OK || args2.is_null() {
            return Vec::new();
        }

        // ICoreWebView2WebMessageReceivedEventArgs2::get_AdditionalObjects (slot 6)
        let get_additional: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
            std::mem::transmute(vtable_fn(args2, 6));
        let mut col: *mut c_void = null_mut();
        let hr_col = get_additional(args2, &mut col);
        if hr_col != S_OK || col.is_null() {
            com_release(args2);
            return Vec::new();
        }

        let mut out = Vec::new();
        let mut total_utf16 = 0usize;
        // ICoreWebView2ObjectCollectionView::get_Count (slot 3)
        let get_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
            std::mem::transmute(vtable_fn(col, 3));
        let mut count: u32 = 0;
        if get_count(col, &mut count) == S_OK && count > 0 {
            let capped = (count as usize).min(MAX_DROPPED_FILES);
            // ICoreWebView2ObjectCollectionView::GetValueAtIndex (slot 4)
            let get_at: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(col, 4));
            for i in 0..capped {
                let mut item: *mut c_void = null_mut();
                if get_at(col, i as u32, &mut item) != S_OK || item.is_null() {
                    continue;
                }
                let item_qi: unsafe extern "system" fn(
                    *mut c_void,
                    *const Guid,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(vtable_fn(item, 0));
                let mut file_obj: *mut c_void = null_mut();
                let mut budget_exceeded = false;
                if item_qi(item, &IID_WEBVIEW2_FILE, &mut file_obj) == S_OK
                    && !file_obj.is_null()
                {
                    // ICoreWebView2File::get_Path (slot 3)
                    let get_path: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32 =
                        std::mem::transmute(vtable_fn(file_obj, 3));
                    let mut pw: *mut u16 = null_mut();
                    if get_path(file_obj, &mut pw) == S_OK && !pw.is_null() {
                        let mut len = 0usize;
                        while len < MAX_SINGLE_PATH_UTF16 && *pw.add(len) != 0 {
                            len += 1;
                        }
                        let terminated = len < MAX_SINGLE_PATH_UTF16 && *pw.add(len) == 0;
                        if terminated && len > 0 {
                            if total_utf16.saturating_add(len) > max_total_utf16 {
                                budget_exceeded = true;
                            } else {
                                total_utf16 += len;
                                let path_str = String::from_utf16_lossy(
                                    std::slice::from_raw_parts(pw, len),
                                );
                                if !path_str.is_empty() {
                                    out.push(PathBuf::from(path_str));
                                }
                            }
                        }
                        CoTaskMemFree(pw as *mut c_void);
                    }
                    com_release(file_obj);
                }
                com_release(item);
                if budget_exceeded {
                    break;
                }
            }
        }

        com_release(col);
        com_release(args2);
        out
    }
}

unsafe extern "system" fn msg_invoke(
    this: *mut c_void,
    _sender: isize,
    args: *mut c_void,
) -> i32 {
    if this.is_null() || args.is_null() {
        return S_OK;
    }
    // Pin `MsgHandler` across the callback and use a shared immutable reference (`&MsgHandler`)
    // so re-entrant Win32 modal loops (e.g. confirm_box / GetOpenFileNameW) NEVER cause `&mut`
    // aliasing UB or use-after-free if WebView2 closes mid-callback.
    unsafe { msg_add_ref(this) };
    let me = unsafe { &*(this as *const MsgHandler) };
    unsafe {
        // ICoreWebView2WebMessageReceivedEventArgs::get_WebMessageAsJson (slot 4)
        let get_json: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32 =
            std::mem::transmute(vtable_fn(args, 4));
        let mut pw: *mut u16 = null_mut();
        if get_json(args, &mut pw) == S_OK && !pw.is_null() {
            let mut len = 0usize;
            while *pw.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(pw, len));
            CoTaskMemFree(pw as *mut c_void);
            let files = extract_additional_file_paths(args);
            (me.on_message)(s, files);
        }
    }
    unsafe { msg_release(this) };
    S_OK
}

#[cfg(test)]
#[repr(C)]
struct CaptureCompletedHandler {
    vtbl: *const CaptureVtbl,
    refs: AtomicU32,
    stream: *mut c_void,
    on_done: Option<Box<dyn FnOnce()>>,
}

#[cfg(test)]
#[repr(C)]
struct CaptureVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    invoke: unsafe extern "system" fn(*mut c_void, i32) -> i32,
}

#[cfg(test)]
const IID_CAPTURE_COMPLETED: Guid = Guid {
    d1: 0x697E_05E9,
    d2: 0x3D8F,
    d3: 0x45FA,
    d4: [0x96, 0xF4, 0x8D, 0xDF, 0x1A, 0xFA, 0xF6, 0x7E],
};

#[cfg(test)]
static CAPTURE_VTBL: CaptureVtbl = CaptureVtbl {
    query_interface: cap_qi,
    add_ref: cap_add_ref,
    release: cap_release,
    invoke: cap_invoke,
};

#[cfg(test)]
impl CaptureCompletedHandler {
    fn new<F: FnOnce() + 'static>(stream: *mut c_void, f: F) -> *mut Self {
        Box::into_raw(Box::new(Self {
            vtbl: &CAPTURE_VTBL,
            refs: AtomicU32::new(1),
            stream,
            on_done: Some(Box::new(f)),
        }))
    }
}

#[cfg(test)]
unsafe extern "system" fn cap_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if riid.is_null() || ppv.is_null() {
        return E_NOINTERFACE;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_CAPTURE_COMPLETED {
        unsafe {
            *ppv = this;
            cap_add_ref(this);
        }
        S_OK
    } else {
        unsafe { *ppv = null_mut() };
        E_NOINTERFACE
    }
}

#[cfg(test)]
unsafe extern "system" fn cap_add_ref(this: *mut c_void) -> u32 {
    unsafe { (*(this as *mut CaptureCompletedHandler)).refs.fetch_add(1, Ordering::AcqRel) + 1 }
}

#[cfg(test)]
unsafe extern "system" fn cap_release(this: *mut c_void) -> u32 {
    let prev =
        unsafe { (*(this as *mut CaptureCompletedHandler)).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        unsafe {
            let b = Box::from_raw(this as *mut CaptureCompletedHandler);
            com_release(b.stream);
        }
        0
    } else {
        prev - 1
    }
}

#[cfg(test)]
unsafe extern "system" fn cap_invoke(this: *mut c_void, _hr: i32) -> i32 {
    let me = unsafe { &mut *(this as *mut CaptureCompletedHandler) };
    if !me.stream.is_null() {
        unsafe {
            // IStream::Commit (slot 8): flush buffered PNG tail to disk immediately
            let commit: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
                std::mem::transmute(vtable_fn(me.stream, 8));
            let _ = commit(me.stream, 0);
            com_release(me.stream);
        }
        me.stream = null_mut();
    }
    if let Some(cb) = me.on_done.take() {
        cb();
    }
    S_OK
}

/// Asynchronously attach a standalone system WebView2 surface onto `hwnd`, load `html`,
/// invoke `on_ready` once ready, and stream every JS `postMessage` JSON string into `on_message`.
#[allow(dead_code)]
pub fn attach_to_hwnd<R, M>(
    hwnd: isize,
    user_data_dir: &Path,
    html: String,
    on_ready: R,
    on_message: M,
) -> Result<(), String>
where
    R: FnOnce(Result<WebViewHost, String>) + 'static,
    M: Fn(String) + 'static,
{
    attach_to_hwnd_with_files(hwnd, user_data_dir, html, on_ready, move |json, _files| {
        on_message(json);
    })
}

/// Extended variant of [`attach_to_hwnd`] that also delivers local file paths attached via
/// `window.chrome.webview.postMessageWithAdditionalObjects(msg, [...files])`.
pub fn attach_to_hwnd_with_files<R, M>(
    hwnd: isize,
    user_data_dir: &Path,
    html: String,
    on_ready: R,
    on_message: M,
) -> Result<(), String>
where
    R: FnOnce(Result<WebViewHost, String>) + 'static,
    M: Fn(String, Vec<PathBuf>) + 'static,
{
    init_com_sta();
    let dll_path = find_runtime_dll()
        .ok_or_else(|| "Microsoft Edge WebView2 Runtime not found on this machine".to_string())?;
    let _ = std::fs::create_dir_all(user_data_dir);

    let wdll = win32::to_wide(&dll_path.to_string_lossy());
    let hmod = unsafe { LoadLibraryExW(wdll.as_ptr(), 0, LOAD_WITH_ALTERED_SEARCH_PATH) };
    if hmod == 0 {
        return Err(format!("Failed to load {}", dll_path.display()));
    }
    let sym = unsafe {
        GetProcAddress(
            hmod,
            b"CreateWebViewEnvironmentWithOptionsInternal\0".as_ptr(),
        )
    };
    if sym.is_null() {
        return Err("CreateWebViewEnvironmentWithOptionsInternal missing in WebView2 DLL".into());
    }
    let create_env: CreateEnvInternalFn = unsafe { std::mem::transmute(sym) };

    let handler = Box::into_raw(Box::new(EnvHandler {
        vtbl: &ENV_VTBL,
        refs: AtomicU32::new(1),
        hwnd,
        html: Some(html),
        on_ready: Some(Box::new(on_ready)),
        on_message: Some(Box::new(on_message)),
    }));

    let wudf = win32::to_wide(&user_data_dir.to_string_lossy());
    // runtime_type = 0 (Installed Evergreen WebView2 Runtime)
    let hr = unsafe { create_env(1, 0, wudf.as_ptr(), null_mut(), handler as *mut c_void) };
    unsafe { com_release(handler as *mut c_void) };
    if hr != S_OK {
        return Err(format!(
            "CreateWebViewEnvironmentWithOptionsInternal returned 0x{:08X}",
            hr as u32
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    unsafe extern "system" fn dummy_proc(h: isize, m: u32, w: usize, l: isize) -> isize {
        win32::default_wnd_proc(h, m, w, l)
    }

    #[test]
    fn test_webview2_real_init_and_roundtrip_message() {
        if !is_available() {
            return;
        }
        init_com_sta();
        let cls = "RustKvmWv2UnitTestWin";
        let _ = win32::register_main_window_class(cls, dummy_proc, 0);
        let hwnd = win32::create_frameless_main_window(cls, "WV2Test", 480, 360)
            .expect("test hwnd must create");

        let udf = std::env::temp_dir().join(format!("rkvm_wv2_ut_{}", std::process::id()));
        let host_slot: Rc<RefCell<Option<WebViewHost>>> = Rc::new(RefCell::new(None));
        let got_msg: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
        let err_slot: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));

        let hs = Rc::clone(&host_slot);
        let es = Rc::clone(&err_slot);
        let gm = Rc::clone(&got_msg);
        let html = r#"<!doctype html><html><body><script>
            window.chrome.webview.postMessage({ok:true, tag:"rustkvm-live"});
        </script></body></html>"#
            .to_string();

        attach_to_hwnd(
            hwnd,
            &udf,
            html,
            move |res| match res {
                Ok(h) => *hs.borrow_mut() = Some(h),
                Err(e) => *es.borrow_mut() = Some(e),
            },
            move |json| {
                *gm.borrow_mut() = Some(json);
            },
        )
        .expect("attach_to_hwnd must succeed");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut msg: win32::MSG = unsafe { std::mem::zeroed() };
        while got_msg.borrow().is_none()
            && err_slot.borrow().is_none()
            && std::time::Instant::now() < deadline
        {
            unsafe {
                if PeekMessageW(&mut msg, 0, 0, 0, 1) != 0 {
                    let _ = win32::TranslateMessage(&msg);
                    let _ = win32::DispatchMessageW(&msg);
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        }

        assert!(
            err_slot.borrow().is_none(),
            "WebView2 init error: {:?}",
            err_slot.borrow()
        );
        let received = got_msg.borrow().clone().expect("must receive JS postMessage");
        assert!(
            received.contains("rustkvm-live"),
            "unexpected payload: {received}"
        );

        host_slot.borrow_mut().take();
        win32::destroy_window(hwnd);
        let _ = std::fs::remove_dir_all(&udf);
    }

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoTaskMemAlloc(cb: usize) -> *mut c_void;
    }

    unsafe fn alloc_cotask_wide(s: &str) -> *mut u16 {
        let wide = win32::to_wide(s);
        let bytes = wide.len() * std::mem::size_of::<u16>();
        unsafe {
            let ptr = CoTaskMemAlloc(bytes) as *mut u16;
            assert!(!ptr.is_null(), "CoTaskMemAlloc failed");
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            ptr
        }
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct MockFileVtbl {
        qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_path: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct MockFile {
        vtbl: *const MockFileVtbl,
        refs: AtomicU32,
        path: String,
    }

    unsafe extern "system" fn mf_qi(
        this: *mut c_void,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32 {
        if riid.is_null() || ppv.is_null() {
            return E_NOINTERFACE;
        }
        let g = unsafe { *riid };
        if g == IID_IUNKNOWN || g == IID_WEBVIEW2_FILE {
            unsafe {
                *ppv = this;
                mf_add_ref(this);
            }
            S_OK
        } else {
            unsafe { *ppv = null_mut() };
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn mf_add_ref(this: *mut c_void) -> u32 {
        unsafe { (*(this as *mut MockFile)).refs.fetch_add(1, Ordering::AcqRel) + 1 }
    }

    unsafe extern "system" fn mf_release(this: *mut c_void) -> u32 {
        unsafe { (*(this as *mut MockFile)).refs.fetch_sub(1, Ordering::AcqRel) - 1 }
    }

    unsafe extern "system" fn mf_get_path(this: *mut c_void, out: *mut *mut u16) -> i32 {
        if out.is_null() {
            return E_NOINTERFACE;
        }
        unsafe {
            let me = &*(this as *mut MockFile);
            *out = alloc_cotask_wide(&me.path);
        }
        S_OK
    }

    static MOCK_FILE_VTBL: MockFileVtbl = MockFileVtbl {
        qi: mf_qi,
        add_ref: mf_add_ref,
        release: mf_release,
        get_path: mf_get_path,
    };

    #[repr(C)]
    #[allow(dead_code)]
    struct MockNonFileVtbl {
        qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct MockNonFile {
        vtbl: *const MockNonFileVtbl,
        refs: AtomicU32,
    }

    unsafe extern "system" fn mnf_qi(
        this: *mut c_void,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32 {
        if riid.is_null() || ppv.is_null() {
            return E_NOINTERFACE;
        }
        let g = unsafe { *riid };
        if g == IID_IUNKNOWN {
            unsafe {
                *ppv = this;
                mnf_add_ref(this);
            }
            S_OK
        } else {
            unsafe { *ppv = null_mut() };
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn mnf_add_ref(this: *mut c_void) -> u32 {
        unsafe { (*(this as *mut MockNonFile)).refs.fetch_add(1, Ordering::AcqRel) + 1 }
    }

    unsafe extern "system" fn mnf_release(this: *mut c_void) -> u32 {
        unsafe { (*(this as *mut MockNonFile)).refs.fetch_sub(1, Ordering::AcqRel) - 1 }
    }

    static MOCK_NON_FILE_VTBL: MockNonFileVtbl = MockNonFileVtbl {
        qi: mnf_qi,
        add_ref: mnf_add_ref,
        release: mnf_release,
    };

    #[repr(C)]
    #[allow(dead_code)]
    struct MockColVtbl {
        qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
        get_value_at_index: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct MockCol {
        vtbl: *const MockColVtbl,
        refs: AtomicU32,
        items: Vec<*mut c_void>,
    }

    unsafe extern "system" fn mc_qi(
        this: *mut c_void,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32 {
        if riid.is_null() || ppv.is_null() {
            return E_NOINTERFACE;
        }
        let g = unsafe { *riid };
        if g == IID_IUNKNOWN {
            unsafe {
                *ppv = this;
                mc_add_ref(this);
            }
            S_OK
        } else {
            unsafe { *ppv = null_mut() };
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn mc_add_ref(this: *mut c_void) -> u32 {
        unsafe { (*(this as *mut MockCol)).refs.fetch_add(1, Ordering::AcqRel) + 1 }
    }

    unsafe extern "system" fn mc_release(this: *mut c_void) -> u32 {
        unsafe { (*(this as *mut MockCol)).refs.fetch_sub(1, Ordering::AcqRel) - 1 }
    }

    unsafe extern "system" fn mc_get_count(this: *mut c_void, out: *mut u32) -> i32 {
        if out.is_null() {
            return E_NOINTERFACE;
        }
        unsafe {
            *out = (*(this as *mut MockCol)).items.len() as u32;
        }
        S_OK
    }

    unsafe extern "system" fn mc_get_at(
        this: *mut c_void,
        idx: u32,
        out: *mut *mut c_void,
    ) -> i32 {
        if out.is_null() {
            return E_NOINTERFACE;
        }
        unsafe {
            let me = &*(this as *mut MockCol);
            if let Some(&ptr) = me.items.get(idx as usize) {
                com_add_ref(ptr);
                *out = ptr;
                S_OK
            } else {
                *out = null_mut();
                E_NOINTERFACE
            }
        }
    }

    static MOCK_COL_VTBL: MockColVtbl = MockColVtbl {
        qi: mc_qi,
        add_ref: mc_add_ref,
        release: mc_release,
        get_count: mc_get_count,
        get_value_at_index: mc_get_at,
    };

    #[repr(C)]
    #[allow(dead_code)]
    struct MockArgsVtbl {
        qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        stub_source: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32,
        stub_json: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32,
        stub_str: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32,
        get_additional_objects: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct MockArgs {
        vtbl: *const MockArgsVtbl,
        refs: AtomicU32,
        supports_args2: bool,
        col: *mut MockCol,
    }

    unsafe extern "system" fn ma_qi(
        this: *mut c_void,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32 {
        if riid.is_null() || ppv.is_null() {
            return E_NOINTERFACE;
        }
        let g = unsafe { *riid };
        let me = unsafe { &*(this as *mut MockArgs) };
        if g == IID_IUNKNOWN || (me.supports_args2 && g == IID_WEB_MSG_RECEIVED_ARGS2) {
            unsafe {
                *ppv = this;
                ma_add_ref(this);
            }
            S_OK
        } else {
            unsafe { *ppv = null_mut() };
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn ma_add_ref(this: *mut c_void) -> u32 {
        unsafe { (*(this as *mut MockArgs)).refs.fetch_add(1, Ordering::AcqRel) + 1 }
    }

    unsafe extern "system" fn ma_release(this: *mut c_void) -> u32 {
        unsafe { (*(this as *mut MockArgs)).refs.fetch_sub(1, Ordering::AcqRel) - 1 }
    }

    unsafe extern "system" fn ma_stub(_this: *mut c_void, _out: *mut *mut u16) -> i32 {
        E_NOINTERFACE
    }

    unsafe extern "system" fn ma_get_additional(
        this: *mut c_void,
        out: *mut *mut c_void,
    ) -> i32 {
        if out.is_null() {
            return E_NOINTERFACE;
        }
        unsafe {
            let me = &*(this as *mut MockArgs);
            if me.col.is_null() {
                *out = null_mut();
            } else {
                mc_add_ref(me.col as *mut c_void);
                *out = me.col as *mut c_void;
            }
        }
        S_OK
    }

    static MOCK_ARGS_VTBL: MockArgsVtbl = MockArgsVtbl {
        qi: ma_qi,
        add_ref: ma_add_ref,
        release: ma_release,
        stub_source: ma_stub,
        stub_json: ma_stub,
        stub_str: ma_stub,
        get_additional_objects: ma_get_additional,
    };

    #[test]
    fn test_extract_additional_file_paths_com_vtable_and_refcounts() {
        let mut f1 = MockFile {
            vtbl: &MOCK_FILE_VTBL,
            refs: AtomicU32::new(1),
            path: r"C:\Users\demo\report.pdf".to_string(),
        };
        let mut non_file = MockNonFile {
            vtbl: &MOCK_NON_FILE_VTBL,
            refs: AtomicU32::new(1),
        };
        let mut f_empty = MockFile {
            vtbl: &MOCK_FILE_VTBL,
            refs: AtomicU32::new(1),
            path: String::new(),
        };
        let mut f2 = MockFile {
            vtbl: &MOCK_FILE_VTBL,
            refs: AtomicU32::new(1),
            path: r"D:\工作区\设计稿.png".to_string(),
        };
        let mut col = MockCol {
            vtbl: &MOCK_COL_VTBL,
            refs: AtomicU32::new(1),
            items: vec![
                (&mut f1 as *mut MockFile).cast(),
                (&mut non_file as *mut MockNonFile).cast(),
                (&mut f_empty as *mut MockFile).cast(),
                (&mut f2 as *mut MockFile).cast(),
            ],
        };
        let mut args = MockArgs {
            vtbl: &MOCK_ARGS_VTBL,
            refs: AtomicU32::new(1),
            supports_args2: true,
            col: &mut col,
        };

        let paths = unsafe { extract_additional_file_paths((&mut args as *mut MockArgs).cast()) };
        assert_eq!(
            paths,
            vec![
                PathBuf::from(r"C:\Users\demo\report.pdf"),
                PathBuf::from(r"D:\工作区\设计稿.png"),
            ]
        );
        // Every COM object must return to refcount 1 (zero leaks!)
        assert_eq!(args.refs.load(Ordering::SeqCst), 1);
        assert_eq!(col.refs.load(Ordering::SeqCst), 1);
        assert_eq!(f1.refs.load(Ordering::SeqCst), 1);
        assert_eq!(non_file.refs.load(Ordering::SeqCst), 1);
        assert_eq!(f_empty.refs.load(Ordering::SeqCst), 1);
        assert_eq!(f2.refs.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_extract_additional_file_paths_legacy_runtime_fallback() {
        assert!(unsafe { extract_additional_file_paths(null_mut()) }.is_empty());

        let mut args = MockArgs {
            vtbl: &MOCK_ARGS_VTBL,
            refs: AtomicU32::new(1),
            supports_args2: false,
            col: null_mut(),
        };
        let paths = unsafe { extract_additional_file_paths((&mut args as *mut MockArgs).cast()) };
        assert!(paths.is_empty());
        assert_eq!(args.refs.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_extract_additional_file_paths_respects_utf16_budget_and_releases_com() {
        let mut f1 = MockFile {
            vtbl: &MOCK_FILE_VTBL,
            refs: AtomicU32::new(1),
            path: r"C:\Work\alpha_123456.txt".to_string(), // 24 UTF-16 units
        };
        let mut f2 = MockFile {
            vtbl: &MOCK_FILE_VTBL,
            refs: AtomicU32::new(1),
            path: r"C:\Work\beta_1234567.txt".to_string(), // 24 UTF-16 units -> exceeds budget 30
        };
        let mut f3 = MockFile {
            vtbl: &MOCK_FILE_VTBL,
            refs: AtomicU32::new(1),
            path: r"C:\Work\gamma.txt".to_string(),
        };
        let mut col = MockCol {
            vtbl: &MOCK_COL_VTBL,
            refs: AtomicU32::new(1),
            items: vec![
                (&mut f1 as *mut MockFile).cast(),
                (&mut f2 as *mut MockFile).cast(),
                (&mut f3 as *mut MockFile).cast(),
            ],
        };
        let mut args = MockArgs {
            vtbl: &MOCK_ARGS_VTBL,
            refs: AtomicU32::new(1),
            supports_args2: true,
            col: &mut col,
        };

        let paths = unsafe {
            extract_additional_file_paths_with_budget((&mut args as *mut MockArgs).cast(), 30)
        };
        assert_eq!(paths, vec![PathBuf::from(r"C:\Work\alpha_123456.txt")]);
        assert_eq!(args.refs.load(Ordering::SeqCst), 1);
        assert_eq!(col.refs.load(Ordering::SeqCst), 1);
        assert_eq!(f1.refs.load(Ordering::SeqCst), 1);
        assert_eq!(f2.refs.load(Ordering::SeqCst), 1);
        assert_eq!(f3.refs.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_msg_invoke_reentrant_callback_is_aliasing_safe() {
        #[repr(C)]
        #[allow(dead_code)]
        struct MockJsonArgs {
            vtbl: *const MockArgsVtbl,
            refs: AtomicU32,
            json: &'static str,
        }

        unsafe extern "system" fn mja_qi(
            _this: *mut c_void,
            _riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32 {
            if !ppv.is_null() {
                unsafe { *ppv = null_mut() };
            }
            E_NOINTERFACE
        }
        unsafe extern "system" fn mja_add_ref(this: *mut c_void) -> u32 {
            unsafe { (*(this as *mut MockJsonArgs)).refs.fetch_add(1, Ordering::AcqRel) + 1 }
        }
        unsafe extern "system" fn mja_release(this: *mut c_void) -> u32 {
            unsafe { (*(this as *mut MockJsonArgs)).refs.fetch_sub(1, Ordering::AcqRel) - 1 }
        }
        unsafe extern "system" fn mja_get_json(this: *mut c_void, out: *mut *mut u16) -> i32 {
            if out.is_null() {
                return E_NOINTERFACE;
            }
            unsafe {
                let me = &*(this as *const MockJsonArgs);
                *out = alloc_cotask_wide(me.json);
            }
            S_OK
        }
        unsafe extern "system" fn mja_no_col(
            _this: *mut c_void,
            out: *mut *mut c_void,
        ) -> i32 {
            if !out.is_null() {
                unsafe { *out = null_mut() };
            }
            E_NOINTERFACE
        }

        static MOCK_JSON_VTBL: MockArgsVtbl = MockArgsVtbl {
            qi: mja_qi,
            add_ref: mja_add_ref,
            release: mja_release,
            stub_source: ma_stub,
            stub_json: mja_get_json,
            stub_str: ma_stub,
            get_additional_objects: mja_no_col,
        };

        let received: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
        let self_ptr: Rc<std::cell::Cell<*mut c_void>> = Rc::new(std::cell::Cell::new(null_mut()));
        let rec_c = Rc::clone(&received);
        let ptr_c = Rc::clone(&self_ptr);

        let handler = Box::into_raw(Box::new(MsgHandler {
            vtbl: &MSG_VTBL,
            refs: AtomicU32::new(1),
            on_message: Box::new(move |msg, _files| {
                let depth = {
                    let mut v = rec_c.borrow_mut();
                    v.push(msg);
                    v.len()
                };
                // Simulate re-entrant WebView2 message arrival while a Win32 modal loop is nested.
                if depth == 1 {
                    let mut nested = MockJsonArgs {
                        vtbl: &MOCK_JSON_VTBL,
                        refs: AtomicU32::new(1),
                        json: r#"{"cmd":"nested"}"#,
                    };
                    let h = ptr_c.get();
                    if !h.is_null() {
                        unsafe {
                            let _ = msg_invoke(h, 0, (&mut nested as *mut MockJsonArgs).cast());
                        }
                    }
                }
            }),
        }));
        self_ptr.set(handler as *mut c_void);

        let mut outer = MockJsonArgs {
            vtbl: &MOCK_JSON_VTBL,
            refs: AtomicU32::new(1),
            json: r#"{"cmd":"outer"}"#,
        };
        unsafe {
            let _ = msg_invoke(handler as *mut c_void, 0, (&mut outer as *mut MockJsonArgs).cast());
            assert_eq!(msg_release(handler as *mut c_void), 0);
        }
        assert_eq!(
            *received.borrow(),
            vec![r#"{"cmd":"outer"}"#.to_string(), r#"{"cmd":"nested"}"#.to_string()]
        );
    }
}
