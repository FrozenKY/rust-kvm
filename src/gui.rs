//! Luminous Bright Modern Desktop Console & Single-Window Preferences for RustKVM.
//!
//! Powered by zero-dependency native Windows Edge WebView2 (`src/webview2.rs` -> system
//! `EmbeddedBrowserWebView.dll`) and self-contained offline HTML/CSS (`src/ui_bright.html`):
//! - Follows the Google Stitch `Luminous Desktop Console` light-mode design system
//!   (macOS Sequoia + Arc Light + Windows 11 Fluent 2).
//! - Single frameless rounded window (`580x528`) with smooth in-window switching between
//!   the compact Daily Console and the 3-tab Preferences panel (`⚙`), backed by Chromium
//!   Per-Monitor DPI vector layout — 100% eliminating cross-monitor scaling misalignment.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread;

use crate::client::{self, ClientConfig};
use crate::config::{AppMode, AppSettings, RemoteQuality, ReverseMode, ReversePolicy, VoiceAsrMode};
use crate::events::{EventSink, StatusLevel, UiEvent};
use crate::i18n::{self, Lang, is_zh, tr};
use crate::mobile::{json_bool, json_escape, json_str, json_u32};
use crate::protocol::{self, ScreenEdge};
use crate::server::{self, DeviceProfilePatch, ReverseDecisionKind, ServerConfig};
use crate::service::{self, ServiceState};
use crate::titlebar;
use crate::viewer;
use crate::webview2::{self, WebViewHost};
use crate::win32;
use crate::wol;

const UI_HTML: &str = include_str!("ui_bright.html");

const WM_APP_UI_EVENT: u32 = win32::WM_APP + 10;
const WM_APP_TRAY: u32 = win32::WM_APP + 11;
const WM_APP_ACTIVATE: u32 = win32::WM_APP + 12;
const WM_APP_SYNC_SETTINGS: u32 = win32::WM_APP + 13;
const WM_APP_PHONE_UI_REFRESH: u32 = win32::WM_APP + 14;
const WM_APP_ASR_UI_REFRESH: u32 = win32::WM_APP + 15;

static PENDING_PHONE_NOTICES: OnceLock<std::sync::Mutex<VecDeque<(String, bool)>>> =
    OnceLock::new();
static PENDING_ASR_NOTICES: OnceLock<std::sync::Mutex<VecDeque<String>>> = OnceLock::new();

fn queue_phone_notice(msg: impl Into<String>, open_viewer: bool) {
    let q = PENDING_PHONE_NOTICES.get_or_init(|| std::sync::Mutex::new(VecDeque::new()));
    if let Ok(mut g) = q.lock() {
        g.push_back((msg.into(), open_viewer));
    }
    notify_phone_state_changed();
}

/// Notify the main WebView2 console (from any background thread) that Wi-Fi phone scan/connection state changed.
pub fn notify_phone_state_changed() {
    if let Some(ui) = UI.get() {
        unsafe {
            let _ = win32::PostMessageW(ui.hwnd, WM_APP_PHONE_UI_REFRESH, 0, 0);
        }
    }
}

/// Notify the main WebView2 console (from any background thread) that on-demand ASR pack state/progress changed.
pub fn notify_asr_ui_refresh(notice: Option<String>) {
    if let Some(msg) = notice {
        let q = PENDING_ASR_NOTICES.get_or_init(|| std::sync::Mutex::new(VecDeque::new()));
        if let Ok(mut g) = q.lock() {
            g.push_back(msg);
        }
    }
    if let Some(ui) = UI.get() {
        unsafe {
            let _ = win32::PostMessageW(ui.hwnd, WM_APP_ASR_UI_REFRESH, 0, 0);
        }
    }
}

/// Notify the main WebView2 console (from any background thread) that settings were updated externally (e.g. mobile client).
pub fn notify_settings_synced() {
    if let Some(ui) = UI.get() {
        unsafe {
            let _ = win32::PostMessageW(ui.hwnd, WM_APP_SYNC_SETTINGS, 0, 0);
        }
    }
}

const TRAY_ID: u32 = 1;
const TIMER_NET_CHECK: usize = 1;
const SINGLE_INSTANCE_MUTEX: &str = if cfg!(test) {
    "Local\\RustKVM_TestPreview_v2"
} else {
    "Local\\RustKVM_SingleInstance_v1"
};
static WM_TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

const MAIN_CLIENT_W: i32 = 768;
const MAIN_CLIENT_H: i32 = 612;

// Tray menu IDs
const TRAY_CMD_SHOW: usize = 9001;
const TRAY_CMD_TOGGLE: usize = 9002;
const TRAY_CMD_EXIT: usize = 9003;
const TRAY_CMD_REMOTE_SCREEN: usize = 9004;
const TRAY_CMD_Q_ORIG: usize = 9005;
const TRAY_CMD_Q_2K: usize = 9006;
const TRAY_CMD_Q_1K: usize = 9007;
const TRAY_CMD_WAKE: usize = 9008;
const TRAY_CMD_BLANK: usize = 9009;
const TRAY_CMD_AUDIO: usize = 9010;
const TRAY_CMD_PHONE_CONTROL: usize = 9011;
const TRAY_CMD_SETTINGS: usize = 9012;
const TRAY_CMD_REVOKE_REVERSE: usize = 9013;

fn scale_px(v: i32, dpi: i32) -> i32 {
    ((v as i64 * dpi.max(96) as i64 + 48) / 96) as i32
}

fn level_to_u8(l: StatusLevel) -> u8 {
    match l {
        StatusLevel::Idle => 0,
        StatusLevel::Waiting => 1,
        StatusLevel::Connected => 2,
        StatusLevel::Controlling => 3,
        StatusLevel::Error => 4,
        StatusLevel::Reverse => 5,
    }
}

fn u8_to_level(v: u8) -> StatusLevel {
    match v {
        1 => StatusLevel::Waiting,
        2 => StatusLevel::Connected,
        3 => StatusLevel::Controlling,
        4 => StatusLevel::Error,
        5 => StatusLevel::Reverse,
        _ => StatusLevel::Idle,
    }
}

fn level_str(l: StatusLevel) -> &'static str {
    match l {
        StatusLevel::Idle => "idle",
        StatusLevel::Waiting => "waiting",
        StatusLevel::Connected => "connected",
        StatusLevel::Controlling => "controlling",
        StatusLevel::Error => "error",
        StatusLevel::Reverse => "reverse",
    }
}

fn power_state_str(online: bool, power_state: u8) -> &'static str {
    if !online {
        return "offline";
    }
    match power_state {
        protocol::POWER_STATE_DISPLAY_OFF => "display_off",
        protocol::POWER_STATE_SLEEPING => "sleeping",
        _ => "awake",
    }
}

fn granted_kind_str(kind: u8) -> &'static str {
    match kind {
        protocol::REV_GRANT_TIMED => "timed",
        protocol::REV_GRANT_TRUSTED => "trusted",
        _ => "once",
    }
}

fn json_find_key_value_start(json: &str, key: &str) -> Option<usize> {
    let bytes = json.as_bytes();
    let kbytes = key.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'"' => {
                let start = i + 1;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                        continue;
                    }
                    if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                let end = i;
                if i < bytes.len() {
                    i += 1;
                }
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if depth <= 1 && j < bytes.len() && bytes[j] == b':' && &bytes[start..end] == kbytes {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    return Some(j);
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn json_has_key(json: &str, key: &str) -> bool {
    json_find_key_value_start(json, key).is_some()
}

fn json_is_null(json: &str, key: &str) -> bool {
    let Some(pos) = json_find_key_value_start(json, key) else {
        return false;
    };
    let rest = &json[pos..];
    rest.starts_with("null")
        && !rest
            .as_bytes()
            .get(4)
            .map(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .unwrap_or(false)
}

fn json_string_or_scalar(json: &str, key: &str) -> Option<String> {
    if let Some(s) = json_str(json, key) {
        return Some(s);
    }
    let pos = json_find_key_value_start(json, key)?;
    let rest = &json[pos..];
    if rest.starts_with('"') || rest.starts_with('{') || rest.starts_with('[') {
        return None;
    }
    let end = rest
        .find(|c: char| c == ',' || c == '}' || c == ']' || c.is_ascii_whitespace())
        .unwrap_or(rest.len());
    let tok = rest[..end].trim();
    if tok.is_empty() || tok == "null" {
        None
    } else {
        Some(tok.to_string())
    }
}

// ======================= Native Win32 Dialog / Tray Balloon / Flash Helpers =======================

#[allow(dead_code)]
#[repr(C)]
struct OpenFileNameW {
    l_struct_size: u32,
    hwnd_owner: isize,
    h_instance: isize,
    lpstr_filter: *const u16,
    lpstr_custom_filter: *mut u16,
    n_max_cust_filter: u32,
    n_filter_index: u32,
    lpstr_file: *mut u16,
    n_max_file: u32,
    lpstr_file_title: *mut u16,
    n_max_file_title: u32,
    lpstr_initial_dir: *const u16,
    lpstr_title: *const u16,
    flags: u32,
    n_file_offset: u16,
    n_file_extension: u16,
    lpstr_def_ext: *const u16,
    l_cust_data: isize,
    lpfn_hook: isize,
    lp_template_name: *const u16,
    pv_reserved: *mut core::ffi::c_void,
    dw_reserved: u32,
    flags_ex: u32,
}

#[allow(dead_code)]
#[repr(C)]
struct FlashWInfo {
    cb_size: u32,
    hwnd: isize,
    dw_flags: u32,
    u_count: u32,
    dw_timeout: u32,
}

#[allow(dead_code)]
#[repr(C)]
struct LocalNotifyIconDataW {
    cb_size: u32,
    hwnd: isize,
    u_id: u32,
    u_flags: u32,
    u_callback_message: u32,
    h_icon: isize,
    sz_tip: [u16; 128],
    dw_state: u32,
    dw_state_mask: u32,
    sz_info: [u16; 256],
    u_timeout_or_version: u32,
    sz_info_title: [u16; 64],
    dw_info_flags: u32,
    guid_item: [u8; 16],
    h_balloon_icon: isize,
}

#[link(name = "comdlg32")]
unsafe extern "system" {
    fn GetOpenFileNameW(ofn: *mut OpenFileNameW) -> i32;
    fn CommDlgExtendedError() -> u32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn Shell_NotifyIconW(dw_message: u32, lp_data: *const LocalNotifyIconDataW) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn IsIconic(hwnd: isize) -> i32;
    fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
    fn FlashWindowEx(pfwi: *const FlashWInfo) -> i32;
    fn SetWindowPos(
        hwnd: isize,
        hwnd_insert_after: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> i32;
}

fn parse_ofn_multiselect_buffer(buf: &[u16]) -> Vec<PathBuf> {
    let mut parts: Vec<String> = Vec::new();
    let mut start = 0usize;
    while start < buf.len() {
        let Some(rel_end) = buf[start..].iter().position(|&c| c == 0) else {
            break;
        };
        if rel_end == 0 {
            break;
        }
        parts.push(String::from_utf16_lossy(&buf[start..start + rel_end]));
        start += rel_end + 1;
    }
    match parts.len() {
        0 => Vec::new(),
        1 => vec![PathBuf::from(&parts[0])],
        _ => {
            let dir = PathBuf::from(&parts[0]);
            parts[1..].iter().map(|name| dir.join(name)).collect()
        }
    }
}

enum PickFilesOutcome {
    Selected(Vec<PathBuf>),
    Cancelled,
    BufferTooSmall,
}

fn pick_local_files_dialog(owner_hwnd: isize) -> PickFilesOutcome {
    const OFN_ALLOWMULTISELECT: u32 = 0x0000_0200;
    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
    const OFN_EXPLORER: u32 = 0x0008_0000;
    const FNERR_BUFFERTOOSMALL: u32 = 0x3003;

    let mut file_buf = vec![0u16; 65_536];
    let filter_label = tr("All Files (*.*)", "所有文件 (*.*)");
    let mut filter: Vec<u16> = filter_label.encode_utf16().collect();
    filter.push(0);
    filter.extend("*.*".encode_utf16());
    filter.push(0);
    filter.push(0);
    let title = win32::to_wide(tr(
        "Select files to send to Laptop",
        "选择要发送给笔记本的文件",
    ));

    let mut ofn: OpenFileNameW = unsafe { std::mem::zeroed() };
    ofn.l_struct_size = std::mem::size_of::<OpenFileNameW>() as u32;
    ofn.hwnd_owner = owner_hwnd;
    ofn.lpstr_filter = filter.as_ptr();
    ofn.n_filter_index = 1;
    ofn.lpstr_file = file_buf.as_mut_ptr();
    ofn.n_max_file = file_buf.len() as u32;
    ofn.lpstr_title = title.as_ptr();
    ofn.flags = OFN_EXPLORER
        | OFN_ALLOWMULTISELECT
        | OFN_FILEMUSTEXIST
        | OFN_PATHMUSTEXIST
        | OFN_NOCHANGEDIR;

    let ok = unsafe { GetOpenFileNameW(&mut ofn) != 0 };
    if !ok {
        if unsafe { CommDlgExtendedError() } == FNERR_BUFFERTOOSMALL {
            return PickFilesOutcome::BufferTooSmall;
        }
        return PickFilesOutcome::Cancelled;
    }
    let paths = parse_ofn_multiselect_buffer(&file_buf);
    if paths.is_empty() {
        PickFilesOutcome::Cancelled
    } else {
        PickFilesOutcome::Selected(paths)
    }
}

fn fill_wide_buf<const N: usize>(dst: &mut [u16; N], text: &str) {
    dst.fill(0);
    for (i, ch) in text.encode_utf16().take(N.saturating_sub(1)).enumerate() {
        dst[i] = ch;
    }
}

fn tray_show_balloon(hwnd: isize, id: u32, title: &str, body: &str, warning: bool) {
    if cfg!(test) || hwnd == 0 {
        return;
    }
    const NIM_MODIFY: u32 = 0x0000_0001;
    const NIF_INFO: u32 = 0x0000_0010;
    const NIIF_INFO: u32 = 0x0000_0001;
    const NIIF_WARNING: u32 = 0x0000_0002;

    let mut nid: LocalNotifyIconDataW = unsafe { std::mem::zeroed() };
    nid.cb_size = std::mem::size_of::<LocalNotifyIconDataW>() as u32;
    nid.hwnd = hwnd;
    nid.u_id = id;
    nid.u_flags = NIF_INFO;
    fill_wide_buf(&mut nid.sz_info_title, title);
    fill_wide_buf(&mut nid.sz_info, body);
    nid.dw_info_flags = if warning { NIIF_WARNING } else { NIIF_INFO };
    unsafe {
        let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
    }
}

/// Reveal the main window without stealing keyboard focus from full-screen or active apps,
/// raise it visually to the front, and flash the taskbar button.
/// Returns `true` if the window was previously hidden or minimized.
fn reveal_window_no_activate_and_flash(hwnd: isize) -> bool {
    if cfg!(test) || hwnd == 0 {
        return false;
    }
    const HWND_TOPMOST: isize = -1;
    const HWND_NOTOPMOST: isize = -2;
    const GWL_EXSTYLE: i32 = -20;
    const WS_EX_TOPMOST: u32 = 0x0000_0008;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_SHOWWINDOW: u32 = 0x0040;
    const FLASHW_ALL: u32 = 0x0000_0003;
    const FLASHW_TIMERNOFG: u32 = 0x0000_000C;

    let was_hidden = !win32::is_window_visible(hwnd);
    let was_iconic = unsafe { IsIconic(hwnd) != 0 };
    let already_topmost =
        (unsafe { GetWindowLongPtrW(hwnd, GWL_EXSTYLE) } as u32 & WS_EX_TOPMOST) != 0;
    if was_hidden || was_iconic {
        win32::show_window(hwnd, win32::SW_SHOWNOACTIVATE);
    }
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
        );
        if !already_topmost {
            let _ = SetWindowPos(
                hwnd,
                HWND_NOTOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
        let fwi = FlashWInfo {
            cb_size: std::mem::size_of::<FlashWInfo>() as u32,
            hwnd,
            dw_flags: FLASHW_ALL | FLASHW_TIMERNOFG,
            u_count: 5,
            dw_timeout: 0,
        };
        let _ = FlashWindowEx(&fwi);
    }
    was_hidden || was_iconic
}

// ======================= Native Host Reverse-Control Security Banner =======================
// Security invariants (SSOT §5.3):
// 1. NEVER call `SetWindowDisplayAffinity(..., WDA_EXCLUDEFROMCAPTURE)`: the banner must remain
//    visible in screen captures so remote laptop users never click an invisible TOPMOST window.
// 2. NEVER return `HTCAPTION` for dragging: handle `WM_LBUTTONDOWN` directly and ignore remote
//    injected clicks (`GetMessageExtraInfo() == win32::RUST_KVM_EXTRA_INFO`) on non-button areas
//    so a remote laptop cannot drag the host security bar out of sight.
// 3. Zero idle timer: only run a 1-second timer when a timed lease has `remaining_sec.is_some()`.

mod reverse_banner {
    use super::*;
    use std::ffi::c_void;
    use std::ptr::null_mut;
    use std::time::Instant;

    const BANNER_CLASS: &str = "RustKvmReverseBanner";
    const TIMER_REV_BANNER_TICK: usize = 711;

    #[allow(dead_code)]
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Size {
        cx: i32,
        cy: i32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: isize,
            menu: isize,
            instance: isize,
            param: *mut c_void,
        ) -> isize;
        fn SetLayeredWindowAttributes(hwnd: isize, cr_key: u32, alpha: u8, flags: u32) -> i32;
        fn BeginPaint(hwnd: isize, ps: *mut win32::PAINTSTRUCT) -> isize;
        fn EndPaint(hwnd: isize, ps: *const win32::PAINTSTRUCT) -> i32;
        fn DrawTextW(
            hdc: isize,
            text: *const u16,
            count: i32,
            rect: *mut win32::RECT,
            format: u32,
        ) -> i32;
    }

    #[link(name = "gdi32")]
    unsafe extern "system" {
        fn CreateCompatibleDC(hdc: isize) -> isize;
        fn DeleteDC(hdc: isize) -> i32;
        fn CreateCompatibleBitmap(hdc: isize, w: i32, h: i32) -> isize;
        fn SelectObject(hdc: isize, obj: isize) -> isize;
        fn BitBlt(
            hdc_dest: isize,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            hdc_src: isize,
            x_src: i32,
            y_src: i32,
            rop: u32,
        ) -> i32;
        fn CreatePen(style: i32, width: i32, color: u32) -> isize;
        fn RoundRect(
            hdc: isize,
            left: i32,
            top: i32,
            right: i32,
            bottom: i32,
            w: i32,
            h: i32,
        ) -> i32;
        fn Ellipse(hdc: isize, left: i32, top: i32, right: i32, bottom: i32) -> i32;
        fn SetBkMode(hdc: isize, mode: i32) -> i32;
        fn SetTextColor(hdc: isize, color: u32) -> u32;
        fn GetTextExtentPoint32W(
            hdc: isize,
            text: *const u16,
            count: i32,
            size: *mut Size,
        ) -> i32;
    }

    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: isize,
            attr: u32,
            val: *const c_void,
            size: u32,
        ) -> i32;
    }

    struct BannerState {
        hwnd: isize,
        controller_name: String,
        remaining_base_sec: Option<u32>,
        remaining_synced_at: Instant,
        timer_active: bool,
        hovered_revoke: bool,
        pressed_revoke: bool,
        tracking_leave: bool,
        dragging: bool,
        drag_offset_x: i32,
        custom_x: Option<i32>,
        bar_w: i32,
        revoke_rc: win32::RECT,
    }

    static BANNER_CLASS_REGISTERED: AtomicBool = AtomicBool::new(false);

    thread_local! {
        static BANNER: RefCell<Option<BannerState>> = const { RefCell::new(None) };
    }

    fn format_banner_label(name: &str, rem_sec: Option<u32>) -> String {
        let short_name: String = if name.chars().count() > 22 {
            let mut s: String = name.chars().take(21).collect();
            s.push('…');
            s
        } else {
            name.to_string()
        };
        let suffix = rem_sec
            .map(|sec| format!(" · {:02}:{:02}", sec / 60, sec % 60))
            .unwrap_or_default();
        if is_zh() {
            format!("正在被 {short_name} 反控 · ScrollLock / Ctrl+Alt+Q 收回{suffix}")
        } else {
            format!("Controlled by {short_name} · ScrollLock / Ctrl+Alt+Q to revoke{suffix}")
        }
    }

    fn current_remaining_sec(st: &BannerState) -> Option<u32> {
        st.remaining_base_sec.map(|base| {
            let elapsed = st.remaining_synced_at.elapsed().as_secs() as u32;
            base.saturating_sub(elapsed)
        })
    }

    fn pt_in_rect(r: win32::RECT, x: i32, y: i32) -> bool {
        x >= r.left && x < r.right && y >= r.top && y < r.bottom
    }

    fn measure_banner_geometry(hwnd: isize, label: &str) -> (i32, i32, win32::RECT) {
        let dpi = win32::window_dpi(hwnd).max(96);
        let s = |v: i32| scale_px(v, dpi);
        let bar_h = s(28);
        let btn_w = if is_zh() { s(74) } else { s(68) };
        let btn_h = s(20);

        let text_w = unsafe {
            let hdc = CreateCompatibleDC(0);
            if hdc == 0 {
                s(340)
            } else {
                let font = win32::create_font("Segoe UI", -s(12), 600);
                let old = SelectObject(hdc, font);
                let wtxt = win32::to_wide(label);
                let mut sz = Size::default();
                let len = wtxt.len().saturating_sub(1) as i32;
                let _ = GetTextExtentPoint32W(hdc, wtxt.as_ptr(), len, &mut sz);
                let _ = SelectObject(hdc, old);
                win32::delete_gdi_object(font);
                let _ = DeleteDC(hdc);
                sz.cx.max(s(220))
            }
        };

        let left_pad = s(24);
        let gap = s(12);
        let right_pad = s(6);
        let mon = win32::monitor_rect_at(win32::POINT { x: 0, y: 0 });
        let max_w = (mon.width - s(32)).max(s(320));
        let bar_w = (left_pad + text_w + gap + btn_w + right_pad).min(max_w);
        let btn_top = (bar_h - btn_h) / 2;
        let revoke_rc = win32::RECT {
            left: bar_w - right_pad - btn_w,
            top: btn_top,
            right: bar_w - right_pad,
            bottom: btn_top + btn_h,
        };
        (bar_w, bar_h, revoke_rc)
    }

    unsafe fn draw_banner_content(
        dc: isize,
        cw: i32,
        ch: i32,
        dpi: i32,
        label: &str,
        revoke_rc: win32::RECT,
        hovered: bool,
        pressed: bool,
    ) {
        const TRANSPARENT: i32 = 1;
        const PS_SOLID: i32 = 0;
        const DT_SINGLELINE: u32 = 0x0020;
        const DT_VCENTER: u32 = 0x0004;
        const DT_CENTER: u32 = 0x0001;
        const DT_LEFT: u32 = 0x0000;
        const DT_END_ELLIPSIS: u32 = 0x0000_8000;

        let s = |v: i32| scale_px(v, dpi);
        unsafe {
            // Deep crimson translucent pill (#991B1B) with rose border (#FCA5A5)
            let bg_brush = win32::create_solid_brush(win32::rgb(153, 27, 27));
            let border_pen = CreatePen(PS_SOLID, 1, win32::rgb(252, 165, 165));
            let old_brush = SelectObject(dc, bg_brush);
            let old_pen = SelectObject(dc, border_pen);
            let _ = RoundRect(dc, 0, 0, cw, ch, s(14), s(14));

            // Leading bright status dot (#FECACA)
            let dot_brush = win32::create_solid_brush(win32::rgb(254, 202, 202));
            let dot_pen = CreatePen(PS_SOLID, 1, win32::rgb(254, 202, 202));
            let _ = SelectObject(dc, dot_brush);
            let _ = SelectObject(dc, dot_pen);
            let dot_d = s(7);
            let dot_y = (ch - dot_d) / 2;
            let _ = Ellipse(dc, s(10), dot_y, s(10) + dot_d, dot_y + dot_d);

            // Text message
            let _ = SetBkMode(dc, TRANSPARENT);
            let font = win32::create_font("Segoe UI", -s(12), 600);
            let old_font = SelectObject(dc, font);
            let _ = SetTextColor(dc, win32::rgb(255, 255, 255));
            let mut txt_rc = win32::RECT {
                left: s(22),
                top: 0,
                right: (revoke_rc.left - s(8)).max(s(30)),
                bottom: ch,
            };
            let wlabel = win32::to_wide(label);
            let _ = DrawTextW(
                dc,
                wlabel.as_ptr(),
                -1,
                &mut txt_rc,
                DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_END_ELLIPSIS,
            );

            // Right white capsule revoke button
            let btn_fill = if pressed {
                win32::rgb(254, 202, 202)
            } else if hovered {
                win32::rgb(254, 226, 226)
            } else {
                win32::rgb(255, 255, 255)
            };
            let btn_brush = win32::create_solid_brush(btn_fill);
            let btn_pen = CreatePen(PS_SOLID, 1, btn_fill);
            let _ = SelectObject(dc, btn_brush);
            let _ = SelectObject(dc, btn_pen);
            let _ = RoundRect(
                dc,
                revoke_rc.left,
                revoke_rc.top,
                revoke_rc.right,
                revoke_rc.bottom,
                s(10),
                s(10),
            );

            let btn_font = win32::create_font("Segoe UI", -s(11), 700);
            let _ = SelectObject(dc, btn_font);
            let _ = SetTextColor(dc, win32::rgb(153, 27, 27));
            let mut btn_txt_rc = revoke_rc;
            let wbtn = win32::to_wide(tr("Revoke", "立即收回"));
            let _ = DrawTextW(
                dc,
                wbtn.as_ptr(),
                -1,
                &mut btn_txt_rc,
                DT_SINGLELINE | DT_VCENTER | DT_CENTER,
            );

            let _ = SelectObject(dc, old_font);
            let _ = SelectObject(dc, old_brush);
            let _ = SelectObject(dc, old_pen);
            win32::delete_gdi_object(btn_font);
            win32::delete_gdi_object(font);
            win32::delete_gdi_object(btn_brush);
            win32::delete_gdi_object(btn_pen);
            win32::delete_gdi_object(dot_brush);
            win32::delete_gdi_object(dot_pen);
            win32::delete_gdi_object(bg_brush);
            win32::delete_gdi_object(border_pen);
        }
    }

    fn paint_banner(hwnd: isize) {
        const SRCCOPY: u32 = 0x00CC_0020;

        let snapshot = BANNER.with(|c| {
            c.borrow().as_ref().map(|st| {
                let label = format_banner_label(&st.controller_name, current_remaining_sec(st));
                (label, st.revoke_rc, st.hovered_revoke, st.pressed_revoke)
            })
        });

        let cr = win32::get_client_rect(hwnd);
        let cw = (cr.right - cr.left).max(1);
        let ch = (cr.bottom - cr.top).max(1);
        let dpi = win32::window_dpi(hwnd).max(96);

        unsafe {
            let mut ps: win32::PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            if hdc == 0 {
                return;
            }
            if let Some((label, revoke_rc, hovered, pressed)) = snapshot {
                let mem_dc = CreateCompatibleDC(hdc);
                let bmp = if mem_dc != 0 {
                    CreateCompatibleBitmap(hdc, cw, ch)
                } else {
                    0
                };
                if mem_dc != 0 && bmp != 0 {
                    let old_bmp = SelectObject(mem_dc, bmp);
                    draw_banner_content(mem_dc, cw, ch, dpi, &label, revoke_rc, hovered, pressed);
                    let _ = BitBlt(hdc, 0, 0, cw, ch, mem_dc, 0, 0, SRCCOPY);
                    let _ = SelectObject(mem_dc, old_bmp);
                    win32::delete_gdi_object(bmp);
                    let _ = DeleteDC(mem_dc);
                } else {
                    if bmp != 0 {
                        win32::delete_gdi_object(bmp);
                    }
                    if mem_dc != 0 {
                        let _ = DeleteDC(mem_dc);
                    }
                    // Direct-paint fallback when off-screen GDI buffer allocation fails
                    draw_banner_content(hdc, cw, ch, dpi, &label, revoke_rc, hovered, pressed);
                }
            }
            let _ = EndPaint(hwnd, &ps);
        }
    }

    unsafe extern "system" fn banner_wnd_proc(
        hwnd: isize,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        const WM_CANCELMODE: u32 = 0x001F;
        const WM_MOUSEACTIVATE: u32 = 0x0021;
        const MA_NOACTIVATE: isize = 3;
        const WM_MOUSEMOVE: u32 = 0x0200;
        const WM_LBUTTONDOWN: u32 = 0x0201;
        const WM_LBUTTONUP: u32 = 0x0202;
        const WM_CAPTURECHANGED: u32 = 0x0215;
        const SWP_NOSIZE: u32 = 0x0001;
        const SWP_NOZORDER: u32 = 0x0004;
        const SWP_NOACTIVATE: u32 = 0x0010;

        match msg {
            WM_MOUSEACTIVATE => MA_NOACTIVATE,
            win32::WM_ERASEBKGND => 1,
            win32::WM_PAINT => {
                paint_banner(hwnd);
                0
            }
            WM_LBUTTONDOWN => {
                // Security red line: block ALL remote-injected mouse events on the security banner
                // (prevents remote dragging or spoofing host physical clicks).
                if win32::get_message_extra_info() == win32::RUST_KVM_EXTRA_INFO {
                    return 0;
                }
                let mx = (lparam & 0xFFFF) as i16 as i32;
                let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let action = BANNER.with(|c| {
                    let mut g = c.borrow_mut();
                    let Some(st) = g.as_mut() else {
                        return 0u8;
                    };
                    if pt_in_rect(st.revoke_rc, mx, my) {
                        st.pressed_revoke = true;
                        st.dragging = false;
                        return 1u8;
                    }
                    if let Some(pt) = win32::get_cursor_pos() {
                        let wr = win32::get_window_rect(hwnd);
                        st.dragging = true;
                        st.pressed_revoke = false;
                        st.drag_offset_x = pt.x - wr.left;
                        return 2u8;
                    }
                    0u8
                });
                if action != 0 {
                    win32::set_capture(hwnd);
                    if action == 1 {
                        win32::invalidate_window_no_erase(hwnd);
                    }
                }
                0
            }
            WM_MOUSEMOVE => {
                if win32::get_message_extra_info() == win32::RUST_KVM_EXTRA_INFO {
                    return 0;
                }
                let mx = (lparam & 0xFFFF) as i16 as i32;
                let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let (dragging, drag_off, bar_w, hovered_changed) = BANNER.with(|c| {
                    let mut g = c.borrow_mut();
                    let Some(st) = g.as_mut() else {
                        return (false, 0, 0, false);
                    };
                    if !st.tracking_leave {
                        st.tracking_leave = win32::track_mouse_leave(hwnd);
                    }
                    if st.dragging {
                        return (true, st.drag_offset_x, st.bar_w, false);
                    }
                    let over = pt_in_rect(st.revoke_rc, mx, my);
                    let diff = st.hovered_revoke != over;
                    st.hovered_revoke = over;
                    (false, 0, st.bar_w, diff)
                });
                if dragging {
                    if let Some(pt) = win32::get_cursor_pos() {
                        let dpi = win32::window_dpi(hwnd).max(96);
                        let margin = scale_px(8, dpi);
                        let top_y = scale_px(4, dpi);
                        let mon = win32::monitor_rect_at(win32::POINT { x: 0, y: 0 });
                        let min_x = mon.left + margin;
                        let max_x = (mon.right() - bar_w - margin).max(min_x);
                        let next_x = (pt.x - drag_off).clamp(min_x, max_x);
                        let next_y = mon.top + top_y;
                        BANNER.with(|c| {
                            if let Some(st) = c.borrow_mut().as_mut() {
                                st.custom_x = Some(next_x);
                            }
                        });
                        unsafe {
                            let _ = SetWindowPos(
                                hwnd,
                                0,
                                next_x,
                                next_y,
                                0,
                                0,
                                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
                            );
                        }
                    }
                } else if hovered_changed {
                    win32::invalidate_window_no_erase(hwnd);
                }
                0
            }
            WM_LBUTTONUP => {
                if win32::get_message_extra_info() == win32::RUST_KVM_EXTRA_INFO {
                    return 0;
                }
                let mx = (lparam & 0xFFFF) as i16 as i32;
                let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let fire_revoke = BANNER.with(|c| {
                    let mut g = c.borrow_mut();
                    let Some(st) = g.as_mut() else {
                        return false;
                    };
                    let was_pressed = st.pressed_revoke;
                    st.pressed_revoke = false;
                    st.dragging = false;
                    was_pressed && pt_in_rect(st.revoke_rc, mx, my)
                });
                win32::release_capture();
                win32::invalidate_window_no_erase(hwnd);
                if fire_revoke {
                    let _ = server::reverse_revoke(protocol::REV_REASON_REVOKED_BY_HOST);
                }
                0
            }
            WM_CAPTURECHANGED | WM_CANCELMODE => {
                let changed = BANNER.with(|c| {
                    if let Some(st) = c.borrow_mut().as_mut() {
                        let was = st.dragging || st.pressed_revoke;
                        st.dragging = false;
                        st.pressed_revoke = false;
                        was
                    } else {
                        false
                    }
                });
                if changed {
                    win32::invalidate_window_no_erase(hwnd);
                }
                0
            }
            win32::WM_CLOSE => {
                // Prevent dismissing the host security banner while a reverse lease is active.
                if server::is_reverse_active() {
                    return 0;
                }
                win32::default_wnd_proc(hwnd, msg, wparam, lparam)
            }
            win32::WM_MOUSELEAVE => {
                let changed = BANNER.with(|c| {
                    if let Some(st) = c.borrow_mut().as_mut() {
                        st.tracking_leave = false;
                        let diff = st.hovered_revoke;
                        st.hovered_revoke = false;
                        diff
                    } else {
                        false
                    }
                });
                if changed {
                    win32::invalidate_window_no_erase(hwnd);
                }
                0
            }
            win32::WM_TIMER if wparam == TIMER_REV_BANNER_TICK => {
                win32::invalidate_window_no_erase(hwnd);
                0
            }
            win32::WM_DESTROY => {
                win32::kill_timer(hwnd, TIMER_REV_BANNER_TICK);
                BANNER.with(|c| {
                    let mut g = c.borrow_mut();
                    if g.as_ref().map(|st| st.hwnd == hwnd).unwrap_or(false) {
                        g.take();
                    }
                });
                0
            }
            _ => win32::default_wnd_proc(hwnd, msg, wparam, lparam),
        }
    }

    pub fn sync(snap: &server::ReverseStateSnapshot, is_server: bool) {
        if cfg!(test) {
            return;
        }
        if !is_server || snap.state != "active" {
            destroy();
            return;
        }
        let Some(ref act) = snap.active else {
            destroy();
            return;
        };

        const WS_POPUP: u32 = 0x8000_0000;
        const WS_EX_TOPMOST: u32 = 0x0000_0008;
        const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
        const WS_EX_LAYERED: u32 = 0x0008_0000;
        const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
        const LWA_ALPHA: u32 = 0x0000_0002;
        const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
        const DWMWCP_ROUND: u32 = 2;

        let name = if act.controller_name.trim().is_empty() {
            act.controller_id.clone()
        } else {
            act.controller_name.clone()
        };
        let rem = act.remaining_sec;
        let label = format_banner_label(&name, rem);

        let existing_hwnd = BANNER.with(|c| c.borrow().as_ref().map(|s| s.hwnd).unwrap_or(0));
        let hwnd = if existing_hwnd != 0 {
            existing_hwnd
        } else {
            if !BANNER_CLASS_REGISTERED.swap(true, Ordering::AcqRel) {
                let bg = win32::create_solid_brush(win32::rgb(153, 27, 27));
                let _ = win32::register_main_window_class(BANNER_CLASS, banner_wnd_proc, bg);
            }
            let wcls = win32::to_wide(BANNER_CLASS);
            let wtitle = win32::to_wide("RustKVM Reverse Control Security Banner");
            let h = unsafe {
                CreateWindowExW(
                    WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED,
                    wcls.as_ptr(),
                    wtitle.as_ptr(),
                    WS_POPUP,
                    0,
                    0,
                    400,
                    28,
                    0,
                    0,
                    win32::current_module_handle(),
                    null_mut(),
                )
            };
            if h == 0 {
                return;
            }
            unsafe {
                let _ = SetLayeredWindowAttributes(h, 0, 235, LWA_ALPHA);
                let pref: u32 = DWMWCP_ROUND;
                let _ = DwmSetWindowAttribute(
                    h,
                    DWMWA_WINDOW_CORNER_PREFERENCE,
                    (&pref as *const u32).cast(),
                    std::mem::size_of::<u32>() as u32,
                );
            }
            BANNER.with(|c| {
                *c.borrow_mut() = Some(BannerState {
                    hwnd: h,
                    controller_name: name.clone(),
                    remaining_base_sec: rem,
                    remaining_synced_at: Instant::now(),
                    timer_active: false,
                    hovered_revoke: false,
                    pressed_revoke: false,
                    tracking_leave: false,
                    dragging: false,
                    drag_offset_x: 0,
                    custom_x: None,
                    bar_w: 400,
                    revoke_rc: win32::RECT::default(),
                });
            });
            h
        };

        let (bar_w, bar_h, revoke_rc) = measure_banner_geometry(hwnd, &label);
        let dpi = win32::window_dpi(hwnd).max(96);
        let margin = scale_px(8, dpi);
        let top_y = scale_px(4, dpi);
        let mon = win32::monitor_rect_at(win32::POINT { x: 0, y: 0 });
        let min_x = mon.left + margin;
        let max_x = (mon.right() - bar_w - margin).max(min_x);
        let default_x = (mon.left + (mon.width - bar_w) / 2).clamp(min_x, max_x);

        let (x, y, want_timer, was_timer) = BANNER.with(|c| {
            let mut g = c.borrow_mut();
            let Some(st) = g.as_mut() else {
                return (default_x, mon.top + top_y, false, false);
            };
            st.controller_name = name;
            st.remaining_base_sec = rem;
            st.remaining_synced_at = Instant::now();
            st.bar_w = bar_w;
            st.revoke_rc = revoke_rc;
            let chosen_x = st.custom_x.map(|cx| cx.clamp(min_x, max_x)).unwrap_or(default_x);
            let want = rem.is_some();
            let prev = st.timer_active;
            st.timer_active = want;
            (chosen_x, mon.top + top_y, want, prev)
        });

        if want_timer && !was_timer {
            win32::set_timer(hwnd, TIMER_REV_BANNER_TICK, 1000);
        } else if !want_timer && was_timer {
            win32::kill_timer(hwnd, TIMER_REV_BANNER_TICK);
        }

        let rc = win32::RECT {
            left: x,
            top: y,
            right: x + bar_w,
            bottom: y + bar_h,
        };
        win32::set_window_pos_topmost_noactivate(hwnd, rc);
        win32::show_window(hwnd, win32::SW_SHOWNOACTIVATE);
        win32::invalidate_window_no_erase(hwnd);
    }

    pub fn destroy() {
        let hwnd = BANNER.with(|c| c.borrow_mut().take().map(|st| st.hwnd).unwrap_or(0));
        if hwnd != 0 {
            win32::kill_timer(hwnd, TIMER_REV_BANNER_TICK);
            win32::destroy_window(hwnd);
        }
    }
}

fn edge_to_index(edge: ScreenEdge) -> usize {
    match edge {
        ScreenEdge::Right => 0,
        ScreenEdge::Left => 1,
        ScreenEdge::Top => 2,
        ScreenEdge::Bottom => 3,
    }
}

fn index_to_edge(idx: u32) -> ScreenEdge {
    match idx {
        1 => ScreenEdge::Left,
        2 => ScreenEdge::Top,
        3 => ScreenEdge::Bottom,
        _ => ScreenEdge::Right,
    }
}

fn service_state_str(st: ServiceState) -> &'static str {
    match st {
        ServiceState::Running => "running",
        ServiceState::Stopped => "stopped",
        ServiceState::NotInstalled => "not_installed",
    }
}

fn webview_user_data_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local).join("RustKVM").join("WebView2");
    }
    std::env::temp_dir().join("RustKVM_WebView2")
}

struct UiHandles {
    hwnd: isize,
    canvas_brush: isize,
    is_elevated: bool,
    status_level: AtomicU8,
    laptop_blanked: AtomicBool,
}

static UI: OnceLock<UiHandles> = OnceLock::new();

/// Bring the main RustKVM control panel window to the front (e.g. from Viewer System Settings).
pub fn show_main_window() {
    if let Some(ui) = UI.get() {
        unsafe {
            let _ = win32::PostMessageW(ui.hwnd, WM_APP_ACTIVATE, 0, 0);
        }
    }
}

/// Notify the main RustKVM control panel that shared settings (`rust-kvm.ini`) were updated
/// from the Remote Desktop Viewer title bar or System Settings dialog.
pub fn notify_settings_changed() {
    if let Some(ui) = UI.get() {
        unsafe {
            let _ = win32::PostMessageW(ui.hwnd, WM_APP_SYNC_SETTINGS, 0, 0);
        }
    }
}

struct RunningWorker {
    mode: AppMode,
    client_stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

struct GuiRuntime {
    rx: mpsc::Receiver<UiEvent>,
    tx: mpsc::Sender<UiEvent>,
    worker: Option<RunningWorker>,
    exiting: bool,
    settings: AppSettings,
    boot_start: bool,
    service_state: ServiceState,
    last_status_idle: bool,
    status_text: String,
    local_ip_primary: String,
    local_ip_others: Vec<String>,
    single_instance: Option<win32::SingleInstanceGuard>,
    tray_added: bool,
    last_tray_tip: String,
    webview: Option<WebViewHost>,
    wv_ready: bool,
    logs: VecDeque<String>,
    drop_target_id: String,
    shown_for_reverse_prompt: bool,
    client_proxy_key: Option<(u16, String)>,
    opened_reverse_viewer_lease: Option<u64>,
}

thread_local! {
    static RT: RefCell<Option<GuiRuntime>> = const { RefCell::new(None) };
}

fn collect_local_ips() -> (String, Vec<String>) {
    let ips: Vec<String> = win32::local_ipv4_interfaces()
        .into_iter()
        .map(|(ip, _)| ip.to_string())
        .collect();
    if ips.is_empty() {
        return (String::new(), Vec::new());
    }
    let preferred = ips
        .iter()
        .find(|ip| ip.starts_with("192.168.") && !ip.starts_with("192.168.250."))
        .or_else(|| ips.iter().find(|ip| ip.starts_with("192.168.")))
        .unwrap_or(&ips[0])
        .clone();
    let others: Vec<String> = ips.into_iter().filter(|x| x != &preferred).collect();
    (preferred, others)
}

fn format_ip_extra(others: &[String]) -> String {
    if others.is_empty() {
        String::new()
    } else if others.len() == 1 {
        if is_zh() {
            format!("(其他: {})", others[0])
        } else {
            format!("(other: {})", others[0])
        }
    } else if is_zh() {
        format!("(其他: {} 等 {} 个)", others[0], others.len())
    } else {
        format!("(other: {} +{})", others[0], others.len() - 1)
    }
}

fn is_running() -> bool {
    RT.with(|cell| {
        cell.borrow()
            .as_ref()
            .map(|rt| rt.worker.is_some())
            .unwrap_or(false)
    })
}

fn is_exiting() -> bool {
    RT.with(|cell| {
        cell.borrow()
            .as_ref()
            .map(|rt| rt.exiting)
            .unwrap_or(false)
    })
}

fn current_mode() -> AppMode {
    RT.with(|cell| {
        cell.borrow()
            .as_ref()
            .map(|rt| rt.settings.mode)
            .unwrap_or(AppMode::Server)
    })
}

fn serialize_device_cards_json(cards: &[server::DeviceCardInfo]) -> String {
    let mut out = String::from("[");
    for (idx, d) in cards.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let rtt = match d.rtt_ms {
            Some(ms) => ms.to_string(),
            None => "null".to_string(),
        };
        let edge = d.edge.map(|e| e.as_str()).unwrap_or("none");
        let quality = d.quality.map(|q| q.as_str()).unwrap_or("inherit");
        let audio = match d.audio {
            Some(true) => "true",
            Some(false) => "false",
            None => "null",
        };
        out.push_str(&format!(
            concat!(
                "{{\"id\":\"{}\",\"name\":\"{}\",\"alias\":\"{}\",\"peer\":\"{}\",",
                "\"is_wan\":{},\"online\":{},\"active\":{},\"power_state\":\"{}\",\"blanked\":{},",
                "\"rtt_ms\":{},\"can_wake\":{},\"edge\":\"{}\",\"edge_order\":{},\"hotkey_slot\":{},",
                "\"trusted_reverse\":{},\"trusted_reverse_scope\":\"{}\",\"reverse_capable\":{},",
                "\"reverse_controlling\":{},\"quality\":\"{}\",\"audio\":{}}}"
            ),
            json_escape(&d.id),
            json_escape(&d.name),
            json_escape(&d.alias),
            json_escape(&d.peer),
            d.is_wan,
            d.online,
            d.active,
            power_state_str(d.online, d.power_state),
            d.blanked,
            rtt,
            d.can_wake,
            edge,
            d.edge_order,
            d.hotkey_slot,
            d.trusted_reverse,
            d.trusted_reverse_scope.as_str(),
            d.reverse_capable,
            d.reverse_controlling,
            quality,
            audio
        ));
    }
    out.push(']');
    out
}

fn serialize_host_reverse_json(snap: &server::ReverseStateSnapshot) -> String {
    let pending_json = match snap.pending {
        Some(ref p) => format!(
            concat!(
                "{{\"request_id\":{},\"requester_id\":\"{}\",\"requester_name\":\"{}\",",
                "\"requester_peer\":\"{}\",\"is_wan\":{},\"mode\":\"{}\",",
                "\"expires_in_sec\":{},\"total_timeout_sec\":{}}}"
            ),
            p.request_id,
            json_escape(&p.requester_id),
            json_escape(&p.requester_name),
            json_escape(&p.requester_peer),
            p.is_wan,
            p.mode.as_str(),
            p.expires_in_sec,
            p.total_timeout_sec
        ),
        None => "null".to_string(),
    };
    let active_json = match snap.active {
        Some(ref a) => {
            let rem = match a.remaining_sec {
                Some(sec) => sec.to_string(),
                None => "null".to_string(),
            };
            format!(
                concat!(
                    "{{\"lease_id\":\"{}\",\"controller_id\":\"{}\",\"controller_name\":\"{}\",",
                    "\"is_wan\":{},\"mode\":\"{}\",\"granted_kind\":\"{}\",\"remaining_sec\":{},",
                    "\"cursor_loc\":\"{}\",\"secure_desk\":{},\"uipi_warn\":{},",
                    "\"screen_streaming\":{},\"audio_streaming\":{},\"monitor_index\":{},\"monitor_count\":{}}}"
                ),
                json_escape(&a.lease_id_hex),
                json_escape(&a.controller_id),
                json_escape(&a.controller_name),
                a.is_wan,
                a.mode.as_str(),
                granted_kind_str(a.granted_kind),
                rem,
                a.cursor_loc.as_str(),
                a.secure_desk,
                a.uipi_warn,
                a.screen_streaming,
                a.audio_streaming,
                a.monitor_index,
                a.monitor_count
            )
        }
        None => "null".to_string(),
    };
    let last_event_json = match snap.last_event {
        Some(ref e) => format!(
            "{{\"reason\":\"{}\",\"device_name\":\"{}\",\"cooldown_sec\":{}}}",
            json_escape(e.reason_str),
            json_escape(&e.device_name),
            e.cooldown_sec
        ),
        None => "null".to_string(),
    };
    format!(
        "{{\"state\":\"{}\",\"pending\":{},\"active\":{},\"last_event\":{}}}",
        snap.state, pending_json, active_json, last_event_json
    )
}

fn serialize_client_reverse_json(snap: &client::ClientReverseSnapshot) -> String {
    let pending_json = match snap.pending {
        Some(ref p) => {
            let mode_s = ReverseMode::from_u8(p.mode)
                .unwrap_or(ReverseMode::InputOnly)
                .as_str();
            format!(
                "{{\"request_id\":{},\"mode\":\"{}\",\"expires_in_sec\":{},\"total_timeout_sec\":{}}}",
                p.request_id, mode_s, p.expires_in_sec, p.total_timeout_sec
            )
        }
        None => "null".to_string(),
    };
    let active_json = match snap.active {
        Some(ref a) => {
            let mode_s = ReverseMode::from_u8(a.mode)
                .unwrap_or(ReverseMode::InputOnly)
                .as_str();
            let rem = if a.granted_kind == protocol::REV_GRANT_TIMED {
                a.remaining_sec.to_string()
            } else {
                "null".to_string()
            };
            format!(
                concat!(
                    "{{\"lease_id\":\"{:016x}\",\"mode\":\"{}\",\"granted_kind\":\"{}\",",
                    "\"remaining_sec\":{},\"cursor_loc\":\"{}\",\"secure_desk\":{},\"uipi_warn\":{},",
                    "\"screen_streaming\":{},\"audio_streaming\":{},\"monitor_index\":{},\"monitor_count\":{}}}"
                ),
                a.lease_id,
                mode_s,
                granted_kind_str(a.granted_kind),
                rem,
                a.cursor_loc.as_str(),
                a.secure_desk,
                a.uipi_warn,
                a.screen_streaming,
                a.audio_streaming,
                a.monitor_index,
                a.monitor_count
            )
        }
        None => "null".to_string(),
    };
    let last_event_json = match snap.last_event {
        Some(ref e) => format!(
            "{{\"reason\":\"{}\",\"device_name\":\"{}\",\"cooldown_sec\":{}}}",
            protocol::reverse_reason_str(e.reason),
            json_escape(&e.host_name),
            e.cooldown_sec
        ),
        None => "null".to_string(),
    };
    let policy_s = ReversePolicy::from_u8(snap.host_reverse_policy).as_str();
    let trust_scope_s = ReverseMode::from_u8(snap.host_trusted_scope)
        .unwrap_or(ReverseMode::InputOnly)
        .as_str();
    format!(
        concat!(
            "{{\"state\":\"{}\",\"pending\":{},\"active\":{},\"last_event\":{},",
            "\"host_connected\":{},\"host_id\":\"{}\",\"host_name\":\"{}\",",
            "\"host_reverse_capable\":{},\"host_reverse_enabled\":{},\"host_screen_supported\":{},",
            "\"host_reverse_policy\":\"{}\",\"host_wan_allowed\":{},\"host_svc_ready\":{},",
            "\"host_trusted_self\":{},\"host_trusted_scope\":\"{}\",",
            "\"host_monitor_count\":{},\"self_is_wan\":{},\"via_system_service\":{}}}"
        ),
        snap.phase.as_str(),
        pending_json,
        active_json,
        last_event_json,
        snap.host_connected,
        json_escape(&snap.host_id),
        json_escape(&snap.host_name),
        snap.host_reverse_capable,
        snap.host_reverse_enabled,
        snap.host_screen_supported,
        policy_s,
        snap.host_wan_allowed,
        snap.host_svc_ready,
        snap.host_trusted_self,
        trust_scope_s,
        snap.host_monitor_count,
        snap.self_is_wan,
        snap.via_system_service
    )
}

fn resolve_effective_drop_target(cards: &[server::DeviceCardInfo], preferred: &str) -> String {
    if !preferred.is_empty() && cards.iter().any(|c| c.online && c.id == preferred) {
        return preferred.to_string();
    }
    if let Some(active) = cards.iter().find(|c| c.online && c.active) {
        return active.id.clone();
    }
    cards
        .iter()
        .find(|c| c.online)
        .map(|c| c.id.clone())
        .unwrap_or_default()
}

fn build_state_json(ui: &UiHandles, rt: &GuiRuntime, force_sync_form: bool) -> String {
    let (cards, reverse_json) = match rt.settings.mode {
        AppMode::Server => (
            server::device_cards(),
            serialize_host_reverse_json(&server::reverse_state_snapshot()),
        ),
        AppMode::Client => (
            Vec::new(),
            serialize_client_reverse_json(&client::client_reverse_snapshot()),
        ),
    };
    let devs_json = serialize_device_cards_json(&cards);
    let drop_target_id = if rt.settings.mode == AppMode::Server {
        resolve_effective_drop_target(&cards, &rt.drop_target_id)
    } else {
        String::new()
    };

    let s = &rt.settings;
    let level = u8_to_level(ui.status_level.load(Ordering::Acquire));
    let ip_extra = format_ip_extra(&rt.local_ip_others);
    let speed_str = format!("{:.2}", s.speed)
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_string();
    let speed_display = if speed_str.contains('.') {
        speed_str
    } else {
        format!("{speed_str}.0")
    };

    let asr_pack = crate::asr::get_pack_snapshot();
    format!(
        concat!(
            "{{\"type\":\"state\",\"version\":\"{}\",\"lang\":\"{}\",\"running\":{},\"mode\":\"{}\",",
            "\"status_text\":\"{}\",\"status_level\":\"{}\",\"local_ip_primary\":\"{}\",\"local_ip_extra\":\"{}\",",
            "\"devices\":{},\"drop_target_id\":\"{}\",\"reverse\":{},\"blanked\":{},\"is_elevated\":{},\"service_state\":\"{}\",\"boot_start\":{},",
            "\"force_sync_form\":{},",
            "\"asr_pack\":{{\"installed\":{},\"downloading\":{},\"percent\":{},\"downloaded_mb\":{},\"total_mb\":{},\"installed_mb\":{},\"stage\":\"{}\",\"error\":\"{}\"}},",
            "\"settings\":{{",
            "\"edge\":{},\"barrier\":{},\"primary_only\":{},\"server_ip\":\"{}\",\"speed\":\"{}\",",
            "\"relative_mode\":{},\"device_name\":\"{}\",\"secret\":\"{}\",\"port\":{},\"remote_quality\":{},",
            "\"wake_mac\":\"{}\",\"mobile_enabled\":{},\"mobile_port\":{},\"wan_host\":\"{}\",",
            "\"voice_asr_mode\":{},",
            "\"clipboard_sync\":{},\"udp_fast_path\":{},\"minimize_to_tray\":{},\"auto_start\":{},",
            "\"reverse_policy\":\"{}\",\"reverse_allow_wan\":{},\"allow_trusted_on_lockscreen\":{},",
            "\"reverse_shake_reclaim\":{},\"reverse_req_timeout_s\":{}",
            "}}}}"
        ),
        json_escape(env!("CARGO_PKG_VERSION")),
        if is_zh() { "zh" } else { "en" },
        rt.worker.is_some(),
        match s.mode {
            AppMode::Server => "server",
            AppMode::Client => "client",
        },
        json_escape(&rt.status_text),
        level_str(level),
        json_escape(&rt.local_ip_primary),
        json_escape(&ip_extra),
        devs_json,
        json_escape(&drop_target_id),
        reverse_json,
        ui.laptop_blanked.load(Ordering::Acquire),
        ui.is_elevated,
        service_state_str(rt.service_state),
        rt.boot_start,
        force_sync_form,
        asr_pack.installed,
        asr_pack.downloading,
        asr_pack.percent,
        asr_pack.downloaded_mb,
        asr_pack.total_mb,
        asr_pack.installed_mb,
        json_escape(&asr_pack.stage),
        json_escape(&asr_pack.error),
        edge_to_index(s.edge),
        s.barrier,
        s.primary_only,
        json_escape(&s.server_ip),
        json_escape(&speed_display),
        s.relative_mode,
        json_escape(&s.device_name),
        json_escape(&s.secret),
        s.port,
        s.remote_quality.combo_index(),
        json_escape(&s.wake_mac),
        s.mobile_enabled,
        s.mobile_port,
        json_escape(&s.wan_host),
        s.voice_asr_mode.combo_index(),
        s.clipboard_sync,
        s.udp_fast_path,
        s.minimize_to_tray,
        s.auto_start,
        s.reverse_policy.as_str(),
        s.reverse_allow_wan,
        s.allow_trusted_on_lockscreen,
        s.reverse_shake_reclaim,
        s.reverse_req_timeout_s
    )
}

fn push_state(ui: &UiHandles, force_sync_form: bool) {
    RT.with(|cell| {
        let borrow = cell.borrow();
        let Some(rt) = borrow.as_ref() else {
            return;
        };
        if !rt.wv_ready {
            return;
        }
        if let Some(wv) = rt.webview.as_ref() {
            let payload = build_state_json(ui, rt, force_sync_form);
            wv.post_json(&payload);
        }
    });
}

fn push_toast(text: &str) {
    let payload = format!("{{\"type\":\"toast\",\"text\":\"{}\"}}", json_escape(text));
    RT.with(|cell| {
        if let Some(rt) = cell.borrow().as_ref()
            && rt.wv_ready
            && let Some(wv) = rt.webview.as_ref()
        {
            wv.post_json(&payload);
        }
    });
}

fn build_phone_state_json() -> String {
    let snap = crate::phone::get_wifi_scan_snapshot();
    let mut arr = String::from("[");
    for (idx, p) in snap.phones.iter().enumerate() {
        if idx > 0 {
            arr.push(',');
        }
        arr.push_str(&format!(
            "{{\"id\":\"{}\",\"endpoint\":\"{}\",\"ip\":\"{}\",\"port\":{},\"name\":\"{}\",\"kind\":\"{}\",\"connected\":{},\"active\":{},\"direct_wifi\":{}}}",
            json_escape(&p.id),
            json_escape(&p.endpoint),
            json_escape(&p.ip),
            p.port,
            json_escape(&p.name),
            p.kind.as_str(),
            p.connected,
            p.active,
            p.direct_wifi
        ));
    }
    arr.push(']');
    format!(
        "{{\"type\":\"phone_state\",\"adb_ready\":{},\"adb_path\":\"{}\",\"scanning\":{},\"last_error\":\"{}\",\"phones\":{}}}",
        snap.adb_ready,
        json_escape(&snap.adb_path),
        snap.scanning,
        json_escape(&snap.last_error),
        arr
    )
}

fn push_phone_state() {
    let payload = build_phone_state_json();
    RT.with(|cell| {
        if let Some(rt) = cell.borrow().as_ref()
            && rt.wv_ready
            && let Some(wv) = rt.webview.as_ref()
        {
            wv.post_json(&payload);
        }
    });
}

fn push_view(view: &str, tab: Option<usize>) {
    let payload = match tab {
        Some(t) => format!("{{\"type\":\"view\",\"view\":\"{view}\",\"tab\":{t}}}"),
        None => format!("{{\"type\":\"view\",\"view\":\"{view}\"}}"),
    };
    RT.with(|cell| {
        if let Some(rt) = cell.borrow().as_ref()
            && rt.wv_ready
            && let Some(wv) = rt.webview.as_ref()
        {
            wv.post_json(&payload);
        }
    });
}

fn append_log(line: &str) {
    let payload = format!("{{\"type\":\"log\",\"line\":\"{}\"}}", json_escape(line));
    RT.with(|cell| {
        if let Some(rt) = cell.borrow_mut().as_mut() {
            rt.logs.push_back(line.to_string());
            while rt.logs.len() > 260 {
                rt.logs.pop_front();
            }
            if rt.wv_ready
                && let Some(wv) = rt.webview.as_ref()
            {
                wv.post_json(&payload);
            }
        }
    });
}

fn push_all_logs() {
    RT.with(|cell| {
        let borrow = cell.borrow();
        let Some(rt) = borrow.as_ref() else {
            return;
        };
        if !rt.wv_ready {
            return;
        }
        let Some(wv) = rt.webview.as_ref() else {
            return;
        };
        let mut out = String::from("{\"type\":\"logs\",\"lines\":[");
        for (i, line) in rt.logs.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(&json_escape(line));
            out.push('"');
        }
        out.push_str("]}");
        wv.post_json(&out);
    });
}

fn ensure_tray_icon(ui: &UiHandles, force_readd: bool) {
    let (need, tip) = RT.with(|cell| {
        if let Some(rt) = cell.borrow().as_ref() {
            (force_readd || !rt.tray_added, rt.last_tray_tip.clone())
        } else {
            (false, String::new())
        }
    });
    if !need {
        return;
    }
    let ok = win32::tray_add(ui.hwnd, TRAY_ID, WM_APP_TRAY, &tip);
    RT.with(|cell| {
        if let Some(rt) = cell.borrow_mut().as_mut() {
            rt.tray_added = ok;
        }
    });
}

fn set_status(ui: &UiHandles, text: &str, level: StatusLevel) {
    let next_lv = level_to_u8(level);
    let unchanged = ui.status_level.load(Ordering::Acquire) == next_lv
        && RT.with(|cell| {
            cell.borrow()
                .as_ref()
                .map(|rt| rt.status_text == text)
                .unwrap_or(false)
        });
    if unchanged {
        return;
    }
    ui.status_level.store(next_lv, Ordering::Release);
    let tray_state = match level {
        StatusLevel::Idle => "Idle",
        StatusLevel::Waiting => "Waiting",
        StatusLevel::Connected => "Connected",
        StatusLevel::Controlling => "Active",
        StatusLevel::Error => "Error",
        StatusLevel::Reverse => "Reverse Controlled",
    };
    let tip = format!("RustKVM - {tray_state}");
    RT.with(|cell| {
        if let Some(rt) = cell.borrow_mut().as_mut() {
            rt.last_status_idle = level == StatusLevel::Idle;
            rt.status_text = text.to_string();
            rt.last_tray_tip = tip.clone();
        }
    });
    push_state(ui, false);
    if !cfg!(test) && !win32::tray_update_tip(ui.hwnd, TRAY_ID, &tip) {
        let added = win32::tray_add(ui.hwnd, TRAY_ID, WM_APP_TRAY, &tip);
        RT.with(|cell| {
            if let Some(rt) = cell.borrow_mut().as_mut() {
                rt.tray_added = added;
            }
        });
    }
}

fn refresh_local_ip_ui(ui: &UiHandles, log_on_change: bool) {
    let (new_primary, new_others) = collect_local_ips();
    let changed = RT.with(|cell| {
        if let Some(rt) = cell.borrow_mut().as_mut() {
            let diff = rt.local_ip_primary != new_primary || rt.local_ip_others != new_others;
            rt.local_ip_primary = new_primary.clone();
            rt.local_ip_others = new_others.clone();
            diff
        } else {
            false
        }
    });
    if changed {
        push_state(ui, false);
        if log_on_change {
            let extra = format_ip_extra(&new_others);
            let display = if new_primary.is_empty() {
                tr("No LAN IP detected", "未检测到局域网 IP").to_string()
            } else if extra.is_empty() {
                new_primary
            } else {
                format!("{new_primary} {extra}")
            };
            append_log(&if is_zh() {
                format!("[网络变化] 检测到本机 IP 更新：{display}")
            } else {
                format!("[Network] Local LAN IP updated: {display}")
            });
        }
    }
}

fn sync_client_service_proxy(ui: &UiHandles) {
    if cfg!(test) {
        return;
    }
    enum ProxyOp {
        None,
        Attach {
            ipc_port: u16,
            secret: String,
            tx: mpsc::Sender<UiEvent>,
        },
        Detach,
    }
    let op = RT.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return ProxyOp::None;
        };
        let should_attach = !rt.exiting
            && rt.settings.mode == AppMode::Client
            && rt.service_state == ServiceState::Running
            && rt.worker.is_none()
            && !rt.settings.secret.trim().is_empty();
        if should_attach {
            let ipc_port = service::system_client_ipc_port(rt.settings.port);
            let secret = rt.settings.secret.clone();
            let key = (ipc_port, secret.clone());
            if rt.client_proxy_key.as_ref() != Some(&key) {
                rt.client_proxy_key = Some(key);
                return ProxyOp::Attach {
                    ipc_port,
                    secret,
                    tx: rt.tx.clone(),
                };
            }
            ProxyOp::None
        } else if rt.client_proxy_key.take().is_some() {
            ProxyOp::Detach
        } else {
            ProxyOp::None
        }
    });

    match op {
        ProxyOp::Attach {
            ipc_port,
            secret,
            tx,
        } => {
            let sink = EventSink::gui(tx, ui.hwnd, WM_APP_UI_EVENT);
            client::attach_service_ipc_proxy(ipc_port, secret, sink);
        }
        ProxyOp::Detach => {
            client::detach_service_ipc_proxy();
        }
        ProxyOp::None => {}
    }
}

fn detach_client_service_proxy_now() {
    let had = RT.with(|cell| {
        cell.borrow_mut()
            .as_mut()
            .and_then(|rt| rt.client_proxy_key.take())
            .is_some()
    });
    if had {
        client::detach_service_ipc_proxy();
    }
}

fn maybe_hide_reverse_prompt_window(ui: &UiHandles) {
    let should_hide = RT.with(|cell| {
        cell.borrow_mut()
            .as_mut()
            .map(|rt| {
                if rt.shown_for_reverse_prompt {
                    rt.shown_for_reverse_prompt = false;
                    true
                } else {
                    false
                }
            })
            .unwrap_or(false)
    });
    if should_hide && !cfg!(test) {
        // Auto-return main console to tray after finishing an approval prompt that woke it.
        win32::show_window(ui.hwnd, win32::SW_HIDE);
    }
}

fn sync_reverse_ui_state(ui: &UiHandles) {
    let mode = current_mode();
    match mode {
        AppMode::Server => {
            let snap = server::reverse_state_snapshot();
            reverse_banner::sync(&snap, true);
            if snap.state != "pending" {
                maybe_hide_reverse_prompt_window(ui);
            }
            // Pull latest persisted profiles (e.g. newly approved trust credentials) into runtime cache.
            let live_profiles = crate::config::runtime_snapshot().device_profiles;
            RT.with(|cell| {
                if let Some(rt) = cell.borrow_mut().as_mut() {
                    rt.settings.device_profiles = live_profiles;
                }
            });
            if snap.state == "active" {
                let cname = snap
                    .active
                    .as_ref()
                    .map(|a| {
                        if a.controller_name.trim().is_empty() {
                            a.controller_id.clone()
                        } else {
                            a.controller_name.clone()
                        }
                    })
                    .unwrap_or_else(|| "Laptop".to_string());
                let label = if is_zh() {
                    format!("正在被 {cname} 反控")
                } else {
                    format!("Controlled by {cname}")
                };
                set_status(ui, &label, StatusLevel::Reverse);
                return;
            }
            if u8_to_level(ui.status_level.load(Ordering::Acquire)) == StatusLevel::Reverse {
                if is_running() {
                    let devices = server::connected_devices();
                    if let Some(active) = devices.iter().find(|d| d.active) {
                        let tag = if active.is_wan {
                            tr("WAN", "公网")
                        } else {
                            tr("LAN", "局域网")
                        };
                        let label = if devices.len() >= 2 {
                            if is_zh() {
                                format!("已连接 {} 台 · {} ({tag})", devices.len(), active.name)
                            } else {
                                format!("{} online · {} ({tag})", devices.len(), active.name)
                            }
                        } else if is_zh() {
                            format!("已连接 · {} ({tag})", active.name)
                        } else {
                            format!("Connected · {} ({tag})", active.name)
                        };
                        set_status(ui, &label, StatusLevel::Connected);
                        return;
                    }
                    set_status(ui, tr("Waiting for laptop...", "等待笔记本连接..."), StatusLevel::Waiting);
                    return;
                }
                set_status(ui, tr("Stopped", "已停止"), StatusLevel::Idle);
                return;
            }
            push_state(ui, false);
        }
        AppMode::Client => {
            reverse_banner::destroy();
            let csnap = client::client_reverse_snapshot();
            let screen_lease = csnap.active.as_ref().and_then(|a| {
                if csnap.phase == client::ReverseClientPhase::Active
                    && a.mode == ReverseMode::InputAndScreen.to_u8()
                {
                    Some(a.lease_id)
                } else {
                    None
                }
            });
            enum ViewerAction {
                None,
                Open(u64),
                Sync,
                Close,
            }
            let action = RT.with(|cell| {
                let mut borrow = cell.borrow_mut();
                let Some(rt) = borrow.as_mut() else {
                    return ViewerAction::None;
                };
                rt.shown_for_reverse_prompt = false;
                match (rt.opened_reverse_viewer_lease, screen_lease) {
                    (Some(prev), Some(lid)) if prev == lid => ViewerAction::Sync,
                    (_, Some(lid)) => ViewerAction::Open(lid),
                    (Some(_), None) => {
                        rt.opened_reverse_viewer_lease = None;
                        ViewerAction::Close
                    }
                    (None, None) => ViewerAction::None,
                }
            });
            match action {
                ViewerAction::Open(lid) => {
                    if viewer::open_or_focus_reverse() {
                        RT.with(|cell| {
                            if let Some(rt) = cell.borrow_mut().as_mut() {
                                rt.opened_reverse_viewer_lease = Some(lid);
                            }
                        });
                    }
                }
                ViewerAction::Sync => viewer::sync_reverse_state(),
                ViewerAction::Close => viewer::close_reverse(),
                ViewerAction::None => {}
            }
            push_state(ui, false);
        }
    }
}

fn refresh_service_state(ui: &UiHandles) {
    let st = service::query_service_state();
    let (changed, is_client) = RT.with(|cell| {
        if let Some(rt) = cell.borrow_mut().as_mut() {
            let diff = rt.service_state != st;
            rt.service_state = st;
            (diff, rt.settings.mode == AppMode::Client)
        } else {
            (false, false)
        }
    });
    sync_client_service_proxy(ui);
    if is_client && st == ServiceState::Running && !is_running() {
        set_status(
            ui,
            tr("UAC Service Active", "系统服务运行中 (支持锁屏/UAC)"),
            StatusLevel::Connected,
        );
    } else if changed {
        push_state(ui, false);
    }
}

fn toggle_laptop_blank() {
    if current_mode() != AppMode::Server {
        append_log(tr(
            "[Privacy] Switch to Host (Desktop) mode to blank the laptop screen.",
            "[隐私息屏] 请在台式机（主控端）操作笔记本息屏功能。",
        ));
        return;
    }
    if !server::toggle_laptop_blanked() {
        append_log(tr(
            "[Privacy] No laptop connected yet — connect first to blank its screen.",
            "[隐私息屏] 当前未连接笔记本，请先连接后再一键息屏。",
        ));
        push_toast(tr("No laptop connected yet", "当前未连接笔记本"));
    }
}

/// Atomically mutate only the targeted fields in the shared runtime settings cache and persist
/// to `rust-kvm.ini`, then sync the fresh snapshot back into `rt.settings`.
/// This guarantees the GUI thread NEVER overwrites `device_profiles` or `host_trust_tokens`
/// concurrently persisted by `server.rs` or `client.rs`.
fn persist_settings_patch<F, R>(f: F) -> std::io::Result<R>
where
    F: FnOnce(&mut AppSettings) -> R,
{
    let res = crate::config::update_runtime_settings(true, f)?;
    let fresh = crate::config::runtime_snapshot();
    RT.with(|cell| {
        if let Some(rt) = cell.borrow_mut().as_mut() {
            rt.settings = fresh;
        }
    });
    Ok(res)
}

/// Merge newly learned laptop Wake-on-LAN MACs & IP into `cfg` without touching `device_profiles`.
/// Returns `(any_changed, mac_changed, merged_mac)`.
fn apply_wake_target_learned(
    cfg: &mut AppSettings,
    macs: &[[u8; 6]],
    ip: &str,
) -> (bool, bool, String) {
    let merged = wol::merge_mac_strings(&cfg.wake_mac, macs);
    let m_diff = !merged.is_empty() && merged != cfg.wake_mac.trim();
    let i_diff = !ip.is_empty() && ip != cfg.wake_ip;
    if m_diff {
        cfg.wake_mac = merged.clone();
    }
    if i_diff {
        cfg.wake_ip = ip.to_string();
    }
    (m_diff || i_diff, m_diff, merged)
}

fn start_service(ui: &UiHandles) {
    if is_running() {
        return;
    }
    let Some(secret_ok) = RT.with(|cell| {
        cell.borrow()
            .as_ref()
            .map(|rt| !rt.settings.secret.trim().is_empty())
    }) else {
        return;
    };
    if !secret_ok {
        push_toast(tr(
            "Pairing secret cannot be empty",
            "配对密钥不能为空，请在设置中填写",
        ));
        return;
    }
    let _ = persist_settings_patch(|cfg| {
        cfg.ensure_device_id();
    });
    let cfg = crate::config::runtime_snapshot();

    if cfg.mode == AppMode::Client && service::query_service_state() == ServiceState::Running {
        append_log(tr(
            "[Service] UAC System Service is already running and synced with your saved settings!",
            "[系统服务] UAC 系统服务已在后台运行并自动加载最新配置，无需重复手动启动！",
        ));
        refresh_service_state(ui);
        return;
    }

    let Some(tx) = RT.with(|cell| cell.borrow().as_ref().map(|rt| rt.tx.clone())) else {
        return;
    };

    let sink = EventSink::gui(tx, ui.hwnd, WM_APP_UI_EVENT);
    let client_stop = Arc::new(AtomicBool::new(false));
    let mode = cfg.mode;

    let (init_status, handle) = match mode {
        AppMode::Server => {
            let scfg = ServerConfig {
                port: cfg.port,
                secret: cfg.secret,
                edge: cfg.edge,
                edge_barrier: cfg.barrier,
                primary_only: cfg.primary_only,
                tcp_only: !cfg.udp_fast_path,
                clipboard_sync: cfg.clipboard_sync,
                mobile_enabled: cfg.mobile_enabled,
                mobile_port: cfg.mobile_port,
                wan_host: cfg.wan_host,
                ddns_token: cfg.ddns_token,
                mobile_cert_password: cfg.mobile_cert_password,
            };
            let h = thread::Builder::new()
                .name("kvm-server-main".into())
                .spawn(move || {
                    let res = server::run_with_sink(scfg, sink.clone());
                    sink.stopped(res.err().map(|e| e.to_string()));
                })
                .ok();
            (tr("Starting host...", "正在启动主控端..."), h)
        }
        AppMode::Client => {
            let device_name = cfg.resolved_device_name();
            let ccfg = ClientConfig {
                server_ip: if cfg.server_ip.is_empty() {
                    None
                } else {
                    Some(cfg.server_ip)
                },
                port: cfg.port,
                secret: cfg.secret,
                speed: cfg.speed,
                edge_barrier: cfg.barrier,
                relative_mode: cfg.relative_mode,
                clipboard_sync: cfg.clipboard_sync,
                device_id: cfg.device_id,
                device_name,
            };
            let stop_clone = Arc::clone(&client_stop);
            let h = thread::Builder::new()
                .name("kvm-client-main".into())
                .spawn(move || {
                    let res = client::run_with_control(ccfg, stop_clone, sink.clone());
                    sink.stopped(res.err().map(|e| e.to_string()));
                })
                .ok();
            (tr("Starting client...", "正在启动被控端..."), h)
        }
    };

    RT.with(|cell| {
        if let Some(rt) = cell.borrow_mut().as_mut() {
            rt.worker = Some(RunningWorker {
                mode,
                client_stop,
                handle,
            });
        }
    });

    set_status(ui, init_status, StatusLevel::Waiting);
}

fn stop_service(ui: &UiHandles, wait: bool) {
    reverse_banner::destroy();
    maybe_hide_reverse_prompt_window(ui);
    let had_rev_viewer = RT.with(|cell| {
        cell.borrow_mut()
            .as_mut()
            .and_then(|rt| rt.opened_reverse_viewer_lease.take())
            .is_some()
    });
    if had_rev_viewer {
        viewer::close_reverse();
    }

    let worker = RT.with(|cell| {
        cell.borrow_mut()
            .as_mut()
            .and_then(|rt| rt.worker.take())
    });

    if let Some(mut w) = worker {
        match w.mode {
            AppMode::Server => server::request_stop(),
            AppMode::Client => w.client_stop.store(true, Ordering::SeqCst),
        }
        if wait {
            if let Some(h) = w.handle.take() {
                let _ = h.join();
            }
        } else if let Some(h) = w.handle.take() {
            thread::spawn(move || {
                let _ = h.join();
            });
        }
    }

    if !is_exiting() {
        set_status(ui, tr("Stopped", "已停止"), StatusLevel::Idle);
    }
}

fn drain_events(ui: &UiHandles) {
    let mut events = Vec::new();
    RT.with(|cell| {
        if let Some(rt) = cell.borrow().as_ref() {
            while let Ok(ev) = rt.rx.try_recv() {
                events.push(ev);
            }
        }
    });

    for ev in events {
        match ev {
            UiEvent::Log(line) => append_log(&line),
            UiEvent::Status { text, level } => set_status(ui, &text, level),
            UiEvent::WakeTargetLearned { macs, ip } => {
                // Check against live runtime settings first, then persist atomically so background
                // `server.rs` writes to `device_profiles` are NEVER clobbered by stale GUI state.
                let needs_update = {
                    let live = crate::config::runtime_snapshot();
                    let merged = wol::merge_mac_strings(&live.wake_mac, &macs);
                    let m_diff = !merged.is_empty() && merged != live.wake_mac.trim();
                    let i_diff = !ip.is_empty() && ip != live.wake_ip;
                    m_diff || i_diff
                };
                if needs_update {
                    match persist_settings_patch(|cfg| apply_wake_target_learned(cfg, &macs, &ip)) {
                        Ok((any_changed, mac_changed, merged_mac)) => {
                            if mac_changed {
                                server::refresh_saved_wake_mac(&merged_mac);
                                append_log(&if is_zh() {
                                    format!(
                                        "[远程唤醒] 已自动记住笔记本网卡 MAC ({merged_mac})，休眠或关机后可一键唤醒。"
                                    )
                                } else {
                                    format!(
                                        "[Wake] Auto-learned laptop MAC ({merged_mac}) for 1-click Wake-on-LAN."
                                    )
                                });
                            }
                            if any_changed {
                                push_state(ui, false);
                            }
                        }
                        Err(e) => {
                            append_log(&if is_zh() {
                                format!("[远程唤醒] 保存自动学习的笔记本 MAC/IP 失败：{e}")
                            } else {
                                format!("[Wake] Failed to persist auto-learned laptop MAC/IP: {e}")
                            });
                        }
                    }
                } else {
                    let fresh = crate::config::runtime_snapshot();
                    RT.with(|cell| {
                        if let Some(rt) = cell.borrow_mut().as_mut() {
                            rt.settings = fresh;
                        }
                    });
                }
            }
            UiEvent::BlankScreenChanged(enabled) => {
                ui.laptop_blanked.store(enabled, Ordering::Release);
                push_state(ui, false);
            }
            UiEvent::Stopped(err) => {
                ui.laptop_blanked.store(false, Ordering::Release);
                reverse_banner::destroy();
                maybe_hide_reverse_prompt_window(ui);
                let had_rev_viewer = RT.with(|cell| {
                    cell.borrow_mut()
                        .as_mut()
                        .and_then(|rt| rt.opened_reverse_viewer_lease.take())
                        .is_some()
                });
                if had_rev_viewer {
                    viewer::close_reverse();
                }
                let finished = RT.with(|cell| {
                    cell.borrow_mut()
                        .as_mut()
                        .and_then(|rt| rt.worker.take())
                });
                if let Some(mut w) = finished
                    && let Some(h) = w.handle.take()
                {
                    let _ = h.join();
                }
                if let Some(msg) = err {
                    append_log(&format!("[Error] {msg}"));
                    let label = if is_zh() {
                        format!("启动失败：{msg}")
                    } else {
                        format!("Failed: {msg}")
                    };
                    set_status(ui, &label, StatusLevel::Error);
                } else {
                    set_status(ui, tr("Stopped", "已停止"), StatusLevel::Idle);
                }
            }
            UiEvent::DevicesChanged => {
                let cur_lv = u8_to_level(ui.status_level.load(Ordering::Acquire));
                if current_mode() == AppMode::Server
                    && is_running()
                    && cur_lv != StatusLevel::Controlling
                    && cur_lv != StatusLevel::Reverse
                {
                    let devices = server::connected_devices();
                    if devices.len() >= 2
                        && let Some(active) = devices.iter().find(|d| d.active)
                    {
                        let tag = if active.is_wan {
                            tr("WAN", "公网")
                        } else {
                            tr("LAN", "局域网")
                        };
                        let label = if is_zh() {
                            format!(
                                "已连接 {} 台 · {} ({tag})",
                                devices.len(),
                                active.name
                            )
                        } else {
                            format!(
                                "{} online · {} ({tag})",
                                devices.len(),
                                active.name
                            )
                        };
                        set_status(ui, &label, StatusLevel::Connected);
                        continue;
                    }
                }
                push_state(ui, false);
            }
            UiEvent::ReverseApprovalRequested {
                request_id: _,
                requester_id: _,
                requester_name,
                requester_peer,
                is_wan,
                mode,
                timeout_sec,
            } => {
                if current_mode() == AppMode::Server {
                    ensure_tray_icon(ui, false);
                    let mode_label = if mode == ReverseMode::InputAndScreen.to_u8() {
                        tr("Keyboard/Mouse + Desktop View", "键鼠 + 查看台式机桌面")
                    } else {
                        tr("Keyboard & Mouse Only", "仅键鼠反向跨屏")
                    };
                    let net_tag = if is_wan {
                        tr("WAN", "公网")
                    } else {
                        tr("LAN", "局域网")
                    };
                    let title = tr(
                        "Reverse Control Request",
                        "笔记本申请反向控制台式机",
                    );
                    let body = if is_zh() {
                        format!(
                            "{requester_name}（{requester_peer} · {net_tag}）申请「{mode_label}」，请在 {timeout_sec} 秒内处理。"
                        )
                    } else {
                        format!(
                            "{requester_name} ({requester_peer} · {net_tag}) requests \"{mode_label}\" ({timeout_sec}s timeout)."
                        )
                    };
                    tray_show_balloon(ui.hwnd, TRAY_ID, title, &body, true);
                    if reveal_window_no_activate_and_flash(ui.hwnd) {
                        RT.with(|cell| {
                            if let Some(rt) = cell.borrow_mut().as_mut() {
                                rt.shown_for_reverse_prompt = true;
                            }
                        });
                    }
                    push_state(ui, false);
                }
            }
            UiEvent::ReverseStateChanged => {
                sync_reverse_ui_state(ui);
            }
        }
    }
}

/// Normalize `cfg.wake_mac` in-place based on live runtime state.
/// Returns `Some(formatted)` if normalization changed the stored string.
fn normalize_wake_mac_in_settings(cfg: &mut AppSettings) -> Option<String> {
    let macs = wol::parse_mac_list(&cfg.wake_mac);
    if macs.is_empty() {
        return None;
    }
    let formatted = wol::format_mac_list(&macs);
    if formatted != cfg.wake_mac.trim() {
        cfg.wake_mac = formatted.clone();
        Some(formatted)
    } else {
        None
    }
}

fn trigger_remote_wake(ui: &UiHandles) {
    if current_mode() != AppMode::Server {
        append_log(tr(
            "[Wake] Switch to Host (Desktop) mode to remotely wake your laptop.",
            "[远程唤醒] 请在台式机（主控端）使用远程唤醒功能。",
        ));
        return;
    }

    if !is_running() {
        start_service(ui);
    }

    // Check live runtime state first and perform any MAC normalization strictly inside
    // `persist_settings_patch(|live| ...)` against `live.wake_mac` to prevent stale overwrites.
    let pre = crate::config::runtime_snapshot();
    let needs_norm = {
        let parsed = wol::parse_mac_list(&pre.wake_mac);
        !parsed.is_empty() && wol::format_mac_list(&parsed) != pre.wake_mac.trim()
    };
    let (macs, target_ip, port, secret) = if needs_norm {
        match persist_settings_patch(|live| {
            let normalized = normalize_wake_mac_in_settings(live);
            (
                normalized,
                wol::parse_mac_list(&live.wake_mac),
                live.wake_ip.trim().parse::<std::net::Ipv4Addr>().ok(),
                live.port,
                live.secret.clone(),
            )
        }) {
            Ok((normalized, macs, target_ip, port, secret)) => {
                if let Some(formatted) = normalized {
                    server::refresh_saved_wake_mac(&formatted);
                    push_state(ui, false);
                }
                (macs, target_ip, port, secret)
            }
            Err(e) => {
                append_log(&if is_zh() {
                    format!("[远程唤醒] 保存规范化 MAC 格式失败：{e}")
                } else {
                    format!("[Wake] Failed to persist normalized MAC format: {e}")
                });
                let live = crate::config::runtime_snapshot();
                (
                    wol::parse_mac_list(&live.wake_mac),
                    live.wake_ip.trim().parse::<std::net::Ipv4Addr>().ok(),
                    live.port,
                    live.secret,
                )
            }
        }
    } else {
        (
            wol::parse_mac_list(&pre.wake_mac),
            pre.wake_ip.trim().parse::<std::net::Ipv4Addr>().ok(),
            pre.port,
            pre.secret,
        )
    };

    let sent_inband = server::send_wakeup_signal();
    if sent_inband {
        append_log(tr(
            "[Wake] Laptop is connected — sent instant display-wake command!",
            "[远程唤醒] 笔记本在线，已发送立即点亮屏幕指令！",
        ));
        push_toast(tr("Sent display-wake signal", "已发送立即点亮屏幕指令"));
    }

    if macs.is_empty() {
        if !sent_inband {
            append_log(tr(
                "[Wake] No laptop MAC saved yet — connect your laptop once to auto-learn its MAC, or enter it in Preferences (⚙).",
                "[远程唤醒] 尚未记录笔记本 MAC：请先连接一次笔记本自动学习，或在右上角「⚙」设置中手动填写。",
            ));
            push_toast(tr("No laptop MAC saved yet", "尚未记录笔记本 MAC"));
        }
        return;
    }

    let mac_label = wol::format_mac_list(&macs);
    append_log(&if is_zh() {
        format!("[远程唤醒] 正在向笔记本 [{mac_label}] 发送 3 轮 WoL/WoWLAN 魔术包...")
    } else {
        format!("[Wake] Sending 3x WoL/WoWLAN Magic Packet bursts to [{mac_label}]...")
    });
    push_toast(tr("Sending WoL Magic Packets...", "正在发送远程唤醒包..."));

    let Some(tx) = RT.with(|cell| cell.borrow().as_ref().map(|rt| rt.tx.clone())) else {
        return;
    };
    let notify_hwnd = ui.hwnd;
    thread::Builder::new()
        .name("wol-sender".into())
        .spawn(move || {
            let msg = match wol::send_wol_burst(&macs, target_ip, Some(port), Some(&secret)) {
                Ok(rep) => {
                    let ip_note = rep
                        .unicast_ip
                        .map(|ip| format!(" + {ip}"))
                        .unwrap_or_default();
                    let ack_note = if rep.s0ix_acked {
                        if is_zh() {
                            "（✓ S0ix 系统服务已确认唤醒）"
                        } else {
                            " (✓ S0ix wake acknowledged!)"
                        }
                    } else {
                        ""
                    };
                    if is_zh() {
                        format!(
                            "[远程唤醒] ✓ 已通过 {} 个局域网口发送 {} 个唤醒包（目标：{}{ip_note}）{ack_note}，等待笔记本唤醒重连...",
                            rep.interfaces_used,
                            rep.packet_count,
                            rep.macs_sent.join(", ")
                        )
                    } else {
                        format!(
                            "[Wake] ✓ Sent {} wake packet(s) across {} LAN interface(s) (target: {}{ip_note}){ack_note} — waiting for laptop to wake...",
                            rep.packet_count,
                            rep.interfaces_used,
                            rep.macs_sent.join(", ")
                        )
                    }
                }
                Err(e) => {
                    if is_zh() {
                        format!("[远程唤醒] 发送失败：{e}")
                    } else {
                        format!("[Wake] Failed: {e}")
                    }
                }
            };
            let _ = tx.send(UiEvent::Log(msg));
            if notify_hwnd != 0 {
                unsafe {
                    let _ = win32::PostMessageW(notify_hwnd, WM_APP_UI_EVENT, 0, 0);
                }
            }
        })
        .ok();
}

#[derive(Default)]
struct SaveSettingsPatch {
    edge: Option<ScreenEdge>,
    barrier: Option<i32>,
    primary_only: Option<bool>,
    server_ip: Option<String>,
    speed: Option<f64>,
    relative_mode: Option<bool>,
    device_name: Option<String>,
    secret: Option<String>,
    port: Option<u16>,
    remote_quality: Option<RemoteQuality>,
    wake_mac: Option<String>,
    mobile_enabled: Option<bool>,
    mobile_port: Option<u16>,
    wan_host: Option<String>,
    voice_asr_mode: Option<VoiceAsrMode>,
    clipboard_sync: Option<bool>,
    udp_fast_path: Option<bool>,
    minimize_to_tray: Option<bool>,
    auto_start: Option<bool>,
    boot_start: Option<bool>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct SaveSettingsDiff {
    quality_changed: Option<RemoteQuality>,
    wake_mac_changed: Option<String>,
    voice_asr_changed: Option<VoiceAsrMode>,
}

fn parse_save_settings_patch(json: &str) -> Result<SaveSettingsPatch, (&'static str, &'static str)> {
    let mut patch = SaveSettingsPatch::default();

    if json_has_key(json, "port") {
        let raw = json_string_or_scalar(json, "port").unwrap_or_default();
        match raw.trim().parse::<u16>() {
            Ok(p) if p > 0 => patch.port = Some(p),
            _ => {
                return Err(("Invalid KVM port (1–65535)", "端口无效（须为 1–65535）"));
            }
        }
    }

    if json_has_key(json, "barrier") {
        let raw = json_string_or_scalar(json, "barrier").unwrap_or_default();
        match raw.trim().parse::<i32>() {
            Ok(b) if (0..=60).contains(&b) => patch.barrier = Some(b),
            _ => {
                return Err((
                    "Edge threshold must be 0–60 px",
                    "边缘防误触阈值须在 0–60 之间",
                ));
            }
        }
    }

    if json_has_key(json, "speed") {
        let raw = json_string_or_scalar(json, "speed").unwrap_or_default();
        match raw.trim().parse::<f64>() {
            Ok(s) if (0.2..=5.0).contains(&s) => patch.speed = Some(s),
            _ => {
                return Err(("Mouse speed must be 0.2–5.0", "鼠标灵敏度须在 0.2–5.0 之间"));
            }
        }
    }

    if json_has_key(json, "secret") {
        let raw = json_str(json, "secret").unwrap_or_default();
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Err(("Pairing secret cannot be empty", "配对密钥不能为空"));
        }
        patch.secret = Some(trimmed);
    }

    if json_has_key(json, "mobile_port") {
        let raw = json_string_or_scalar(json, "mobile_port").unwrap_or_default();
        match raw.trim().parse::<u16>() {
            Ok(p) if p > 0 => patch.mobile_port = Some(p),
            _ => {
                return Err((
                    "Invalid phone portal port (1–65535)",
                    "手机公网端口无效（须为 1–65535）",
                ));
            }
        }
    }

    if json_has_key(json, "edge")
        && let Some(idx) = json_u32(json, "edge")
    {
        patch.edge = Some(index_to_edge(idx));
    }
    if json_has_key(json, "primary_only") {
        patch.primary_only = json_bool(json, "primary_only");
    }
    if json_has_key(json, "server_ip") {
        patch.server_ip = json_str(json, "server_ip").map(|s| s.trim().to_string());
    }
    if json_has_key(json, "relative_mode") {
        patch.relative_mode = json_bool(json, "relative_mode");
    }
    if json_has_key(json, "device_name") {
        patch.device_name = json_str(json, "device_name").map(|s| s.trim().to_string());
    }
    if json_has_key(json, "remote_quality")
        && let Some(idx) = json_u32(json, "remote_quality")
    {
        patch.remote_quality = Some(RemoteQuality::from_combo_index(idx as usize));
    }
    if json_has_key(json, "wake_mac") {
        patch.wake_mac = json_str(json, "wake_mac").map(|s| s.trim().to_string());
    }
    if json_has_key(json, "mobile_enabled") {
        patch.mobile_enabled = json_bool(json, "mobile_enabled");
    }
    if json_has_key(json, "wan_host") {
        patch.wan_host = json_str(json, "wan_host").map(|s| s.trim().to_string());
    }
    if json_has_key(json, "voice_asr_mode")
        && let Some(idx) = json_u32(json, "voice_asr_mode")
    {
        patch.voice_asr_mode = Some(VoiceAsrMode::from_combo_index(idx as usize));
    }
    if json_has_key(json, "clipboard_sync") {
        patch.clipboard_sync = json_bool(json, "clipboard_sync");
    }
    if json_has_key(json, "udp_fast_path") {
        patch.udp_fast_path = json_bool(json, "udp_fast_path");
    }
    if json_has_key(json, "minimize_to_tray") {
        patch.minimize_to_tray = json_bool(json, "minimize_to_tray");
    }
    if json_has_key(json, "auto_start") {
        patch.auto_start = json_bool(json, "auto_start");
    }
    if json_has_key(json, "boot_start") {
        patch.boot_start = json_bool(json, "boot_start");
    }

    Ok(patch)
}

fn apply_save_settings_patch(live: &mut AppSettings, patch: &SaveSettingsPatch) -> SaveSettingsDiff {
    let mut diff = SaveSettingsDiff::default();
    if let Some(edge) = patch.edge {
        live.edge = edge;
    }
    if let Some(barrier) = patch.barrier {
        live.barrier = barrier;
    }
    if let Some(primary_only) = patch.primary_only {
        live.primary_only = primary_only;
    }
    if let Some(ref server_ip) = patch.server_ip {
        live.server_ip = server_ip.clone();
    }
    if let Some(speed) = patch.speed {
        live.speed = speed;
    }
    if let Some(relative_mode) = patch.relative_mode {
        live.relative_mode = relative_mode;
    }
    if let Some(ref device_name) = patch.device_name {
        live.device_name = device_name.clone();
    }
    if let Some(ref secret) = patch.secret {
        live.secret = secret.clone();
    }
    if let Some(port) = patch.port {
        live.port = port;
    }
    if let Some(q) = patch.remote_quality {
        if live.remote_quality != q {
            live.remote_quality = q;
            diff.quality_changed = Some(q);
        }
    }
    if let Some(ref wm) = patch.wake_mac {
        if live.wake_mac != *wm {
            live.wake_mac = wm.clone();
            diff.wake_mac_changed = Some(wm.clone());
        }
    }
    if let Some(mobile_enabled) = patch.mobile_enabled {
        live.mobile_enabled = mobile_enabled;
    }
    if let Some(mobile_port) = patch.mobile_port {
        live.mobile_port = mobile_port;
    }
    if let Some(ref wan_host) = patch.wan_host {
        live.wan_host = wan_host.clone();
    }
    if let Some(vm) = patch.voice_asr_mode {
        if live.voice_asr_mode != vm {
            live.voice_asr_mode = vm;
            diff.voice_asr_changed = Some(vm);
        }
    }
    if let Some(clipboard_sync) = patch.clipboard_sync {
        live.clipboard_sync = clipboard_sync;
    }
    if let Some(udp_fast_path) = patch.udp_fast_path {
        live.udp_fast_path = udp_fast_path;
    }
    if let Some(minimize_to_tray) = patch.minimize_to_tray {
        live.minimize_to_tray = minimize_to_tray;
    }
    if let Some(auto_start) = patch.auto_start {
        live.auto_start = auto_start;
    }
    diff
}

fn handle_save_settings(ui: &UiHandles, json: &str) {
    let patch = match parse_save_settings_patch(json) {
        Ok(p) => p,
        Err((en, zh)) => {
            push_toast(tr(en, zh));
            return;
        }
    };

    // Atomically apply ONLY keys actually present in `json` under `RUNTIME_SETTINGS` lock,
    // and execute runtime side effects ONLY AFTER disk persistence succeeds.
    match persist_settings_patch(|live| apply_save_settings_patch(live, &patch)) {
        Ok(diff) => {
            if let Some(want_boot) = patch.boot_start {
                let cur_boot =
                    RT.with(|c| c.borrow().as_ref().map(|r| r.boot_start).unwrap_or(false));
                if want_boot != cur_boot && win32::set_launch_on_boot(want_boot).is_ok() {
                    RT.with(|c| {
                        if let Some(r) = c.borrow_mut().as_mut() {
                            r.boot_start = want_boot;
                        }
                    });
                }
            }
            if let Some(q) = diff.quality_changed {
                // Only update default quality for newly opened windows; keep open device windows'
                // independent per-window qualities intact.
                viewer::set_default_quality(q.to_wire());
            }
            if let Some(ref wm) = diff.wake_mac_changed {
                server::refresh_saved_wake_mac(wm);
            }
            if let Some(vm) = diff.voice_asr_changed {
                crate::config::set_current_voice_asr_mode(vm);
                if vm == VoiceAsrMode::Pc && crate::asr::is_pack_installed() {
                    crate::asr::prewarm_async();
                } else if vm != VoiceAsrMode::Pc {
                    crate::asr::unload_engine();
                }
            }
            sync_client_service_proxy(ui);
            append_log(&if is_zh() {
                format!("[保存] 配置已保存到 {}", AppSettings::config_path().display())
            } else {
                format!(
                    "[Saved] Settings saved to {}",
                    AppSettings::config_path().display()
                )
            });
            push_state(ui, true);
            push_toast(tr("Settings saved ✓", "设置已保存 ✓"));
        }
        Err(e) => {
            win32::message_box(
                ui.hwnd,
                tr("Save Failed", "保存失败"),
                &format!("{e}"),
                win32::MB_OK | win32::MB_ICONERROR,
            );
        }
    }
}

fn dispatch_files_to_device(ui: &UiHandles, requested_id: Option<&str>, paths: Vec<PathBuf>) {
    if paths.is_empty() {
        return;
    }
    if current_mode() != AppMode::Server {
        append_log(tr(
            "[Drop] Drag-to-copy is available on the Host (Desktop) window.",
            "[拖拽发送] 请在台式机主控端窗口（或远程桌面窗口）拖入文件即可拷贝到笔记本桌面。",
        ));
        return;
    }
    let count = paths.len();
    let cards = server::device_cards();
    let preferred = requested_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            RT.with(|c| {
                c.borrow()
                    .as_ref()
                    .map(|r| r.drop_target_id.clone())
                    .unwrap_or_default()
            })
        });
    let target_id = resolve_effective_drop_target(&cards, &preferred);
    if target_id.is_empty() {
        append_log(tr(
            "[Drop] No online laptop — connect first, then drag files to copy to its Desktop.",
            "[拖拽发送] 暂无在线笔记本，请先启动主控端并等待笔记本连接后再发送文件。",
        ));
        push_toast(tr(
            "Connect a laptop first to transfer files",
            "请先连接笔记本再发送文件",
        ));
        return;
    }
    let display_name = cards
        .iter()
        .find(|c| c.id == target_id)
        .map(|c| {
            if !c.alias.trim().is_empty() {
                c.alias.clone()
            } else {
                c.name.clone()
            }
        })
        .unwrap_or_else(|| target_id.clone());

    if server::send_dropped_files_to(&target_id, paths) {
        RT.with(|cell| {
            if let Some(rt) = cell.borrow_mut().as_mut() {
                rt.drop_target_id = target_id.clone();
            }
        });
        append_log(&if is_zh() {
            format!("[文件直传] 正在向 {display_name} 发送 {count} 个文件/文件夹…")
        } else {
            format!("[File Drop] Sending {count} item(s) to {display_name}…")
        });
        push_toast(&if is_zh() {
            format!("正在向 {display_name} 发送 {count} 个文件")
        } else {
            format!("Sending {count} item(s) to {display_name}")
        });
        push_state(ui, false);
    } else {
        append_log(&if is_zh() {
            format!("[文件直传] 发送失败：{display_name} 当前离线。")
        } else {
            format!("[File Drop] Failed: {display_name} is offline.")
        });
        push_toast(tr(
            "Target laptop is offline",
            "目标笔记本已离线，无法发送文件",
        ));
    }
}

fn handle_web_message_with_files(json: &str, files: Vec<PathBuf>) {
    let Some(ui) = UI.get() else {
        return;
    };
    let Some(cmd) = json_str(json, "cmd") else {
        return;
    };

    match cmd.as_str() {
        "ready" => {
            RT.with(|cell| {
                if let Some(rt) = cell.borrow_mut().as_mut() {
                    rt.wv_ready = true;
                }
            });
            push_state(ui, true);
            push_phone_state();
            push_all_logs();
        }
        "ui_nav_user" => {
            // User explicitly switched pages in the console — do not auto-hide on prompt close.
            RT.with(|cell| {
                if let Some(rt) = cell.borrow_mut().as_mut() {
                    rt.shown_for_reverse_prompt = false;
                }
            });
        }
        "drag" => {
            win32::begin_window_drag(ui.hwnd);
        }
        "minimize" => {
            let min_tray = RT.with(|c| {
                c.borrow()
                    .as_ref()
                    .map(|r| r.settings.minimize_to_tray)
                    .unwrap_or(true)
            });
            if min_tray {
                win32::hide_hider(ui.hwnd);
            } else {
                win32::show_window(ui.hwnd, win32::SW_MINIMIZE);
            }
        }
        "close" => unsafe {
            let _ = win32::PostMessageW(ui.hwnd, win32::WM_CLOSE, 0, 0);
        },
        "to_tray" => {
            win32::hide_hider(ui.hwnd);
        }
        "toggle_lang" | "set_lang" => {
            let next = if cmd == "set_lang" {
                match json_str(json, "lang").as_deref() {
                    Some("en") => Lang::En,
                    _ => Lang::Zh,
                }
            } else if is_zh() {
                Lang::En
            } else {
                Lang::Zh
            };
            i18n::set_lang(next);
            let _ = persist_settings_patch(|cfg| {
                cfg.lang = next;
            });
            RT.with(|cell| {
                if let Some(rt) = cell.borrow_mut().as_mut()
                    && rt.last_status_idle
                {
                    rt.status_text = tr("Idle", "待机").to_string();
                }
            });
            push_state(ui, false);
            push_phone_state();
        }
        "set_role" => {
            if is_running() {
                return;
            }
            let mode = match json_str(json, "mode").as_deref() {
                Some("client") => AppMode::Client,
                _ => AppMode::Server,
            };
            if service::query_service_state() == ServiceState::Running
                && !win32::confirm_box(
                    ui.hwnd,
                    tr("Switch Device Role?", "确认切换设备角色？"),
                    tr(
                        "RustKVM UAC System Service is currently running in the background. Switching role will restart the background service and disconnect any active session.\n\nSwitch role now?",
                        "检测到后台 UAC 系统服务正在运行，切换主控/被控角色会立即重启系统服务并断开当前连接。\n\n确定要切换设备角色吗？",
                    ),
                )
            {
                push_state(ui, false);
                return;
            }
            let _ = persist_settings_patch(|cfg| {
                cfg.mode = mode;
            });
            if mode == AppMode::Client {
                RT.with(|cell| {
                    if let Some(rt) = cell.borrow_mut().as_mut() {
                        rt.shown_for_reverse_prompt = false;
                    }
                });
            }
            reverse_banner::destroy();
            viewer::close_reverse();
            refresh_service_state(ui);
            push_state(ui, false);
        }
        "copy_ip" => {
            refresh_local_ip_ui(ui, false);
            let primary = RT.with(|c| {
                c.borrow()
                    .as_ref()
                    .map(|r| r.local_ip_primary.clone())
                    .unwrap_or_default()
            });
            if !primary.is_empty() {
                let _ = win32::set_clipboard_text(&primary);
                append_log(&if is_zh() {
                    format!("[提示] 已复制最新本机 IP ({primary}) 到剪贴板。")
                } else {
                    format!("[Info] Copied latest local IP ({primary}) to clipboard.")
                });
                push_toast(&if is_zh() {
                    format!("已复制 IP：{primary}")
                } else {
                    format!("Copied IP: {primary}")
                });
            }
        }
        "select_device" => {
            if let Some(id) = json_str(json, "id") {
                let _ = server::select_active_device(&id);
                RT.with(|cell| {
                    if let Some(rt) = cell.borrow_mut().as_mut()
                        && rt.drop_target_id.is_empty()
                    {
                        rt.drop_target_id = id.clone();
                    }
                });
                push_state(ui, false);
            }
        }
        "open_device_viewer" => {
            if current_mode() == AppMode::Server {
                let target_id = json_str(json, "id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                if !is_running() {
                    start_service(ui);
                }
                if let Some(id) = target_id {
                    let _ = server::select_active_device(&id);
                    viewer::open_or_focus_for_device(&id);
                } else {
                    viewer::open_or_focus();
                }
                push_state(ui, false);
            }
        }
        "toggle_blank" => {
            if let Some(id) = json_str(json, "id").filter(|s| !s.trim().is_empty()) {
                if current_mode() != AppMode::Server {
                    append_log(tr(
                        "[Privacy] Switch to Host (Desktop) mode to blank a laptop screen.",
                        "[隐私息屏] 请在台式机（主控端）操作笔记本息屏功能。",
                    ));
                } else if !server::toggle_laptop_blanked_for(&id) {
                    push_toast(tr(
                        "Target laptop is offline",
                        "该笔记本未在线，暂无法息屏",
                    ));
                }
                push_state(ui, false);
            } else {
                toggle_laptop_blank();
            }
        }
        "wake_device" => {
            if let Some(id) = json_str(json, "id").filter(|s| !s.trim().is_empty()) {
                if current_mode() != AppMode::Server {
                    return;
                }
                if !is_running() {
                    start_service(ui);
                }
                if server::wake_device(&id) {
                    push_toast(tr(
                        "Sent targeted wake signal ✓",
                        "已发送定向远程唤醒指令 ✓",
                    ));
                } else {
                    push_toast(tr(
                        "No LAN MAC saved for this laptop",
                        "该笔记本尚未记录局域网 MAC，暂无法唤醒",
                    ));
                }
                push_state(ui, false);
            } else {
                trigger_remote_wake(ui);
            }
        }
        "forget_device" => {
            if current_mode() != AppMode::Server {
                return;
            }
            let Some(id) = json_str(json, "id").filter(|s| !s.trim().is_empty()) else {
                return;
            };
            let cards = server::device_cards();
            let dev_label = cards
                .iter()
                .find(|c| c.id == id)
                .map(|c| {
                    if !c.alias.trim().is_empty() {
                        c.alias.clone()
                    } else {
                        c.name.clone()
                    }
                })
                .unwrap_or_else(|| id.clone());
            if !win32::confirm_box(
                ui.hwnd,
                tr("Forget Offline Laptop?", "确认删除该离线笔记本记录？"),
                &if is_zh() {
                    format!(
                        "将清除「{dev_label}」的屏幕边缘拓扑、快捷键、WoL 唤醒 MAC 与反向控制信任凭证。\n\n确定忘记此设备吗？"
                    )
                } else {
                    format!(
                        "This removes \"{dev_label}\" along with its saved edge topology, hotkey slot, WoL MACs, and reverse-control trust credential.\n\nForget this device?"
                    )
                },
            ) {
                return;
            }
            if server::forget_device(&id) {
                viewer::close_forward_viewer_for_device(&id);
                let live_profiles = crate::config::runtime_snapshot().device_profiles;
                RT.with(|cell| {
                    if let Some(rt) = cell.borrow_mut().as_mut() {
                        rt.settings.device_profiles = live_profiles;
                        if rt.drop_target_id == id {
                            rt.drop_target_id.clear();
                        }
                    }
                });
                append_log(&if is_zh() {
                    format!("[设备管理] 已删除离线笔记本配置：{dev_label}")
                } else {
                    format!("[Devices] Removed offline laptop profile: {dev_label}")
                });
                push_toast(tr("Device forgotten ✓", "已删除该离线设备 ✓"));
            } else {
                push_toast(tr(
                    "Disconnect the laptop before forgetting it",
                    "仅可删除离线设备，请先断开连接",
                ));
            }
            push_state(ui, false);
        }
        "update_device_profile" => {
            if current_mode() != AppMode::Server {
                return;
            }
            let Some(id) = json_str(json, "id").filter(|s| !s.trim().is_empty()) else {
                return;
            };
            let mut patch = DeviceProfilePatch::default();
            if json_has_key(json, "alias") {
                patch.alias = json_str(json, "alias");
            }
            if json_has_key(json, "edge") {
                if json_is_null(json, "edge") {
                    patch.edge = Some(None);
                } else if let Some(edge_s) = json_str(json, "edge") {
                    let trimmed = edge_s.trim();
                    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                        patch.edge = Some(None);
                    } else if let Ok(edge) = ScreenEdge::parse(trimmed) {
                        patch.edge = Some(Some(edge));
                    }
                }
            }
            if let Some(ord) = json_u32(json, "edge_order") {
                patch.edge_order = Some((ord as u8).min(3));
            }
            if let Some(slot) = json_u32(json, "hotkey_slot") {
                patch.hotkey_slot = Some((slot as u8).min(9));
            }
            if json_has_key(json, "quality") {
                if json_is_null(json, "quality") {
                    patch.quality = Some(None);
                } else if let Some(q_s) = json_str(json, "quality") {
                    let trimmed = q_s.trim();
                    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("inherit") {
                        patch.quality = Some(None);
                    } else {
                        patch.quality = Some(Some(RemoteQuality::parse(trimmed)));
                    }
                }
            }
            if json_has_key(json, "audio") {
                if json_is_null(json, "audio") {
                    patch.audio = Some(None);
                } else if let Some(b) = json_bool(json, "audio") {
                    patch.audio = Some(Some(b));
                } else if let Some(a_s) = json_str(json, "audio") {
                    let trimmed = a_s.trim();
                    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("inherit") {
                        patch.audio = Some(None);
                    } else {
                        patch.audio = Some(Some(
                            trimmed.eq_ignore_ascii_case("on")
                                || trimmed.eq_ignore_ascii_case("true")
                                || trimmed == "1",
                        ));
                    }
                }
            }
            if let Some(trv) = json_bool(json, "trusted_reverse") {
                patch.trusted_reverse = Some(trv);
            }
            if let Some(sc_s) = json_str(json, "trusted_reverse_scope")
                && let Some(sc) = ReverseMode::parse(&sc_s)
            {
                patch.trusted_reverse_scope = Some(sc);
            }

            let trust_toggled = patch.trusted_reverse;
            match server::update_device_profile(&id, patch) {
                Ok(_) => {
                    let live_profiles = crate::config::runtime_snapshot().device_profiles;
                    RT.with(|cell| {
                        if let Some(rt) = cell.borrow_mut().as_mut() {
                            rt.settings.device_profiles = live_profiles;
                        }
                    });
                    if let Some(trusted) = trust_toggled {
                        push_toast(if trusted {
                            tr(
                                "Trusted reverse-control enabled ✓",
                                "已设为免确认信任反控设备 ✓",
                            )
                        } else {
                            tr("Reverse-control trust revoked", "已撤销该设备的免确认反控信任")
                        });
                    }
                    push_state(ui, false);
                }
                Err(err) => {
                    append_log(&format!("[Device Profile] {err}"));
                    push_toast(&err);
                    push_state(ui, false);
                }
            }
        }
        "set_drop_target" => {
            if let Some(id) = json_str(json, "id") {
                RT.with(|cell| {
                    if let Some(rt) = cell.borrow_mut().as_mut() {
                        rt.drop_target_id = id;
                    }
                });
                push_state(ui, false);
            }
        }
        "drop_files" => {
            let req_id = json_str(json, "id");
            if files.is_empty() {
                push_toast(tr(
                    "No local files resolved — click Browse to pick files",
                    "未读取到本地文件路径，请点击「选择文件」发送",
                ));
            } else {
                dispatch_files_to_device(ui, req_id.as_deref(), files);
            }
        }
        "pick_files_to_send" => {
            if current_mode() != AppMode::Server {
                return;
            }
            let req_id = json_str(json, "id");
            // Modal Win32 file picker runs strictly outside any `RT` RefCell borrow.
            match pick_local_files_dialog(ui.hwnd) {
                PickFilesOutcome::Selected(picked) => {
                    dispatch_files_to_device(ui, req_id.as_deref(), picked);
                }
                PickFilesOutcome::BufferTooSmall => {
                    append_log(tr(
                        "[File Picker] Too many files selected at once (FNERR_BUFFERTOOSMALL).",
                        "[文件选择] 一次选择的文件数量过多，超出对话框路径缓冲上限（0x3003）。",
                    ));
                    push_toast(tr(
                        "Too many files selected — pick fewer files or drag a folder",
                        "单次选择的文件过多，请分批选择或直接拖拽文件夹",
                    ));
                }
                PickFilesOutcome::Cancelled => {}
            }
        }
        "save_reverse_policy" => {
            if current_mode() != AppMode::Server {
                return;
            }
            let cur = crate::config::runtime_snapshot();
            let policy = json_str(json, "reverse_policy")
                .map(|s| ReversePolicy::parse(&s))
                .unwrap_or(cur.reverse_policy);
            let allow_wan = json_bool(json, "reverse_allow_wan").unwrap_or(cur.reverse_allow_wan);
            let lockscreen = json_bool(json, "allow_trusted_on_lockscreen")
                .unwrap_or(cur.allow_trusted_on_lockscreen);
            let shake =
                json_bool(json, "reverse_shake_reclaim").unwrap_or(cur.reverse_shake_reclaim);
            let timeout_s = json_u32(json, "reverse_req_timeout_s")
                .map(|v| v.clamp(10, 120) as u16)
                .unwrap_or(cur.reverse_req_timeout_s);

            match crate::config::update_runtime_settings(true, |cfg| {
                cfg.reverse_policy = policy;
                cfg.reverse_allow_wan = allow_wan;
                cfg.allow_trusted_on_lockscreen = lockscreen;
                cfg.reverse_shake_reclaim = shake;
                cfg.reverse_req_timeout_s = timeout_s;
            }) {
                Ok(()) => {
                    let updated = crate::config::runtime_snapshot();
                    RT.with(|cell| {
                        if let Some(rt) = cell.borrow_mut().as_mut() {
                            rt.settings.reverse_policy = updated.reverse_policy;
                            rt.settings.reverse_allow_wan = updated.reverse_allow_wan;
                            rt.settings.allow_trusted_on_lockscreen =
                                updated.allow_trusted_on_lockscreen;
                            rt.settings.reverse_shake_reclaim = updated.reverse_shake_reclaim;
                            rt.settings.reverse_req_timeout_s = updated.reverse_req_timeout_s;
                        }
                    });
                    server::reload_reverse_policy_runtime();
                    append_log(&if is_zh() {
                        format!(
                            "[反控策略] 已实时更新：模式={}，允许公网={}，锁屏免确认={}，晃动收回={}，超时={}s",
                            policy.as_str(),
                            allow_wan,
                            lockscreen,
                            shake,
                            timeout_s
                        )
                    } else {
                        format!(
                            "[Reverse Policy] Live updated: policy={}, wan={}, lockscreen={}, shake_reclaim={}, timeout={}s",
                            policy.as_str(),
                            allow_wan,
                            lockscreen,
                            shake,
                            timeout_s
                        )
                    });
                    push_toast(tr(
                        "Reverse control policy applied ✓",
                        "反向控制安全策略已实时生效 ✓",
                    ));
                    push_state(ui, false);
                }
                Err(e) => {
                    push_toast(&format!("{e}"));
                    push_state(ui, false);
                }
            }
        }
        "reverse_request" => {
            if current_mode() != AppMode::Client {
                return;
            }
            let mode = json_str(json, "mode")
                .and_then(|s| ReverseMode::parse(&s))
                .unwrap_or(ReverseMode::InputOnly);
            let want_audio = mode == ReverseMode::InputAndScreen;
            match client::request_reverse_control(mode.to_u8(), want_audio) {
                Ok(_) => {
                    append_log(tr(
                        "[Reverse] Sent reverse-control request to Desktop Host.",
                        "[反向控制] 已向台式机主控端发送反向控制申请。",
                    ));
                    push_state(ui, false);
                }
                Err(e) => {
                    append_log(&format!("[Reverse] Request failed: {e}"));
                    push_toast(&e);
                    push_state(ui, false);
                }
            }
        }
        "reverse_cancel" => {
            if current_mode() != AppMode::Client {
                return;
            }
            let Some(req_id) = json_u32(json, "request_id").filter(|&id| id != 0) else {
                return;
            };
            let _ = client::cancel_reverse_request(req_id);
            push_state(ui, false);
        }
        "reverse_decide" => {
            if current_mode() != AppMode::Server {
                return;
            }
            let Some(req_id) = json_u32(json, "request_id").filter(|&id| id != 0) else {
                push_state(ui, false);
                return;
            };
            let dec_s = json_str(json, "decision").unwrap_or_else(|| "reject".to_string());
            let granted_mode_override =
                json_str(json, "granted_mode").and_then(|s| ReverseMode::parse(&s));
            let decision = match dec_s.as_str() {
                "approve_once" => ReverseDecisionKind::ApproveOnce,
                "approve_timed" => ReverseDecisionKind::ApproveTimed {
                    duration_min: json_u32(json, "duration_min").unwrap_or(30).clamp(5, 480),
                },
                "approve_trust" => {
                    let scope = json_str(json, "trust_scope")
                        .and_then(|s| ReverseMode::parse(&s))
                        .or(granted_mode_override)
                        .unwrap_or(ReverseMode::InputOnly);
                    ReverseDecisionKind::ApproveTrust { trust_scope: scope }
                }
                _ => ReverseDecisionKind::Reject,
            };
            let _ = server::reverse_decide(req_id, decision, granted_mode_override);
            sync_reverse_ui_state(ui);
        }
        "reverse_revoke" => {
            if current_mode() == AppMode::Server {
                if server::reverse_revoke(protocol::REV_REASON_REVOKED_BY_HOST) {
                    push_toast(tr(
                        "Desktop control reclaimed ✓",
                        "已立即收回台式机控制权 ✓",
                    ));
                }
                sync_reverse_ui_state(ui);
            } else {
                let _ = client::release_reverse_control();
                let had_viewer = RT.with(|cell| {
                    cell.borrow_mut()
                        .as_mut()
                        .and_then(|rt| rt.opened_reverse_viewer_lease.take())
                        .is_some()
                });
                if had_viewer {
                    viewer::close_reverse();
                }
                push_toast(tr(
                    "Returned Desktop control ✓",
                    "已归还台式机控制权 ✓",
                ));
                push_state(ui, false);
            }
        }
        "reverse_focus_viewer" => {
            if current_mode() != AppMode::Client {
                return;
            }
            let csnap = client::client_reverse_snapshot();
            if csnap.phase == client::ReverseClientPhase::Active
                && let Some(act) = csnap.active
            {
                if act.mode == ReverseMode::InputAndScreen.to_u8() {
                    if viewer::open_or_focus_reverse() {
                        RT.with(|cell| {
                            if let Some(rt) = cell.borrow_mut().as_mut() {
                                rt.opened_reverse_viewer_lease = Some(act.lease_id);
                            }
                        });
                    } else {
                        push_toast(tr(
                            "Desktop viewer is busy — please retry in a moment",
                            "台式机桌面窗口正忙，请稍后重试",
                        ));
                    }
                } else {
                    push_toast(tr(
                        "Push screen edge or press ScrollLock to control Desktop",
                        "请推屏幕边缘或按 ScrollLock 切入台式机操控",
                    ));
                }
            }
        }
        "start_stop" => {
            refresh_local_ip_ui(ui, false);
            if is_running() {
                stop_service(ui, false);
            } else {
                start_service(ui);
            }
        }
        "remote_pc" => {
            if current_mode() == AppMode::Server {
                if !is_running() {
                    start_service(ui);
                }
                viewer::open_or_focus();
            }
        }
        "phone_link" => {
            push_view("phone", None);
            crate::phone::trigger_wifi_scan();
            push_phone_state();
        }
        "phone_scan" => {
            crate::phone::trigger_wifi_scan();
            push_phone_state();
        }
        "phone_open" => {
            if let Some(id) = json_str(json, "id")
                && !id.is_empty()
                && !crate::phone::select_device(&id)
            {
                push_toast(tr(
                    "Phone is no longer available — please rescan",
                    "该手机已离线或不可用，请重新扫描",
                ));
                crate::phone::trigger_wifi_scan();
                push_phone_state();
                return;
            }
            crate::phone_viewer::open_or_focus();
            push_phone_state();
        }
        "phone_connect" => {
            let ep = json_str(json, "endpoint").unwrap_or_default();
            let auto_open = json_bool(json, "open").unwrap_or(true);
            if ep.trim().is_empty() {
                push_toast(tr(
                    "Please enter a phone IP or IP:Port",
                    "请先输入手机 IP 或 IP:端口",
                ));
            } else {
                push_toast(tr("Connecting Wi-Fi phone...", "正在无线连接手机…"));
                thread::spawn(move || match crate::phone::connect_wifi_adb(&ep) {
                    Ok(label) => {
                        let msg = if is_zh() {
                            format!("[手机无线控] ✓ 已连接 {label}，开始直接通过 Wi-Fi 控制输出")
                        } else {
                            format!("[Phone Wi-Fi] ✓ Connected {label}, starting direct Wi-Fi control")
                        };
                        queue_phone_notice(msg, auto_open);
                    }
                    Err(err) => {
                        let msg = if is_zh() {
                            format!("[手机无线控] 连接失败：{err}")
                        } else {
                            format!("[Phone Wi-Fi] Connect failed: {err}")
                        };
                        queue_phone_notice(msg, false);
                    }
                });
            }
        }
        "phone_pair" => {
            let ep = json_str(json, "endpoint").unwrap_or_default();
            let code = json_str(json, "code").unwrap_or_default();
            if ep.trim().is_empty() || code.trim().is_empty() {
                push_toast(tr(
                    "Enter pairing IP:Port and 6-digit code",
                    "请输入无线配对 IP:端口 与 6 位配对码",
                ));
            } else {
                push_toast(tr("Pairing wireless phone...", "正在执行无线调试配对…"));
                thread::spawn(move || match crate::phone::pair_wifi_adb(&ep, &code) {
                    Ok(info) => {
                        let open_now = info.contains("自动连接成功");
                        let msg = format!("[手机无线控] ✓ {info}");
                        queue_phone_notice(msg, open_now);
                    }
                    Err(err) => {
                        let msg = if is_zh() {
                            format!("[手机无线控] 配对失败：{err}")
                        } else {
                            format!("[Phone Wi-Fi] Pair failed: {err}")
                        };
                        queue_phone_notice(msg, false);
                    }
                });
            }
        }
        "phone_usb_to_wifi" => {
            let serial = json_str(json, "serial").unwrap_or_default();
            if !serial.is_empty() {
                push_toast(tr(
                    "Switching USB phone to Wi-Fi mode...",
                    "正在将 USB 手机切换为 Wi-Fi 无线直控…",
                ));
                thread::spawn(move || match crate::phone::enable_usb_wifi_mode(&serial) {
                    Ok(info) => {
                        queue_phone_notice(format!("[手机无线控] ✓ {info}"), true);
                    }
                    Err(err) => {
                        queue_phone_notice(format!("[手机无线控] 切换无线失败：{err}"), false);
                    }
                });
            }
        }
        "phone_disconnect" => {
            let ep = json_str(json, "endpoint").unwrap_or_default();
            if !ep.is_empty() {
                thread::spawn(move || match crate::phone::disconnect_wifi_adb(&ep) {
                    Ok(done) => {
                        let msg = if is_zh() {
                            format!("[手机无线控] 已断开无线手机 {done}")
                        } else {
                            format!("[Phone Wi-Fi] Disconnected {done}")
                        };
                        queue_phone_notice(msg, false);
                    }
                    Err(err) => {
                        queue_phone_notice(format!("[手机无线控] 断开失败：{err}"), false);
                    }
                });
            }
        }
        "wake" => trigger_remote_wake(ui),
        "clear_log" => {
            RT.with(|cell| {
                if let Some(rt) = cell.borrow_mut().as_mut() {
                    rt.logs.clear();
                }
            });
            push_toast(tr("Logs cleared", "已清空运行日志"));
        }
        "copy_logs" => {
            let all = RT.with(|cell| {
                cell.borrow()
                    .as_ref()
                    .map(|rt| rt.logs.iter().cloned().collect::<Vec<_>>().join("\r\n"))
                    .unwrap_or_default()
            });
            if all.is_empty() {
                push_toast(tr("No logs to copy", "暂无可复制的日志"));
            } else {
                let _ = win32::set_clipboard_text(&all);
                push_toast(tr("Copied all logs to clipboard ✓", "已复制全部日志到剪贴板 ✓"));
            }
        }
        "set_quality" => {
            let idx = json_u32(json, "quality").unwrap_or(0) as usize;
            let q = RemoteQuality::from_combo_index(idx);
            viewer::set_quality(q.to_wire());
            let _ = persist_settings_patch(|cfg| {
                cfg.remote_quality = q;
            });
            append_log(&if is_zh() {
                format!("[画质] 远程桌面画质已实时切换为：{}", q.as_str())
            } else {
                format!("[Quality] Live-switched remote quality to: {}", q.as_str())
            });
            push_toast(&if is_zh() {
                format!("画质已实时切换为 {}", q.as_str())
            } else {
                format!("Quality switched to {}", q.as_str())
            });
        }
        "set_voice_mode" => {
            let idx = json_u32(json, "mode").unwrap_or(0) as usize;
            let vm = VoiceAsrMode::from_combo_index(idx);
            crate::config::set_current_voice_asr_mode(vm);
            let _ = persist_settings_patch(|cfg| {
                cfg.voice_asr_mode = vm;
            });
            match vm {
                VoiceAsrMode::Phone => {
                    crate::asr::unload_engine();
                    append_log(tr(
                        "[Voice ASR] Switched to Phone System Speech (0 MB on PC).",
                        "[语音识别] 已切换为手机系统语音识别（电脑零体积占用）。",
                    ));
                    push_toast(tr(
                        "Voice mode: Phone System Speech ✓",
                        "已切换为手机系统语音识别 ✓",
                    ));
                }
                VoiceAsrMode::Pc => {
                    if crate::asr::is_pack_installed() {
                        crate::asr::prewarm_async();
                        append_log(tr(
                            "[Voice ASR] Switched to PC Offline SenseVoice AI (pack ready).",
                            "[语音识别] 已切换为电脑本地离线语音 (SenseVoice AI 已就绪)。",
                        ));
                        push_toast(tr(
                            "Voice mode: PC Offline AI ✓",
                            "已切换为电脑离线语音 (SenseVoice) ✓",
                        ));
                    } else {
                        append_log(tr(
                            "[Voice ASR] Selected PC Offline AI — offline voice pack not installed yet.",
                            "[语音识别] 已选择电脑离线语音，尚未下载离线语音包（可在下方按需下载）。",
                        ));
                        push_toast(tr(
                            "PC pack not installed yet — click Download below (~244 MB)",
                            "尚未安装电脑离线包，请点击下方「按需下载」（约 244 MB）",
                        ));
                    }
                }
                VoiceAsrMode::Off => {
                    crate::asr::unload_engine();
                    append_log(tr(
                        "[Voice ASR] Voice input disabled.",
                        "[语音识别] 已关闭手机远控语音识别。",
                    ));
                    push_toast(tr("Voice recognition disabled", "已关闭语音识别"));
                }
            }
            push_state(ui, false);
        }
        "asr_download" => {
            match crate::asr::start_download_pack() {
                Ok(()) => {
                    append_log(tr(
                        "[Voice ASR] Downloading optional PC offline voice pack (~241 MB)...",
                        "[语音识别] 正在按需下载电脑离线语音包（约 241 MB，完成后自动 SHA-256 校验）...",
                    ));
                    push_toast(tr(
                        "Downloading offline voice pack...",
                        "正在后台下载离线语音包...",
                    ));
                }
                Err(e) => {
                    append_log(&format!("[语音识别] 无法启动下载: {e}"));
                    push_toast(&e);
                }
            }
            push_state(ui, false);
        }
        "asr_cancel" => {
            crate::asr::cancel_download_pack();
            push_toast(tr("Cancelling download...", "正在取消下载..."));
            push_state(ui, false);
        }
        "asr_remove" => {
            let snap = crate::asr::get_pack_snapshot();
            let mb = snap.installed_mb.max(244);
            if !win32::confirm_box(
                ui.hwnd,
                tr("Remove PC Offline Voice Pack?", "确认删除电脑离线语音包？"),
                &if is_zh() {
                    format!(
                        "将卸载并删除本地离线语音包（约释放 {mb} MB 磁盘空间），主程序保持 2.2 MB 极简体积。\n\n若当前正在使用电脑离线语音，将自动切回「手机系统语音识别」，以后随时可重新按需下载。确定删除吗？"
                    )
                } else {
                    format!(
                        "This will unload and delete the optional PC offline voice pack (freeing ~{mb} MB) while keeping the app lean (~2.2 MB).\n\nIf PC Offline AI is currently selected, it will switch back to Phone System Speech. Continue?"
                    )
                },
            ) {
                return;
            }
            match crate::asr::remove_pack() {
                Ok(freed) => {
                    let freed_mb = ((freed + 524_288) / 1_048_576).max(1);
                    let need_switch = crate::config::runtime_snapshot().voice_asr_mode == VoiceAsrMode::Pc;
                    let switched_back = if need_switch {
                        persist_settings_patch(|cfg| {
                            if cfg.voice_asr_mode == VoiceAsrMode::Pc {
                                cfg.voice_asr_mode = VoiceAsrMode::Phone;
                                true
                            } else {
                                false
                            }
                        })
                        .unwrap_or(false)
                    } else {
                        false
                    };
                    if switched_back {
                        crate::config::set_current_voice_asr_mode(VoiceAsrMode::Phone);
                    }
                    append_log(&if is_zh() {
                        if switched_back {
                            format!("[语音识别] ✓ 已删除离线语音包（释放 {freed_mb} MB），并切回手机系统语音。")
                        } else {
                            format!("[语音识别] ✓ 已删除离线语音包（释放 {freed_mb} MB）。")
                        }
                    } else if switched_back {
                        format!("[Voice ASR] ✓ Removed offline voice pack ({freed_mb} MB freed) and switched to Phone Speech.")
                    } else {
                        format!("[Voice ASR] ✓ Removed offline voice pack ({freed_mb} MB freed).")
                    });
                    push_toast(&if is_zh() {
                        format!("已删除离线语音包，释放 {freed_mb} MB ✓")
                    } else {
                        format!("Voice pack removed ({freed_mb} MB freed) ✓")
                    });
                }
                Err(e) => {
                    append_log(&format!("[语音识别] 删除失败: {e}"));
                    push_toast(&e);
                }
            }
            push_state(ui, true);
        }
        "gen_secret" => {
            if current_mode() != AppMode::Server || is_running() {
                return;
            }
            if !win32::confirm_box(
                ui.hwnd,
                tr("Generate New Pairing Secret?", "确认生成新配对密钥？"),
                tr(
                    "Generating a new secret will disconnect paired laptops and phones until you paste the new secret on them too.\n\nGenerate a new secret now?",
                    "生成新密钥后，所有已配对的笔记本和手机都需同步粘贴新密钥才能重新连接。\n\n确定现在生成新密钥吗？",
                ),
            ) {
                return;
            }
            let strong = win32::generate_strong_secret();
            let _ = win32::set_clipboard_text(&strong);
            let _ = persist_settings_patch(|cfg| {
                cfg.secret = strong.clone();
            });
            append_log(tr(
                "[Security] Generated 20-char strong secret & copied to clipboard (paste on Laptop too).",
                "[安全] 已生成 20 位高强度随机密钥并复制到剪贴板（请同步粘贴到笔记本端保存）。",
            ));
            push_state(ui, true);
            push_toast(tr(
                "Generated & copied new strong secret ✓",
                "已生成 20 位强密钥并复制到剪贴板 ✓",
            ));
        }
        "copy_phone_url" => {
            let mport: u16 = json_str(json, "mobile_port")
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or_else(|| {
                    RT.with(|c| {
                        c.borrow()
                            .as_ref()
                            .map(|r| r.settings.mobile_port)
                            .unwrap_or(24812)
                    })
                });
            let wan = json_str(json, "wan_host")
                .unwrap_or_else(|| {
                    RT.with(|c| {
                        c.borrow()
                            .as_ref()
                            .map(|r| r.settings.wan_host.clone())
                            .unwrap_or_default()
                    })
                })
                .trim()
                .to_string();
            let primary_lan = RT.with(|c| {
                c.borrow()
                    .as_ref()
                    .map(|r| r.local_ip_primary.clone())
                    .unwrap_or_default()
            });
            let lan_host = if primary_lan.is_empty() {
                "127.0.0.1".to_string()
            } else {
                primary_lan
            };
            let main_url = if !wan.is_empty() {
                if wan.contains("://") {
                    wan
                } else {
                    format!("https://{wan}:{mport}/")
                }
            } else {
                format!("https://{lan_host}:{mport}/")
            };
            let _ = win32::set_clipboard_text(&main_url);
            append_log(&if is_zh() {
                format!(
                    "[手机公网] 已复制访问链接：{main_url}（局域网测试：https://{lan_host}:{mport}/）"
                )
            } else {
                format!(
                    "[Mobile WAN] Copied phone URL: {main_url} (LAN test: https://{lan_host}:{mport}/)"
                )
            });
            push_toast(tr("Copied phone URL to clipboard ✓", "已复制手机访问链接 ✓"));
        }
        "set_boot_start" => {
            let want = json_bool(json, "enabled").unwrap_or(false);
            match win32::set_launch_on_boot(want) {
                Ok(()) => {
                    RT.with(|c| {
                        if let Some(r) = c.borrow_mut().as_mut() {
                            r.boot_start = want;
                        }
                    });
                    append_log(if want {
                        tr(
                            "[Startup] Enabled instant launch on Windows logon via Task Scheduler.",
                            "[开机自启] 已启用开机零延迟静默启动。",
                        )
                    } else {
                        tr(
                            "[Startup] Disabled launch on Windows startup.",
                            "[开机自启] 已关闭开机自动启动。",
                        )
                    });
                    push_toast(if want {
                        tr("Startup launch enabled ✓", "已开启开机零延迟自启 ✓")
                    } else {
                        tr("Startup launch disabled", "已关闭开机自启")
                    });
                    push_state(ui, false);
                }
                Err(e) => {
                    push_state(ui, true);
                    win32::message_box(
                        ui.hwnd,
                        tr("Startup Setting Failed", "开机自启设置失败"),
                        &e,
                        win32::MB_OK | win32::MB_ICONERROR,
                    );
                }
            }
        }
        "run_admin" => {
            if ui.is_elevated {
                return;
            }
            let _ = persist_settings_patch(|_| {});
            if is_running() {
                stop_service(ui, true);
            }
            let guard = RT.with(|c| {
                c.borrow_mut()
                    .as_mut()
                    .and_then(|r| r.single_instance.take())
            });
            drop(guard);

            if win32::relaunch_as_admin(ui.hwnd) {
                RT.with(|c| {
                    if let Some(r) = c.borrow_mut().as_mut() {
                        r.exiting = true;
                    }
                });
                reverse_banner::destroy();
                viewer::close_reverse();
                detach_client_service_proxy_now();
                win32::tray_remove(ui.hwnd, TRAY_ID);
                win32::destroy_window(ui.hwnd);
            } else {
                let new_guard = win32::SingleInstanceGuard::acquire(SINGLE_INSTANCE_MUTEX);
                RT.with(|c| {
                    if let Some(r) = c.borrow_mut().as_mut() {
                        r.single_instance = new_guard;
                    }
                });
                append_log(tr(
                    "[Admin] Elevation cancelled by user.",
                    "[权限] 已取消管理员重启。",
                ));
            }
        }
        "toggle_service" => {
            let st = service::query_service_state();
            if st == ServiceState::NotInstalled {
                let _ = persist_settings_patch(|_| {});
                if current_mode() == AppMode::Client && is_running() {
                    stop_service(ui, true);
                }
                if ui.is_elevated {
                    match service::install_and_start_service() {
                        Ok(()) => {
                            append_log(tr(
                                "[Service] RustKVMService installed & started! Full UAC / Lockscreen control enabled.",
                                "[系统服务] 已安装并启动 LocalSystem 系统服务！现在可直接控制 UAC 弹窗与锁屏界面。",
                            ));
                            push_toast(tr("System service installed ✓", "系统服务已安装并启动 ✓"));
                        }
                        Err(e) => win32::message_box(
                            ui.hwnd,
                            "RustKVM Service",
                            &e,
                            win32::MB_OK | win32::MB_ICONERROR,
                        ),
                    }
                } else if win32::run_self_elevated(ui.hwnd, "--install-service") {
                    append_log(tr(
                        "[Service] Installing LocalSystem UAC Service...",
                        "[系统服务] 正在提权安装 LocalSystem 系统服务...",
                    ));
                }
                refresh_service_state(ui);
            } else {
                if ui.is_elevated {
                    match service::uninstall_service() {
                        Ok(()) => {
                            append_log(tr(
                                "[Service] RustKVMService stopped and uninstalled.",
                                "[系统服务] 已停止并卸载系统服务。",
                            ));
                            set_status(ui, tr("Idle", "待机"), StatusLevel::Idle);
                            push_toast(tr("System service uninstalled", "已卸载系统服务"));
                        }
                        Err(e) => win32::message_box(
                            ui.hwnd,
                            "RustKVM Service",
                            &e,
                            win32::MB_OK | win32::MB_ICONERROR,
                        ),
                    }
                } else if win32::run_self_elevated(ui.hwnd, "--uninstall-service") {
                    append_log(tr(
                        "[Service] Uninstalling RustKVMService...",
                        "[系统服务] 正在提权卸载系统服务...",
                    ));
                }
                refresh_service_state(ui);
            }
        }
        "firewall" => {
            if win32::allow_firewall_elevated(ui.hwnd) {
                append_log(tr(
                    "[Firewall] Requested elevation to allow RustKVM (TCP + UDP).",
                    "[防火墙] 已请求管理员权限放行 RustKVM (TCP + UDP)。",
                ));
                push_toast(tr("Firewall rule requested", "已请求放行防火墙规则"));
            } else {
                append_log(tr(
                    "[Firewall] Elevation cancelled or unavailable.",
                    "[防火墙] 已取消或无法请求管理员权限。",
                ));
            }
        }
        "save_settings" => handle_save_settings(ui, json),
        _ => {}
    }
}

unsafe extern "system" fn main_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    if msg == titlebar::WM_NCCALCSIZE {
        if let Some(res) = titlebar::handle_nccalcsize(hwnd, wparam, lparam, false) {
            return res;
        }
    }

    if msg == titlebar::WM_DPICHANGED {
        win32::apply_dpi_suggested_rect(hwnd, lparam);
        RT.with(|cell| {
            if let Some(rt) = cell.borrow().as_ref()
                && let Some(wv) = rt.webview.as_ref()
            {
                wv.resize_to_hwnd(hwnd);
            }
        });
        return 0;
    }

    let Some(ui) = UI.get() else {
        return win32::default_wnd_proc(hwnd, msg, wparam, lparam);
    };

    match msg {
        win32::WM_SIZE => {
            RT.with(|cell| {
                if let Some(rt) = cell.borrow().as_ref()
                    && let Some(wv) = rt.webview.as_ref()
                {
                    wv.resize_to_hwnd(hwnd);
                }
            });
            0
        }
        win32::WM_MOVE => {
            RT.with(|cell| {
                if let Some(rt) = cell.borrow().as_ref()
                    && let Some(wv) = rt.webview.as_ref()
                {
                    wv.notify_parent_moved();
                }
            });
            0
        }
        win32::WM_ERASEBKGND => 1,
        titlebar::WM_ACTIVATE => {
            titlebar::extend_dwm_frame(hwnd);
            0
        }
        WM_APP_UI_EVENT => {
            drain_events(ui);
            0
        }
        WM_APP_ACTIVATE => {
            RT.with(|cell| {
                if let Some(rt) = cell.borrow_mut().as_mut() {
                    rt.shown_for_reverse_prompt = false;
                }
            });
            refresh_local_ip_ui(ui, true);
            refresh_service_state(ui);
            win32::bring_to_front(hwnd);
            push_state(ui, false);
            push_phone_state();
            0
        }
        WM_APP_PHONE_UI_REFRESH => {
            let notices: Vec<(String, bool)> = PENDING_PHONE_NOTICES
                .get()
                .and_then(|m| m.lock().ok().map(|mut g| g.drain(..).collect()))
                .unwrap_or_default();
            for (msg, open_viewer) in notices {
                append_log(&msg);
                let short = msg
                    .strip_prefix("[手机无线控] ")
                    .or_else(|| msg.strip_prefix("[Phone Wi-Fi] "))
                    .unwrap_or(&msg);
                push_toast(short);
                if open_viewer {
                    crate::phone_viewer::open_or_focus();
                }
            }
            push_phone_state();
            0
        }
        WM_APP_ASR_UI_REFRESH => {
            let notices: Vec<String> = PENDING_ASR_NOTICES
                .get()
                .and_then(|m| m.lock().ok().map(|mut g| g.drain(..).collect()))
                .unwrap_or_default();
            for msg in notices {
                append_log(&msg);
                let short = msg
                    .strip_prefix("[语音识别] ")
                    .or_else(|| msg.strip_prefix("[Voice ASR] "))
                    .unwrap_or(&msg);
                push_toast(short);
            }
            push_state(ui, false);
            0
        }
        WM_APP_SYNC_SETTINGS => {
            // Pull directly from authoritative live runtime cache; never reload stale disk values
            // back into `RUNTIME_SETTINGS`.
            let fresh = crate::config::runtime_snapshot();
            i18n::set_lang(fresh.lang);
            RT.with(|cell| {
                if let Some(rt) = cell.borrow_mut().as_mut() {
                    rt.settings = fresh;
                    if rt.last_status_idle {
                        rt.status_text = tr("Idle", "待机").to_string();
                    }
                }
            });
            push_state(ui, true);
            0
        }
        win32::WM_TIMER => {
            if wparam == TIMER_NET_CHECK {
                if !cfg!(test) {
                    ensure_tray_icon(ui, false);
                }
                refresh_local_ip_ui(ui, true);
                refresh_service_state(ui);
            }
            0
        }
        WM_APP_TRAY => {
            let mouse_msg = (lparam & 0xFFFF) as u32;
            if mouse_msg == win32::WM_LBUTTONDBLCLK {
                RT.with(|cell| {
                    if let Some(rt) = cell.borrow_mut().as_mut() {
                        rt.shown_for_reverse_prompt = false;
                    }
                });
                refresh_local_ip_ui(ui, true);
                win32::bring_to_front(hwnd);
                push_state(ui, false);
            } else if mouse_msg == win32::WM_RBUTTONUP_MSG {
                let toggle_label = if is_running() {
                    tr("Stop Service", "停止服务")
                } else {
                    tr("Start Service", "启动服务")
                };
                let cur_q = RemoteQuality::from_wire(viewer::current_quality());
                let mut items: Vec<(usize, Option<&str>)> = Vec::new();
                if current_mode() == AppMode::Server && server::is_reverse_active() {
                    items.push((
                        TRAY_CMD_REVOKE_REVERSE,
                        Some(tr(
                            "⏏ Revoke Reverse Control",
                            "⏏ 立即收回台式机控制权",
                        )),
                    ));
                    items.push((0, None));
                }
                if current_mode() == AppMode::Server {
                    items.push((
                        TRAY_CMD_REMOTE_SCREEN,
                        Some(tr("Open Remote Desktop", "打开远程桌面窗口")),
                    ));
                    items.push((
                        TRAY_CMD_PHONE_CONTROL,
                        Some(tr("Open Phone Control", "打开手机控制窗口")),
                    ));
                    items.push((
                        TRAY_CMD_WAKE,
                        Some(tr("Wake Laptop (WoL)", "远程唤醒笔记本")),
                    ));
                    items.push((
                        TRAY_CMD_BLANK,
                        Some(if ui.laptop_blanked.load(Ordering::Acquire) {
                            tr("Restore Laptop Screen", "恢复笔记本亮屏")
                        } else {
                            tr("Blank Laptop (Keep Control)", "息屏笔记本（继续操作）")
                        }),
                    ));
                    items.push((
                        TRAY_CMD_AUDIO,
                        Some(if viewer::is_audio_enabled() {
                            tr("✓ Laptop Audio Sync (WASAPI)", "✓ 同步笔记本声音 (WASAPI)")
                        } else {
                            tr("   Laptop Audio Sync (Muted)", "   同步笔记本声音（已静音）")
                        }),
                    ));
                    items.push((
                        TRAY_CMD_Q_ORIG,
                        Some(if cur_q == RemoteQuality::Original {
                            tr("✓ Quality: Original (4K)", "✓ 画质：原画质 (原生 4K)")
                        } else {
                            tr("   Quality: Original (4K)", "   画质：原画质 (原生 4K)")
                        }),
                    ));
                    items.push((
                        TRAY_CMD_Q_2K,
                        Some(if cur_q == RemoteQuality::Qhd2k {
                            tr("✓ Quality: 2K (1440p)", "✓ 画质：2K 高清 (1440p)")
                        } else {
                            tr("   Quality: 2K (1440p)", "   画质：2K 高清 (1440p)")
                        }),
                    ));
                    items.push((
                        TRAY_CMD_Q_1K,
                        Some(if cur_q == RemoteQuality::Fhd1k {
                            tr("✓ Quality: 1K (1080p)", "✓ 画质：1K 极速 (1080p)")
                        } else {
                            tr("   Quality: 1K (1080p)", "   画质：1K 极速 (1080p)")
                        }),
                    ));
                    items.push((0, None));
                }
                items.push((TRAY_CMD_SHOW, Some(tr("Open Main Console", "打开主控制台"))));
                items.push((
                    TRAY_CMD_SETTINGS,
                    Some(tr("Preferences...", "高级参数设置...")),
                ));
                items.push((TRAY_CMD_TOGGLE, Some(toggle_label)));
                items.push((0, None));
                items.push((TRAY_CMD_EXIT, Some(tr("Exit RustKVM", "彻底退出 RustKVM"))));
                let cmd = win32::show_tray_menu(hwnd, &items);
                match cmd {
                    TRAY_CMD_REVOKE_REVERSE => {
                        if server::reverse_revoke(protocol::REV_REASON_REVOKED_BY_HOST) {
                            push_toast(tr(
                                "Desktop control reclaimed ✓",
                                "已立即收回台式机控制权 ✓",
                            ));
                        }
                        sync_reverse_ui_state(ui);
                    }
                    TRAY_CMD_REMOTE_SCREEN => {
                        if !is_running() && current_mode() == AppMode::Server {
                            start_service(ui);
                        }
                        viewer::open_or_focus();
                    }
                    TRAY_CMD_PHONE_CONTROL => {
                        if !is_running() && current_mode() == AppMode::Server {
                            start_service(ui);
                        }
                        crate::phone_viewer::open_or_focus();
                    }
                    TRAY_CMD_WAKE => trigger_remote_wake(ui),
                    TRAY_CMD_BLANK => toggle_laptop_blank(),
                    TRAY_CMD_AUDIO => {
                        let on = viewer::toggle_audio_enabled();
                        append_log(if on {
                            tr(
                                "[Audio] Laptop system audio sync enabled.",
                                "[声音] 已开启笔记本声音回传（打开远程桌面时自动播放）。",
                            )
                        } else {
                            tr(
                                "[Audio] Laptop system audio sync muted.",
                                "[声音] 已静音笔记本声音回传。",
                            )
                        });
                    }
                    TRAY_CMD_Q_ORIG | TRAY_CMD_Q_2K | TRAY_CMD_Q_1K => {
                        let q = match cmd {
                            TRAY_CMD_Q_2K => RemoteQuality::Qhd2k,
                            TRAY_CMD_Q_1K => RemoteQuality::Fhd1k,
                            _ => RemoteQuality::Original,
                        };
                        viewer::set_quality(q.to_wire());
                        let _ = persist_settings_patch(|cfg| {
                            cfg.remote_quality = q;
                        });
                        append_log(&if is_zh() {
                            format!("[画质] 远程桌面画质已切换为：{}", q.as_str())
                        } else {
                            format!("[Quality] Remote desktop quality switched to: {}", q.as_str())
                        });
                        push_state(ui, true);
                    }
                    TRAY_CMD_SHOW => {
                        RT.with(|cell| {
                            if let Some(rt) = cell.borrow_mut().as_mut() {
                                rt.shown_for_reverse_prompt = false;
                            }
                        });
                        win32::bring_to_front(hwnd);
                        push_view("main", None);
                    }
                    TRAY_CMD_SETTINGS => {
                        RT.with(|cell| {
                            if let Some(rt) = cell.borrow_mut().as_mut() {
                                rt.shown_for_reverse_prompt = false;
                            }
                        });
                        win32::bring_to_front(hwnd);
                        push_view("settings", Some(0));
                    }
                    TRAY_CMD_TOGGLE => {
                        if is_running() {
                            stop_service(ui, false);
                        } else {
                            start_service(ui);
                        }
                    }
                    TRAY_CMD_EXIT => {
                        RT.with(|cell| {
                            if let Some(rt) = cell.borrow_mut().as_mut() {
                                rt.exiting = true;
                            }
                        });
                        reverse_banner::destroy();
                        viewer::close_reverse();
                        detach_client_service_proxy_now();
                        crate::phone_viewer::close_if_open();
                        stop_service(ui, true);
                        win32::tray_remove(hwnd, TRAY_ID);
                        win32::destroy_window(hwnd);
                    }
                    _ => {}
                }
            }
            0
        }
        win32::WM_SYSCOMMAND => {
            let min_tray = RT.with(|c| {
                c.borrow()
                    .as_ref()
                    .map(|r| r.settings.minimize_to_tray)
                    .unwrap_or(true)
            });
            if (wparam & 0xFFF0) == win32::SC_MINIMIZE && min_tray {
                win32::hide_hider(hwnd);
                return 0;
            }
            win32::default_wnd_proc(hwnd, msg, wparam, lparam)
        }
        win32::WM_DROPFILES => {
            let paths = win32::take_dropped_files(wparam);
            if !paths.is_empty() {
                dispatch_files_to_device(ui, None, paths);
            }
            0
        }
        win32::WM_CLOSE => {
            let min_tray = RT.with(|c| {
                c.borrow()
                    .as_ref()
                    .map(|r| r.settings.minimize_to_tray)
                    .unwrap_or(true)
            });
            if min_tray && !is_exiting() {
                win32::hide_hider(hwnd);
                return 0;
            }
            RT.with(|cell| {
                if let Some(rt) = cell.borrow_mut().as_mut() {
                    rt.exiting = true;
                }
            });
            reverse_banner::destroy();
            viewer::close_reverse();
            detach_client_service_proxy_now();
            stop_service(ui, true);
            win32::tray_remove(hwnd, TRAY_ID);
            win32::destroy_window(hwnd);
            0
        }
        win32::WM_DESTROY => {
            win32::kill_timer(hwnd, TIMER_NET_CHECK);
            reverse_banner::destroy();
            viewer::close_reverse();
            detach_client_service_proxy_now();
            RT.with(|cell| {
                if let Some(rt) = cell.borrow_mut().as_mut() {
                    rt.exiting = true;
                    rt.webview.take();
                }
            });
            let _ = RT.with(|cell| cell.borrow_mut().take());
            stop_service(ui, true);
            win32::delete_gdi_object(ui.canvas_brush);
            win32::tray_remove(hwnd, TRAY_ID);
            win32::post_quit(0);
            0
        }
        _ => {
            let tb_msg = WM_TASKBAR_CREATED.load(Ordering::Relaxed);
            if tb_msg != 0 && msg == tb_msg {
                ensure_tray_icon(ui, true);
                return 0;
            }
            win32::default_wnd_proc(hwnd, msg, wparam, lparam)
        }
    }
}

pub fn run_gui(from_startup: bool) -> Result<(), String> {
    win32::enable_per_monitor_dpi();
    win32::recover_system_cursors_if_dirty();
    webview2::init_com_sta();

    let single_instance = match win32::SingleInstanceGuard::acquire(SINGLE_INSTANCE_MUTEX) {
        Some(guard) => guard,
        None => {
            if !from_startup {
                win32::signal_gui_activate_event();
                let existing = win32::find_window_by_class("RustKvmMainWindow");
                if existing != 0 {
                    unsafe {
                        let _ = win32::PostMessageW(existing, WM_APP_ACTIVATE, 0, 0);
                    }
                    win32::bring_to_front(existing);
                }
            }
            return Ok(());
        }
    };

    if !webview2::is_available() {
        let msg = "Microsoft Edge WebView2 Runtime is required to display RustKVM UI.";
        win32::message_box(0, "RustKVM", msg, win32::MB_OK | win32::MB_ICONERROR);
        return Err(msg.into());
    }

    let is_elevated = win32::is_process_elevated();
    let window_title = if is_elevated {
        concat!("RustKVM v", env!("CARGO_PKG_VERSION"), " [Admin]")
    } else {
        concat!("RustKVM v", env!("CARGO_PKG_VERSION"))
    };

    WM_TASKBAR_CREATED.store(
        win32::register_window_message("TaskbarCreated"),
        Ordering::Relaxed,
    );

    // Bright cloud-mist brush (#F4F7FB -> COLORREF 0x00FB_F7F4) prevents flash during creation
    let canvas_brush = win32::create_solid_brush(0x00FB_F7F4);
    let class_name = "RustKvmMainWindow";
    if !win32::register_main_window_class(class_name, main_wnd_proc, canvas_brush) {
        return Err("Failed to register window class".into());
    }

    let hwnd = win32::create_frameless_main_window(
        class_name,
        window_title,
        MAIN_CLIENT_W,
        MAIN_CLIENT_H,
    )
    .ok_or_else(|| "Failed to create main window".to_string())?;

    // Bright light-mode DWM rounded window chrome with subtle cool-slate border (#D4DCE8 -> 0x00E8_DCD4)
    win32::enable_light_window_chrome(hwnd, 0x00E8_DCD4);
    titlebar::extend_dwm_frame(hwnd);
    win32::enable_file_drop(hwnd);
    win32::allow_window_message(hwnd, WM_APP_ACTIVATE);

    if !cfg!(test) {
        let _ = thread::Builder::new()
            .name("kvm-gui-activate".into())
            .spawn(move || {
                let ev = win32::open_gui_activate_event();
                if ev == 0 {
                    return;
                }
                while !is_exiting() {
                    if win32::wait_s0ix_wake_event(ev, 500) && !is_exiting() {
                        unsafe {
                            let _ = win32::PostMessageW(hwnd, WM_APP_ACTIVATE, 0, 0);
                        }
                    }
                }
            });
    }

    let dpi = win32::window_dpi(hwnd).max(96);
    win32::resize_and_center_frameless_client(
        hwnd,
        scale_px(MAIN_CLIENT_W, dpi),
        scale_px(MAIN_CLIENT_H, dpi),
    );

    let settings = AppSettings::load();
    crate::config::sync_runtime_settings(&settings);
    i18n::set_lang(settings.lang);
    viewer::set_quality(settings.remote_quality.to_wire());
    viewer::load_audio_pref(settings.remote_audio);
    titlebar::load_toolbar_prefs_from_settings(&settings);
    let auto_start = settings.auto_start;
    let start_hidden = !cfg!(test) && from_startup && settings.minimize_to_tray;
    let boot_start = win32::is_launch_on_boot_enabled();
    let svc_state = service::query_service_state();
    let (ip_primary, ip_others) = collect_local_ips();
    let (tx, rx) = mpsc::channel::<UiEvent>();

    let _ = UI.set(UiHandles {
        hwnd,
        canvas_brush,
        is_elevated,
        status_level: AtomicU8::new(level_to_u8(StatusLevel::Idle)),
        laptop_blanked: AtomicBool::new(false),
    });

    RT.with(|cell| {
        *cell.borrow_mut() = Some(GuiRuntime {
            rx,
            tx,
            worker: None,
            exiting: false,
            settings,
            boot_start,
            service_state: svc_state,
            last_status_idle: true,
            status_text: tr("Idle", "待机").to_string(),
            local_ip_primary: ip_primary,
            local_ip_others: ip_others,
            single_instance: Some(single_instance),
            tray_added: false,
            last_tray_tip: "RustKVM - Idle".to_string(),
            webview: None,
            wv_ready: false,
            logs: VecDeque::with_capacity(64),
            drop_target_id: String::new(),
            shown_for_reverse_prompt: false,
            client_proxy_key: None,
            opened_reverse_viewer_lease: None,
        });
    });

    let ui = UI.get().unwrap();
    let udf = webview_user_data_dir();
    webview2::attach_to_hwnd_with_files(
        hwnd,
        &udf,
        UI_HTML.to_string(),
        move |res| match res {
            Ok(host) => {
                host.resize_to_hwnd(hwnd);
                RT.with(|cell| {
                    if let Some(rt) = cell.borrow_mut().as_mut() {
                        rt.webview = Some(host);
                    }
                });
                if let Some(ui) = UI.get() {
                    push_state(ui, true);
                    push_all_logs();
                }
            }
            Err(e) => {
                win32::message_box(hwnd, "RustKVM WebView2 Error", &e, win32::MB_OK | win32::MB_ICONERROR);
            }
        },
        move |json, files| {
            handle_web_message_with_files(&json, files);
        },
    )?;

    if !cfg!(test) {
        let _ = thread::Builder::new()
            .name("kvm-startup-migrate".into())
            .spawn(win32::migrate_launch_on_boot_if_needed);
    }

    append_log(tr(
        "[Ready] RustKVM Workspace ready — switch Overview, Settings & Logs in the left sidebar.",
        "[就绪] RustKVM 双栏工作台已启动，左侧导航可一键切换总览、设置与日志。",
    ));
    refresh_service_state(ui);

    if !cfg!(test) {
        ensure_tray_icon(ui, true);
    }
    win32::set_timer(hwnd, TIMER_NET_CHECK, 3000);
    if !start_hidden {
        win32::show_window(hwnd, win32::SW_SHOW);
    }

    if !cfg!(test) && (auto_start || from_startup) {
        start_service(ui);
    }

    let mut msg: win32::MSG = unsafe { std::mem::zeroed() };
    loop {
        let ret = unsafe { win32::GetMessageW(&mut msg, 0, 0, 0) };
        if ret <= 0 {
            break;
        }
        unsafe {
            let _ = win32::TranslateMessage(&msg);
            let _ = win32::DispatchMessageW(&msg);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn PeekMessageW(msg: *mut win32::MSG, hwnd: isize, min: u32, max: u32, remove: u32) -> i32;
    }

    fn pump_for(ms: u64) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(ms);
        let mut msg: win32::MSG = unsafe { std::mem::zeroed() };
        while std::time::Instant::now() < deadline {
            unsafe {
                if PeekMessageW(&mut msg, 0, 0, 0, 1) != 0 {
                    let _ = win32::TranslateMessage(&msg);
                    let _ = win32::DispatchMessageW(&msg);
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(8));
                }
            }
        }
    }

    unsafe extern "system" fn preview_proc(h: isize, m: u32, w: usize, l: isize) -> isize {
        if m == titlebar::WM_NCCALCSIZE {
            if let Some(res) = titlebar::handle_nccalcsize(h, w, l, false) {
                return res;
            }
        }
        win32::default_wnd_proc(h, m, w, l)
    }

    #[test]
    fn test_ui_html_has_no_infinite_css_animations() {
        // Infinite CSS animations inside the foreground WebView2 window force continuous DWM
        // presentation at 60/120Hz, keeping DXGI capture + GPU H.264 encoder pegged at full FPS
        // even when the desktop is completely idle!
        assert!(
            !UI_HTML.contains("infinite"),
            "ui_bright.html must not contain infinite CSS animations that prevent idle frame-rate drop"
        );
    }

    #[test]
    fn test_json_key_and_null_helpers() {
        let j1 = r#"{"cmd":"update_device_profile","id":"dev1","audio":null,"edge":"right"}"#;
        assert!(json_has_key(j1, "audio"));
        assert!(json_is_null(j1, "audio"));
        assert!(json_has_key(j1, "edge"));
        assert!(!json_is_null(j1, "edge"));
        assert!(!json_has_key(j1, "quality"));
        assert!(!json_is_null(j1, "quality"));

        let j2 = r#"{"cmd":"update_device_profile","id":"dev1","alias":"foo:\"audio\":null","audio":false}"#;
        assert!(json_has_key(j2, "audio"));
        assert!(!json_is_null(j2, "audio"));
        assert_eq!(json_bool(j2, "audio"), Some(false));
    }

    #[test]
    fn test_parse_ofn_multiselect_buffer_and_win32_abi() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<OpenFileNameW>(), 152);
            assert_eq!(std::mem::size_of::<FlashWInfo>(), 32);
        }

        // Single file selection
        let mut single: Vec<u16> = r"C:\Users\demo\report.pdf".encode_utf16().collect();
        single.extend([0u16, 0u16]);
        assert_eq!(
            parse_ofn_multiselect_buffer(&single),
            vec![PathBuf::from(r"C:\Users\demo\report.pdf")]
        );

        // Multi-file selection: dir\0file1\0file2\0\0
        let mut multi: Vec<u16> = r"D:\Work".encode_utf16().collect();
        multi.push(0);
        multi.extend("a.txt".encode_utf16());
        multi.push(0);
        multi.extend("b.png".encode_utf16());
        multi.extend([0u16, 0u16]);
        assert_eq!(
            parse_ofn_multiselect_buffer(&multi),
            vec![
                PathBuf::from(r"D:\Work\a.txt"),
                PathBuf::from(r"D:\Work\b.png"),
            ]
        );
    }

    #[test]
    fn test_build_state_json_contract_and_no_trust_token_leak() {
        let mut settings = AppSettings::default();
        settings.mode = AppMode::Server;
        settings.reverse_policy = ReversePolicy::TrustedAuto;
        settings.reverse_allow_wan = true;
        settings.allow_trusted_on_lockscreen = true;
        settings.reverse_shake_reclaim = true;
        settings.reverse_req_timeout_s = 45;
        let mut prof = crate::config::DeviceProfile::new("dev-secret-check", "Surface", 1700000000);
        prof.trusted_reverse = true;
        prof.trusted_reverse_scope = ReverseMode::InputAndScreen;
        prof.trust_token_dpapi = "deadbeefcafebabe0123456789abcdef".to_string();
        settings.device_profiles.push(prof);

        let ui = UiHandles {
            hwnd: 0,
            canvas_brush: 0,
            is_elevated: true,
            status_level: AtomicU8::new(level_to_u8(StatusLevel::Reverse)),
            laptop_blanked: AtomicBool::new(false),
        };
        let (tx, rx) = mpsc::channel();
        let rt = GuiRuntime {
            rx,
            tx,
            worker: None,
            exiting: false,
            settings,
            boot_start: false,
            service_state: ServiceState::Running,
            last_status_idle: false,
            status_text: "Reverse".to_string(),
            local_ip_primary: "192.168.1.10".to_string(),
            local_ip_others: Vec::new(),
            single_instance: None,
            tray_added: false,
            last_tray_tip: String::new(),
            webview: None,
            wv_ready: true,
            logs: VecDeque::new(),
            drop_target_id: "dev-1".to_string(),
            shown_for_reverse_prompt: false,
            client_proxy_key: None,
            opened_reverse_viewer_lease: None,
        };

        let json = build_state_json(&ui, &rt, false);
        assert!(json.contains("\"status_level\":\"reverse\""));
        assert!(json.contains("\"drop_target_id\":"));
        assert!(json.contains("\"reverse\":{"));
        assert!(json.contains("\"reverse_policy\":\"trusted_auto\""));
        assert!(json.contains("\"reverse_allow_wan\":true"));
        assert!(json.contains("\"allow_trusted_on_lockscreen\":true"));
        assert!(json.contains("\"reverse_shake_reclaim\":true"));
        assert!(json.contains("\"reverse_req_timeout_s\":45"));
        // Security invariant: NEVER leak trust_token or DPAPI ciphertext into WebView2 state JSON.
        assert!(!json.contains("trust_token"));
        assert!(!json.contains("deadbeefcafebabe"));

        // Verify client active reverse JSON formats lease_id as 16-char hex and hides 0 remaining_sec on once lease.
        let mut csnap = client::ClientReverseSnapshot::default();
        csnap.phase = client::ReverseClientPhase::Active;
        csnap.host_connected = true;
        csnap.host_name = "Main-PC".to_string();
        csnap.host_reverse_policy = ReversePolicy::TrustedAuto.to_u8();
        csnap.active = Some(client::ReverseActiveSnapshot {
            lease_id: 0x0000_0000_00ab_cdef,
            mode: ReverseMode::InputAndScreen.to_u8(),
            granted_kind: protocol::REV_GRANT_ONCE,
            remaining_sec: 0,
            cursor_loc: client::ReverseCursorLoc::OnHost,
            return_edge: ScreenEdge::Left,
            secure_desk: false,
            uipi_warn: true,
            svc_ok: true,
            screen_streaming: true,
            audio_streaming: true,
            monitor_index: 0,
            monitor_count: 2,
            monitors: Vec::new(),
        });
        let cjson = serialize_client_reverse_json(&csnap);
        assert!(cjson.contains("\"lease_id\":\"0000000000abcdef\""));
        assert!(cjson.contains("\"remaining_sec\":null"));
        assert!(cjson.contains("\"granted_kind\":\"once\""));
        assert!(cjson.contains("\"host_reverse_policy\":\"trusted_auto\""));
        assert!(!cjson.contains("trust_token"));

        // Verify timed lease preserves remaining_sec == 0 (never coerced to null) and positive values.
        if let Some(ref mut act) = csnap.active {
            act.granted_kind = protocol::REV_GRANT_TIMED;
            act.remaining_sec = 0;
        }
        let timed_zero = serialize_client_reverse_json(&csnap);
        assert!(timed_zero.contains("\"granted_kind\":\"timed\""));
        assert!(timed_zero.contains("\"remaining_sec\":0"));

        if let Some(ref mut act) = csnap.active {
            act.remaining_sec = 95;
        }
        let timed_pos = serialize_client_reverse_json(&csnap);
        assert!(timed_pos.contains("\"remaining_sec\":95"));
    }

    #[test]
    fn test_wake_target_learned_preserves_multi_device_profiles() {
        // Reproduce the exact live regression where background `server.rs` registers laptop #2
        // into `RUNTIME_SETTINGS` and `WakeTargetLearned` + single-field GUI updates fire right after.
        let prev_runtime = crate::config::runtime_snapshot();

        let mut base = AppSettings::default();
        base.wake_mac = "02-00-5E-10-00-02".to_string();
        base.wake_ip = "192.168.1.21".to_string();
        base.host_trust_tokens = "host-a=deadbeef".to_string();

        let mut p1 = crate::config::DeviceProfile::new("dev000000001", "Laptop-Work-14", 1796352666);
        p1.edge = Some(ScreenEdge::Right);
        p1.hotkey_slot = 1;
        let mut p2 = crate::config::DeviceProfile::new("dev000000002", "Workstation-A", 1796352700);
        p2.edge = Some(ScreenEdge::Left);
        p2.hotkey_slot = 2;
        p2.trusted_reverse = true;
        p2.trust_token_dpapi = "cafebabe01234567".to_string();
        base.device_profiles = vec![p1, p2];
        crate::config::sync_runtime_settings(&base);

        // Simulate `WakeTargetLearned` arriving for the 2nd laptop via atomic incremental mutation.
        let learned_mac = [[0x02, 0x00, 0x5E, 0x10, 0x00, 0x01]];
        let (any_changed, mac_changed, merged) = crate::config::update_runtime_settings(false, |cfg| {
            apply_wake_target_learned(cfg, &learned_mac, "192.168.1.20")
        })
        .expect("in-memory incremental runtime settings update");
        assert!(any_changed);
        assert!(mac_changed);
        assert!(merged.contains("02-00-5E-10-00-01"));
        assert!(merged.contains("02-00-5E-10-00-02"));

        // Follow up with a single-field GUI edit (language + quality) through the same incremental path.
        crate::config::update_runtime_settings(false, |cfg| {
            cfg.lang = Lang::Zh;
            cfg.remote_quality = RemoteQuality::Qhd2k;
        })
        .expect("incremental lang/quality update");

        let after = crate::config::runtime_snapshot();
        assert_eq!(after.wake_ip, "192.168.1.20");
        assert_eq!(after.lang, Lang::Zh);
        assert_eq!(after.remote_quality, RemoteQuality::Qhd2k);
        assert_eq!(after.host_trust_tokens, "host-a=deadbeef");
        assert_eq!(
            after.device_profiles.len(),
            2,
            "incremental GUI updates must NEVER wipe multi-laptop device_profiles"
        );
        let d1 = after.find_device_profile("dev000000001").expect("laptop 1 preserved");
        let d2 = after.find_device_profile("dev000000002").expect("laptop 2 preserved");
        assert_eq!(d1.hotkey_slot, 1);
        assert_eq!(d1.edge, Some(ScreenEdge::Right));
        assert_eq!(d2.hotkey_slot, 2);
        assert_eq!(d2.edge, Some(ScreenEdge::Left));
        assert_eq!(d2.trust_token_dpapi, "cafebabe01234567");

        // Restore global runtime snapshot to avoid leaking test state into sibling tests.
        crate::config::sync_runtime_settings(&prev_runtime);
    }

    #[test]
    fn test_save_settings_partial_patch_and_wake_mac_normalization() {
        let mut live = AppSettings::default();
        live.port = 24810;
        live.secret = "live-secret-999".to_string();
        live.wake_mac = "02:00:5e:10:00:01, 02:00:5e:10:00:02".to_string();
        live.remote_quality = RemoteQuality::Original;
        live.voice_asr_mode = VoiceAsrMode::Phone;
        live.host_trust_tokens = "host-b=01020304".to_string();
        let mut p1 = crate::config::DeviceProfile::new("dev-a", "Laptop-A", 1796350000);
        p1.hotkey_slot = 1;
        live.device_profiles.push(p1);

        // Partial JSON omits `wake_mac` and `secret`: must preserve live values & device_profiles.
        let partial_json = r#"{"cmd":"save_settings","port":"24820","remote_quality":1,"speed":1.5}"#;
        let patch = parse_save_settings_patch(partial_json).expect("valid partial patch");
        let diff = apply_save_settings_patch(&mut live, &patch);
        assert_eq!(live.port, 24820);
        assert!((live.speed - 1.5).abs() < 1e-6);
        assert_eq!(live.secret, "live-secret-999");
        assert_eq!(live.wake_mac, "02:00:5e:10:00:01, 02:00:5e:10:00:02");
        assert_eq!(live.host_trust_tokens, "host-b=01020304");
        assert_eq!(live.device_profiles.len(), 1);
        assert_eq!(diff.quality_changed, Some(RemoteQuality::Qhd2k));
        assert_eq!(diff.wake_mac_changed, None);
        assert_eq!(diff.voice_asr_changed, None);

        // Re-applying same quality produces no redundant side-effect diff.
        let same_diff = apply_save_settings_patch(&mut live, &patch);
        assert_eq!(same_diff, SaveSettingsDiff::default());

        // Validation rejects invalid port / empty secret without mutating settings.
        assert!(parse_save_settings_patch(r#"{"cmd":"save_settings","port":"0"}"#).is_err());
        assert!(parse_save_settings_patch(r#"{"cmd":"save_settings","secret":"   "}"#).is_err());
        assert!(parse_save_settings_patch(r#"{"cmd":"save_settings","speed":"9.9"}"#).is_err());

        // Live MAC normalization preserves all MACs in `live.wake_mac` and is idempotent.
        let norm = normalize_wake_mac_in_settings(&mut live).expect("should normalize colon MACs");
        assert_eq!(norm, "02-00-5E-10-00-01, 02-00-5E-10-00-02");
        assert_eq!(live.wake_mac, norm);
        assert_eq!(normalize_wake_mac_in_settings(&mut live), None);
    }

    #[test]
    #[ignore]
    fn ui_preview_harness() {
        if !webview2::is_available() {
            return;
        }
        win32::enable_per_monitor_dpi();
        webview2::init_com_sta();

        let cls = "RustKvmBrightPreviewWin";
        let brush = win32::create_solid_brush(0x00FB_F7F4);
        let _ = win32::register_main_window_class(cls, preview_proc, brush);
        let hwnd = win32::create_frameless_main_window(
            cls,
            "RustKVM Bright Preview",
            MAIN_CLIENT_W,
            MAIN_CLIENT_H,
        )
        .expect("preview window must create");
        win32::enable_light_window_chrome(hwnd, 0x00E8_DCD4);
        titlebar::extend_dwm_frame(hwnd);

        let dpi = win32::window_dpi(hwnd).max(96);
        win32::resize_and_center_frameless_client(
            hwnd,
            scale_px(MAIN_CLIENT_W, dpi),
            scale_px(MAIN_CLIENT_H, dpi),
        );
        win32::show_window(hwnd, win32::SW_SHOW);

        let udf = std::env::temp_dir().join(format!("rkvm_bright_prev_{}", std::process::id()));
        let host_slot: Rc<RefCell<Option<WebViewHost>>> = Rc::new(RefCell::new(None));
        let ready_flag = Rc::new(std::cell::Cell::new(false));
        let hs = Rc::clone(&host_slot);
        let rf = Rc::clone(&ready_flag);

        webview2::attach_to_hwnd_with_files(
            hwnd,
            &udf,
            UI_HTML.to_string(),
            move |res| {
                if let Ok(h) = res {
                    h.resize_to_hwnd(hwnd);
                    *hs.borrow_mut() = Some(h);
                }
            },
            move |json, _files| {
                if json.contains("\"ready\"") {
                    rf.set(true);
                }
            },
        )
        .expect("attach preview webview2");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while (!ready_flag.get() || host_slot.borrow().is_none())
            && std::time::Instant::now() < deadline
        {
            pump_for(20);
        }
        assert!(ready_flag.get(), "UI did not signal ready");

        let out_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("ui_preview");
        let _ = std::fs::create_dir_all(&out_dir);

        let host_ref = host_slot.borrow();
        let wv = host_ref.as_ref().expect("webview host must exist");

        let sample_devices = concat!(
            "[",
            "{\"id\":\"dev1\",\"name\":\"Workstation-A\",\"alias\":\"工作本 A\",\"peer\":\"192.168.1.20\",\"is_wan\":false,\"online\":true,\"active\":true,\"power_state\":\"awake\",\"blanked\":false,\"rtt_ms\":1,\"can_wake\":true,\"edge\":\"right\",\"edge_order\":0,\"hotkey_slot\":1,\"trusted_reverse\":true,\"trusted_reverse_scope\":\"input_and_screen\",\"reverse_capable\":true,\"reverse_controlling\":false,\"quality\":\"2k\",\"audio\":true},",
            "{\"id\":\"dev2\",\"name\":\"ThinkPad-X1\",\"alias\":\"\",\"peer\":\"192.168.1.21\",\"is_wan\":false,\"online\":true,\"active\":false,\"power_state\":\"display_off\",\"blanked\":true,\"rtt_ms\":2,\"can_wake\":true,\"edge\":\"right\",\"edge_order\":1,\"hotkey_slot\":2,\"trusted_reverse\":true,\"trusted_reverse_scope\":\"input_only\",\"reverse_capable\":true,\"reverse_controlling\":false,\"quality\":\"inherit\",\"audio\":null},",
            "{\"id\":\"dev3\",\"name\":\"MacBook-WAN\",\"alias\":\"外勤本\",\"peer\":\"203.0.113.88\",\"is_wan\":true,\"online\":true,\"active\":false,\"power_state\":\"awake\",\"blanked\":false,\"rtt_ms\":38,\"can_wake\":false,\"edge\":\"top\",\"edge_order\":0,\"hotkey_slot\":3,\"trusted_reverse\":false,\"trusted_reverse_scope\":\"input_only\",\"reverse_capable\":true,\"reverse_controlling\":false,\"quality\":\"1k\",\"audio\":false},",
            "{\"id\":\"dev4\",\"name\":\"Office-Surface\",\"alias\":\"\",\"peer\":\"192.168.1.22\",\"is_wan\":false,\"online\":false,\"active\":false,\"power_state\":\"offline\",\"blanked\":false,\"rtt_ms\":null,\"can_wake\":true,\"edge\":\"left\",\"edge_order\":0,\"hotkey_slot\":4,\"trusted_reverse\":false,\"trusted_reverse_scope\":\"input_only\",\"reverse_capable\":true,\"reverse_controlling\":false,\"quality\":\"inherit\",\"audio\":null}",
            "]"
        );
        let sample_devices_rev = sample_devices.replace(
            "\"id\":\"dev1\",\"name\":\"Workstation-A\",\"alias\":\"工作本 A\",\"peer\":\"192.168.1.20\",\"is_wan\":false,\"online\":true,\"active\":true,\"power_state\":\"awake\",\"blanked\":false,\"rtt_ms\":1,\"can_wake\":true,\"edge\":\"right\",\"edge_order\":0,\"hotkey_slot\":1,\"trusted_reverse\":true,\"trusted_reverse_scope\":\"input_and_screen\",\"reverse_capable\":true,\"reverse_controlling\":false",
            "\"id\":\"dev1\",\"name\":\"Workstation-A\",\"alias\":\"工作本 A\",\"peer\":\"192.168.1.20\",\"is_wan\":false,\"online\":true,\"active\":true,\"power_state\":\"awake\",\"blanked\":false,\"rtt_ms\":1,\"can_wake\":true,\"edge\":\"right\",\"edge_order\":0,\"hotkey_slot\":1,\"trusted_reverse\":true,\"trusted_reverse_scope\":\"input_and_screen\",\"reverse_capable\":true,\"reverse_controlling\":true",
        );

        let rev_idle_host = r#"{"state":"idle","pending":null,"active":null,"last_event":null}"#;
        let rev_pending_wan = r#"{"state":"pending","pending":{"request_id":7,"requester_id":"dev3","requester_name":"外勤本 (MacBook-WAN)","requester_peer":"203.0.113.88","is_wan":true,"mode":"input_and_screen","expires_in_sec":26,"total_timeout_sec":30},"active":null,"last_event":null}"#;
        let rev_active_host = r#"{"state":"active","pending":null,"active":{"lease_id":"00000000001a2b3c","controller_id":"dev1","controller_name":"工作本 M16","is_wan":false,"mode":"input_and_screen","granted_kind":"timed","remaining_sec":1420,"cursor_loc":"on_host","secure_desk":false,"uipi_warn":false,"screen_streaming":true,"audio_streaming":true,"monitor_index":0,"monitor_count":2},"last_event":null}"#;
        let rev_client_idle = r#"{"state":"idle","pending":null,"active":null,"last_event":null,"host_connected":true,"host_id":"host-pc-1","host_name":"Studio-Desktop","host_reverse_capable":true,"host_reverse_enabled":true,"host_screen_supported":true,"host_reverse_policy":"trusted_auto","host_wan_allowed":true,"host_svc_ready":true,"host_trusted_self":true,"host_trusted_scope":"input_and_screen","host_monitor_count":2,"self_is_wan":false,"via_system_service":true}"#;
        let rev_client_active = r#"{"state":"active","pending":null,"active":{"lease_id":"00000000001a2b3c","mode":"input_and_screen","granted_kind":"timed","remaining_sec":1645,"cursor_loc":"on_host","secure_desk":false,"uipi_warn":true,"screen_streaming":true,"audio_streaming":true,"monitor_index":0,"monitor_count":2},"last_event":null,"host_connected":true,"host_id":"host-pc-1","host_name":"Studio-Desktop","host_reverse_capable":true,"host_reverse_enabled":true,"host_screen_supported":true,"host_reverse_policy":"ask_always","host_wan_allowed":true,"host_svc_ready":false,"host_trusted_self":false,"host_trusted_scope":"input_only","host_monitor_count":2,"self_is_wan":false,"via_system_service":false}"#;

        let make_state = |lang: &str,
                          mode: &str,
                          running: bool,
                          status_text: &str,
                          status_level: &str,
                          page: &str,
                          scroll_bottom: bool,
                          devs_json: &str,
                          rev_json: &str| {
            format!(
                concat!(
                    "{{\"type\":\"state\",\"version\":\"{}\",\"lang\":\"{}\",\"running\":{},\"mode\":\"{}\",",
                    "\"status_text\":\"{}\",\"status_level\":\"{}\",",
                    "\"local_ip_primary\":\"192.168.1.100\",\"local_ip_extra\":\"{}\",",
                    "\"devices\":{},\"drop_target_id\":\"dev1\",\"reverse\":{},",
                    "\"blanked\":false,\"is_elevated\":true,\"service_state\":\"running\",\"boot_start\":true,",
                    "\"force_sync_form\":true,\"page\":\"{}\",\"scroll_bottom\":{},",
                    "\"asr_pack\":{{\"installed\":false,\"downloading\":false,\"percent\":0,\"downloaded_mb\":0,\"total_mb\":241,\"installed_mb\":0,\"stage\":\"\",\"error\":\"\"}},",
                    "\"settings\":{{",
                    "\"edge\":1,\"barrier\":3,\"primary_only\":true,\"server_ip\":\"\",",
                    "\"speed\":\"1.0\",\"relative_mode\":false,\"device_name\":\"Workstation-A\",",
                    "\"secret\":\"example-strong-secret\",\"port\":24810,\"remote_quality\":1,",
                    "\"wake_mac\":\"02-00-5E-10-00-01\",\"mobile_enabled\":true,",
                    "\"mobile_port\":24812,\"wan_host\":\"demo.duckdns.org\",\"voice_asr_mode\":0,",
                    "\"clipboard_sync\":true,\"udp_fast_path\":true,\"minimize_to_tray\":true,\"auto_start\":true,",
                    "\"reverse_policy\":\"trusted_auto\",\"reverse_allow_wan\":true,\"allow_trusted_on_lockscreen\":true,",
                    "\"reverse_shake_reclaim\":true,\"reverse_req_timeout_s\":30",
                    "}}}}"
                ),
                env!("CARGO_PKG_VERSION"),
                lang,
                running,
                mode,
                json_escape(status_text),
                status_level,
                if lang == "zh" { "其他: 10.0.0.1 等 2 个" } else { "other: 10.0.0.1 +1" },
                devs_json,
                rev_json,
                page,
                scroll_bottom
            )
        };

        let logs_zh = r#"{"type":"logs","lines":["[就绪] RustKVM 双栏工作台已启动，左侧导航可一键切换总览、设置与日志。","[安全] 已启用 AES-256-GCM 双向加密认证与低延迟 UDP 鼠标通道。","[连接] ✓ 工作本 A (192.168.1.20) 已通过局域网毫秒级握手上线。","[设备] ✓ ThinkPad-X1 与外勤本 (WAN) 已接入多机拓扑编排。"]}"#;
        let phone_sample = r#"{"type":"phone_state","adb_ready":true,"adb_path":"C:\\platform-tools\\adb.exe","scanning":false,"last_error":"","phones":[{"id":"adb:192.168.1.101:45455","endpoint":"192.168.1.101:45455","ip":"192.168.1.101","port":45455,"name":"Demo-Tablet","kind":"connected_wifi","connected":true,"active":true,"direct_wifi":true},{"id":"wifi:192.168.1.102:34727","endpoint":"192.168.1.102:34727","ip":"192.168.1.102","port":34727,"name":"Demo-Phone","kind":"mdns_connect","connected":false,"active":false,"direct_wifi":false}]}"#;

        let shots: Vec<(&str, String, Option<&str>)> = vec![
            (
                "01_host_multi_laptop_zh.png",
                make_state("zh", "server", true, "已连接 3 台 · 工作本 M16", "connected", "overview", false, sample_devices, rev_idle_host),
                Some(logs_zh),
            ),
            (
                "02_host_multi_laptop_en.png",
                make_state("en", "server", true, "3 online · Work M16", "connected", "overview", false, sample_devices, rev_idle_host),
                None,
            ),
            (
                "03_topology_zh.png",
                make_state("zh", "server", true, "已连接 3 台 · 工作本 M16", "connected", "screen", false, sample_devices, rev_idle_host),
                None,
            ),
            (
                "04_approval_modal_zh.png",
                make_state("zh", "server", true, "已连接 3 台 · 工作本 M16", "connected", "overview", false, sample_devices, rev_pending_wan),
                None,
            ),
            (
                "05_client_reverse_idle_zh.png",
                make_state("zh", "client", true, "系统服务运行中", "connected", "overview", false, "[]", rev_client_idle),
                None,
            ),
            (
                "06_client_reverse_active_zh.png",
                make_state("zh", "client", true, "正在反控台式机", "controlling", "overview", false, "[]", rev_client_active),
                None,
            ),
            (
                "07_security_reverse_policy_zh.png",
                make_state("zh", "server", true, "已连接 3 台 · 工作本 M16", "connected", "security", true, sample_devices, rev_idle_host),
                None,
            ),
            (
                "08_security_reverse_policy_en.png",
                make_state("en", "server", true, "3 online · Work M16", "connected", "security", true, sample_devices, rev_idle_host),
                None,
            ),
            (
                "09_host_reverse_active_zh.png",
                make_state("zh", "server", true, "正在被 工作本 M16 反控", "reverse", "overview", false, &sample_devices_rev, rev_active_host),
                None,
            ),
            (
                "10_phone_zh.png",
                make_state("zh", "server", true, "已连接 3 台 · 工作本 M16", "connected", "phone", false, sample_devices, rev_idle_host),
                Some(phone_sample),
            ),
        ];

        for (file, st_json, logs_opt) in shots {
            wv.post_json(&st_json);
            if let Some(lg) = logs_opt {
                wv.post_json(lg);
            }
            pump_for(300);
            let p = out_dir.join(file);
            assert!(wv.capture_png_to_file(&p), "failed to capture {file}");
        }

        drop(host_ref);
        host_slot.borrow_mut().take();
        win32::destroy_window(hwnd);
        win32::delete_gdi_object(brush);
        let _ = std::fs::remove_dir_all(&udf);
    }
}
