//! Native Windows 11 Custom Title Bar & Integrated "System Settings" ("系统设置") Page
//! for the Remote Desktop Viewer window.
//!
//! Places compact Fluent quick-action pills right at the end of the Viewer title bar
//! immediately before the Minimize (`─`) button:
//!   `[2K ▾] [🌙 息屏] [⚡ 唤醒] [✂ 截图] [⛶ 全屏] [⚙ 设置] │ ─  □  ×`
//!
//! - Uses `WM_NCCALCSIZE` + `DwmExtendFrameIntoClientArea(top=1)` + `WM_NCHITTEST` so
//!   Windows 11 rounded corners, drop shadow, Aero Snap, drag-move, double-click maximize,
//!   and edge-resizing all remain 100% native.
//! - Clicking `⚙ 设置` opens an owned Fluent "系统设置 / System Settings" window centered right
//!   over the Viewer where every feature can be toggled/selected live (quality, privacy blank,
//!   clipboard/drag-drop, quick actions, language, title-bar shortcut visibility, and Main Panel).

#![cfg(windows)]

use std::cell::RefCell;
use std::ffi::c_void;
use std::mem::zeroed;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU8, Ordering};

use crate::config::{AppSettings, RemoteQuality};
use crate::gui;
use crate::i18n::{self, Lang, is_zh, tr};
use crate::server;
use crate::viewer;
use crate::win32::{self, POINT, RECT};

pub const WM_NCCALCSIZE: u32 = 0x0083;
pub const WM_ACTIVATE: u32 = 0x0006;
pub const WM_DPICHANGED: u32 = 0x02E0;
/// Posted to the viewer owner window when the user clicks "Return Control" on the reverse fullscreen bar.
#[allow(dead_code)]
pub const WM_APP_REVERSE_RETURN: u32 = win32::WM_APP + 61;

pub const HTCLIENT: isize = 1;
pub const HTCAPTION: isize = 2;
const HTLEFT: isize = 10;
const HTRIGHT: isize = 11;
const HTTOP: isize = 12;
const HTTOPLEFT: isize = 13;
const HTTOPRIGHT: isize = 14;
const HTBOTTOM: isize = 15;
const HTBOTTOMLEFT: isize = 16;
const HTBOTTOMRIGHT: isize = 17;

const SM_CXSIZEFRAME: i32 = 32;
const SM_CYSIZEFRAME: i32 = 33;
const SM_CXPADDEDBORDER: i32 = 92;

const DT_LEFT: u32 = 0x0000;
const DT_CENTER: u32 = 0x0001;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const DT_NOPREFIX: u32 = 0x0800;
const DT_END_ELLIPSIS: u32 = 0x8000;
const PS_SOLID: i32 = 0;
const DI_NORMAL: u32 = 0x0003;
const SRCCOPY: u32 = 0x00CC_0020;

const SETTINGS_CLASS: &str = "RustKvmViewerSettings";

// Toolbar visibility bitmask (synced with rust-kvm.ini)
const TB_BIT_QUALITY: u8 = 1 << 0;
const TB_BIT_BLANK: u8 = 1 << 1;
const TB_BIT_WAKE: u8 = 1 << 2;
const TB_BIT_SNIP: u8 = 1 << 3;
const TB_BIT_FULLSCREEN: u8 = 1 << 4;
const TB_BIT_AUDIO: u8 = 1 << 5;
const TB_DEFAULT_MASK: u8 =
    TB_BIT_QUALITY | TB_BIT_AUDIO | TB_BIT_BLANK | TB_BIT_WAKE | TB_BIT_SNIP | TB_BIT_FULLSCREEN;

static TOOLBAR_MASK: AtomicU8 = AtomicU8::new(TB_DEFAULT_MASK);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolbarPrefs {
    pub quality: bool,
    pub audio: bool,
    pub blank: bool,
    pub wake: bool,
    pub snip: bool,
    pub fullscreen: bool,
}

impl ToolbarPrefs {
    pub fn from_mask(m: u8) -> Self {
        Self {
            quality: (m & TB_BIT_QUALITY) != 0,
            audio: (m & TB_BIT_AUDIO) != 0,
            blank: (m & TB_BIT_BLANK) != 0,
            wake: (m & TB_BIT_WAKE) != 0,
            snip: (m & TB_BIT_SNIP) != 0,
            fullscreen: (m & TB_BIT_FULLSCREEN) != 0,
        }
    }

    pub fn to_mask(self) -> u8 {
        let mut m = 0u8;
        if self.quality {
            m |= TB_BIT_QUALITY;
        }
        if self.audio {
            m |= TB_BIT_AUDIO;
        }
        if self.blank {
            m |= TB_BIT_BLANK;
        }
        if self.wake {
            m |= TB_BIT_WAKE;
        }
        if self.snip {
            m |= TB_BIT_SNIP;
        }
        if self.fullscreen {
            m |= TB_BIT_FULLSCREEN;
        }
        m
    }
}

pub fn load_toolbar_prefs_from_settings(s: &AppSettings) {
    let p = ToolbarPrefs {
        quality: s.tb_quality,
        audio: s.tb_audio,
        blank: s.tb_blank,
        wake: s.tb_wake,
        snip: s.tb_snip,
        fullscreen: s.tb_fullscreen,
    };
    TOOLBAR_MASK.store(p.to_mask(), Ordering::Release);
}

pub fn current_toolbar_prefs() -> ToolbarPrefs {
    ToolbarPrefs::from_mask(TOOLBAR_MASK.load(Ordering::Acquire))
}

fn save_toolbar_prefs(p: ToolbarPrefs) {
    TOOLBAR_MASK.store(p.to_mask(), Ordering::Release);
    let mut cfg = AppSettings::load();
    cfg.tb_quality = p.quality;
    cfg.tb_audio = p.audio;
    cfg.tb_blank = p.blank;
    cfg.tb_wake = p.wake;
    cfg.tb_snip = p.snip;
    cfg.tb_fullscreen = p.fullscreen;
    let _ = cfg.save();
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TitleBtn {
    Device,
    Quality,
    Audio,
    Blank,
    Wake,
    Snip,
    Fullscreen,
    Settings,
    Minimize,
    Maximize,
    Close,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct TitleBarItem {
    pub id: TitleBtn,
    pub rect: RECT,
    pub label: String,
    pub active: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct TitleBarLayout {
    pub height: i32,
    pub divider_x: i32,
    pub title_rect: RECT,
    pub items: Vec<TitleBarItem>,
}

#[allow(dead_code)]
impl TitleBarLayout {
    pub fn hit_test(&self, mx: i32, my: i32) -> Option<TitleBtn> {
        if my < 0 || my >= self.height {
            return None;
        }
        for item in &self.items {
            if mx >= item.rect.left
                && mx < item.rect.right
                && my >= item.rect.top
                && my < item.rect.bottom
            {
                return Some(item.id);
            }
        }
        None
    }

    pub fn rect_of(&self, id: TitleBtn) -> Option<RECT> {
        self.items.iter().find(|i| i.id == id).map(|i| i.rect)
    }
}

/// Extended title bar action enum supporting multi-laptop quick-switch pills and reverse-control mode,
/// kept separate from legacy [`TitleBtn`] so existing `viewer.rs` match arms stay 100% compatible.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TitleBarAction {
    /// Direct 1-click switch pill for online laptop slot `0..=2`.
    QuickDevice(usize),
    /// Single device switcher pill or `+M ▾` overflow menu trigger.
    DevicePopup,
    Quality,
    Audio,
    Blank,
    Wake,
    Snip,
    Fullscreen,
    Settings,
    /// Reverse-control mode: cycle desktop host monitor (`🖥 屏 1/2`).
    ReverseMonitor,
    /// Reverse-control mode: send `Ctrl+Alt+Del` (`🔑 CAD`).
    ReverseSendSas,
    /// Reverse-control mode: return control to desktop (`⏏ 归还控制权`).
    ReverseReturn,
    Minimize,
    Maximize,
    Close,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TitleBarTheme {
    ForwardLight,
    ReverseIndigo,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PillStyle {
    Normal,
    ActiveBlue,
    DangerRed,
    SecureAmber,
    OverflowChip,
    Caption,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickDeviceChip {
    pub id: String,
    pub display_name: String,
    pub is_wan: bool,
    pub blanked: bool,
    pub active: bool,
    /// `0` = unbound, `1..=9` = `Ctrl+Alt+1..9`.
    pub hotkey_slot: u8,
    pub rtt_ms: Option<u32>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverseBarSpec {
    pub host_name: String,
    pub quality_wire: u8,
    pub audio_enabled: bool,
    pub monitor_index: u32,
    pub monitor_count: u32,
    pub secure_desk: bool,
    pub remaining_sec: Option<u32>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevicePopupSelection {
    Select(String),
    Wake(String),
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct TitleBarItemV2 {
    pub action: TitleBarAction,
    pub rect: RECT,
    pub label: String,
    pub style: PillStyle,
    pub device_id: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct TitleBarLayoutV2 {
    pub height: i32,
    pub divider_x: i32,
    pub title_rect: RECT,
    pub theme: TitleBarTheme,
    pub items: Vec<TitleBarItemV2>,
}

#[allow(dead_code)]
impl TitleBarLayoutV2 {
    pub fn hit_test(&self, mx: i32, my: i32) -> Option<TitleBarAction> {
        self.hit_item(mx, my).map(|i| i.action)
    }

    pub fn hit_item(&self, mx: i32, my: i32) -> Option<&TitleBarItemV2> {
        if my < 0 || my >= self.height {
            return None;
        }
        self.items.iter().find(|item| {
            mx >= item.rect.left
                && mx < item.rect.right
                && my >= item.rect.top
                && my < item.rect.bottom
        })
    }

    pub fn rect_of(&self, action: TitleBarAction) -> Option<RECT> {
        self.items
            .iter()
            .find(|i| i.action == action)
            .map(|i| i.rect)
    }
}

#[repr(C)]
struct Margins {
    cx_left: i32,
    cx_right: i32,
    cy_top: i32,
    cy_bottom: i32,
}

#[repr(C)]
struct NcCalcSizeParams {
    rgrc: [RECT; 3],
    lppos: *mut c_void,
}

#[repr(C)]
struct PaintStruct {
    hdc: isize,
    f_erase: i32,
    rc_paint: RECT,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmExtendFrameIntoClientArea(hwnd: isize, margins: *const Margins) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetSystemMetrics(index: i32) -> i32;
    fn GetSystemMetricsForDpi(index: i32, dpi: u32) -> i32;
    fn ScreenToClient(hwnd: isize, pt: *mut POINT) -> i32;
    fn ClientToScreen(hwnd: isize, pt: *mut POINT) -> i32;
    fn DrawIconEx(
        hdc: isize,
        x_left: i32,
        y_top: i32,
        h_icon: isize,
        cx_width: i32,
        cy_width: i32,
        step_if_ani: u32,
        flicker_free_brush: isize,
        flags: u32,
    ) -> i32;
    fn BeginPaint(hwnd: isize, ps: *mut PaintStruct) -> isize;
    fn EndPaint(hwnd: isize, ps: *const PaintStruct) -> i32;
    fn FillRect(hdc: isize, rc: *const RECT, hbr: isize) -> i32;
    fn DrawTextW(
        hdc: isize,
        text: *const u16,
        cch: i32,
        rc: *mut RECT,
        format: u32,
    ) -> i32;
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
    fn AdjustWindowRectEx(rc: *mut RECT, style: u32, menu: i32, ex_style: u32) -> i32;
    fn InvalidateRect(hwnd: isize, rc: *const RECT, erase: i32) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn DeleteDC(hdc: isize) -> i32;
    fn CreateCompatibleBitmap(hdc: isize, cx: i32, cy: i32) -> isize;
    fn SelectObject(hdc: isize, obj: isize) -> isize;
    fn DeleteObject(obj: isize) -> i32;
    fn BitBlt(
        dst: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        src: isize,
        x1: i32,
        y1: i32,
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
    fn MoveToEx(hdc: isize, x: i32, y: i32, prev: *mut POINT) -> i32;
    fn LineTo(hdc: isize, x: i32, y: i32) -> i32;
    fn Rectangle(hdc: isize, left: i32, top: i32, right: i32, bottom: i32) -> i32;
    fn GetStockObject(i: i32) -> isize;
}

const NULL_BRUSH: i32 = 5;

fn scale_px(v: i32, dpi: i32) -> i32 {
    (v * dpi + 48) / 96
}

fn system_metric_dpi(index: i32, dpi: i32) -> i32 {
    unsafe {
        let v = GetSystemMetricsForDpi(index, dpi.max(96) as u32);
        if v > 0 { v } else { GetSystemMetrics(index) }
    }
}

/// Logical 36px height scaled cleanly for Per-Monitor DPI (`0` when in borderless F11 fullscreen).
pub fn bar_height(hwnd: isize, fullscreen: bool) -> i32 {
    if fullscreen {
        return 0;
    }
    let dpi = win32::window_dpi(hwnd).max(96);
    scale_px(36, dpi)
}

/// Preserve native Windows 11 drop shadow, 1px top border, and rounded corners after removing
/// the stock Win32 caption via `WM_NCCALCSIZE`.
pub fn extend_dwm_frame(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    let m = Margins {
        cx_left: 0,
        cx_right: 0,
        cy_top: 1,
        cy_bottom: 0,
    };
    unsafe {
        let _ = DwmExtendFrameIntoClientArea(hwnd, &m);
    }
}

/// Handle `WM_NCCALCSIZE` to reclaim the top caption strip for our custom Fluent title bar
/// while keeping native left/right/bottom resize margins and exact maximized work-area bounds.
pub fn handle_nccalcsize(hwnd: isize, wparam: usize, lparam: isize, fullscreen: bool) -> Option<isize> {
    const WVR_REDRAW: isize = 0x0300; // WVR_HREDRAW | WVR_VREDRAW: never blit stale unmaximized titlebar pixels!
    if wparam == 0 || lparam == 0 || fullscreen {
        return None;
    }
    let dpi = win32::window_dpi(hwnd).max(96);
    let pad = system_metric_dpi(SM_CXPADDEDBORDER, dpi);
    let fx = system_metric_dpi(SM_CXSIZEFRAME, dpi) + pad;
    let fy = system_metric_dpi(SM_CYSIZEFRAME, dpi) + pad;
    let zoomed = win32::is_window_maximized(hwnd);
    unsafe {
        let params = &mut *(lparam as *mut NcCalcSizeParams);
        params.rgrc[0].left += fx;
        params.rgrc[0].right -= fx;
        params.rgrc[0].bottom -= fy;
        if zoomed {
            params.rgrc[0].top += fy;
        }
    }
    Some(WVR_REDRAW)
}

/// Format the compact active-device switcher pill shown immediately left of the Quality pill.
pub fn format_device_pill_label(
    active: Option<&server::ConnectedDeviceInfo>,
    total_count: usize,
) -> String {
    let zh = is_zh();
    let Some(dev) = active else {
        return if zh {
            "💻 未连接".to_string()
        } else {
            "💻 Offline".to_string()
        };
    };
    let icon = if dev.is_wan { "🌐" } else { "💻" };
    let mut short: String = dev.name.chars().take(10).collect();
    if dev.name.chars().count() > 10 {
        short.push('…');
    }
    if total_count >= 2 {
        format!("{icon} {short} ({total_count}) ▾")
    } else {
        format!("{icon} {short} ▾")
    }
}

/// Compute exact rectangles for all right-aligned feature pills + `─ □ ×` caption buttons.
#[allow(dead_code, clippy::too_many_arguments)]
pub fn compute_layout(
    cw: i32,
    dpi: i32,
    fullscreen: bool,
    quality_wire: u8,
    audio_enabled: bool,
    laptop_blanked: bool,
    prefs: ToolbarPrefs,
    device_label: &str,
) -> TitleBarLayout {
    let s = |v: i32| scale_px(v, dpi);
    if fullscreen || cw <= 0 {
        return TitleBarLayout {
            height: 0,
            divider_x: 0,
            title_rect: RECT::default(),
            items: Vec::new(),
        };
    }

    let h = s(36);
    let cap_w = s(46);
    let mut items = Vec::with_capacity(11);

    // 1. Native-sized caption buttons flush right: [─] [□] [×]
    let close_l = cw - cap_w;
    let max_l = close_l - cap_w;
    let min_l = max_l - cap_w;
    items.push(TitleBarItem {
        id: TitleBtn::Close,
        rect: RECT { left: close_l, top: 0, right: cw, bottom: h },
        label: String::new(),
        active: false,
    });
    items.push(TitleBarItem {
        id: TitleBtn::Maximize,
        rect: RECT { left: max_l, top: 0, right: close_l, bottom: h },
        label: String::new(),
        active: false,
    });
    items.push(TitleBarItem {
        id: TitleBtn::Minimize,
        rect: RECT { left: min_l, top: 0, right: max_l, bottom: h },
        label: String::new(),
        active: false,
    });

    // 2. Subtle hairline divider right before Minimize button
    let divider_x = min_l - s(6);
    let mut cursor_right = divider_x - s(8);
    let pill_top = s(5);
    let pill_bot = h - s(5);
    let gap = s(5);
    let min_left_limit = s(120); // always leave room for app icon + short title

    let zh = is_zh();
    let q_label = match RemoteQuality::from_wire(quality_wire) {
        RemoteQuality::Original => if zh { "原画质 ▾" } else { "4K ▾" },
        RemoteQuality::Qhd2k => "2K ▾",
        RemoteQuality::Fhd1k => "1K ▾",
    };
    let blank_label = if laptop_blanked {
        if zh { "☀ 亮屏" } else { "☀ Unblank" }
    } else if zh {
        "🌙 息屏"
    } else {
        "🌙 Blank"
    };

    let audio_label = if audio_enabled {
        if zh { "🔊 声音" } else { "🔊 Audio" }
    } else if zh {
        "🔇 静音"
    } else {
        "🔇 Muted"
    };

    // Place feature buttons right-to-left immediately before Minimize (`─`):
    // [Device] [Quality] [Audio] [Blank] [Wake] [Snip] [Fullscreen] [⚙ Settings] │ ─ □ ×
    let mut specs: Vec<(TitleBtn, &str, i32, bool)> = Vec::with_capacity(8);
    specs.push((
        TitleBtn::Settings,
        if zh { "⚙ 系统设置" } else { "⚙ Settings" },
        if zh { s(88) } else { s(84) },
        false,
    ));
    if prefs.fullscreen {
        specs.push((
            TitleBtn::Fullscreen,
            if zh { "⛶ 全屏" } else { "⛶ Full" },
            if zh { s(62) } else { s(58) },
            false,
        ));
    }
    if prefs.snip {
        specs.push((
            TitleBtn::Snip,
            if zh { "✂ 截图" } else { "✂ Snip" },
            if zh { s(62) } else { s(58) },
            false,
        ));
    }
    if prefs.wake {
        specs.push((
            TitleBtn::Wake,
            if zh { "⚡ 唤醒" } else { "⚡ Wake" },
            if zh { s(64) } else { s(62) },
            false,
        ));
    }
    if prefs.blank {
        specs.push((
            TitleBtn::Blank,
            blank_label,
            if laptop_blanked && !zh { s(82) } else if zh { s(68) } else { s(68) },
            laptop_blanked,
        ));
    }
    if prefs.audio {
        specs.push((
            TitleBtn::Audio,
            audio_label,
            if zh { s(66) } else { s(72) },
            !audio_enabled,
        ));
    }
    if prefs.quality {
        specs.push((
            TitleBtn::Quality,
            q_label,
            if matches!(RemoteQuality::from_wire(quality_wire), RemoteQuality::Original) && zh {
                s(68)
            } else {
                s(54)
            },
            false,
        ));
    }
    if !device_label.is_empty() {
        let units: i32 = device_label
            .chars()
            .map(|c| if c.is_ascii() { 7 } else { 12 })
            .sum();
        let dev_w = s((units + 24).clamp(74, 176));
        specs.push((TitleBtn::Device, device_label, dev_w, false));
    }

    for (id, label, w, active) in specs {
        let left = cursor_right - w;
        if left < min_left_limit && id != TitleBtn::Settings {
            break;
        }
        items.push(TitleBarItem {
            id,
            rect: RECT {
                left: left.max(s(36)),
                top: pill_top,
                right: cursor_right,
                bottom: pill_bot,
            },
            label: label.to_string(),
            active,
        });
        cursor_right = left - gap;
    }

    let title_right = (cursor_right - s(4)).max(s(40));
    TitleBarLayout {
        height: h,
        divider_x,
        title_rect: RECT {
            left: s(34),
            top: 0,
            right: title_right,
            bottom: h,
        },
        items,
    }
}

#[allow(dead_code)]
fn estimate_text_units(label: &str) -> i32 {
    label
        .chars()
        .map(|c| if c.is_ascii() { 7 } else { 12 })
        .sum()
}

/// Format a compact quick-switch pill label for a connected laptop (e.g. `● 主力本 ^1`).
#[allow(dead_code)]
pub fn format_quick_device_chip_label(dev: &QuickDeviceChip) -> String {
    let icon = if dev.blanked {
        "🌙"
    } else if dev.is_wan {
        "🌐"
    } else if dev.active {
        "●"
    } else {
        "💻"
    };
    let mut short: String = dev.display_name.chars().take(7).collect();
    if dev.display_name.chars().count() > 7 {
        short.push('…');
    }
    if (1..=9).contains(&dev.hotkey_slot) {
        format!("{icon} {short} ^{}", dev.hotkey_slot)
    } else {
        format!("{icon} {short}")
    }
}

/// Format fallback single dropdown pill label when window width cannot fit 2+ quick-switch pills.
#[allow(dead_code)]
pub fn format_quick_device_single_pill(devices: &[QuickDeviceChip]) -> String {
    let zh = is_zh();
    let Some(dev) = devices.iter().find(|d| d.active).or_else(|| devices.first()) else {
        return if zh {
            "💻 未连接".to_string()
        } else {
            "💻 Offline".to_string()
        };
    };
    let icon = if dev.is_wan { "🌐" } else { "💻" };
    let mut short: String = dev.display_name.chars().take(10).collect();
    if dev.display_name.chars().count() > 10 {
        short.push('…');
    }
    if devices.len() >= 2 {
        format!("{icon} {short} ({}) ▾", devices.len())
    } else {
        format!("{icon} {short} ▾")
    }
}

/// Format reverse-control title bar status string (`🔄 反控台式机 · {host}`).
#[allow(dead_code)]
pub fn format_reverse_title(spec: &ReverseBarSpec) -> String {
    let zh = is_zh();
    let mut base = if zh {
        format!("🔄 反控台式机 · {}", spec.host_name)
    } else {
        format!("🔄 Reverse · {}", spec.host_name)
    };
    if let Some(sec) = spec.remaining_sec {
        base.push_str(&format!(" ({:02}:{:02})", sec / 60, sec % 60));
    }
    if spec.secure_desk {
        base.push_str(if zh {
            " · 🔒 安全桌面"
        } else {
            " · 🔒 Secure"
        });
    }
    base
}

/// Compute forward-control multi-laptop title bar layout, dynamically fitting `0..=3`
/// direct quick-switch pills (plus `+M ▾` overflow when needed) into the remaining width
/// `avail = cursor_right - s(132)`, falling back cleanly to a single dropdown pill when narrow.
#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub fn compute_forward_layout(
    cw: i32,
    dpi: i32,
    fullscreen: bool,
    quality_wire: u8,
    audio_enabled: bool,
    laptop_blanked: bool,
    prefs: ToolbarPrefs,
    devices: &[QuickDeviceChip],
) -> TitleBarLayoutV2 {
    let s = |v: i32| scale_px(v, dpi);
    if fullscreen || cw <= 0 {
        return TitleBarLayoutV2 {
            height: 0,
            divider_x: 0,
            title_rect: RECT::default(),
            theme: TitleBarTheme::ForwardLight,
            items: Vec::new(),
        };
    }

    let h = s(36);
    let cap_w = s(46);
    let mut items = Vec::with_capacity(14);

    // 1. Native caption buttons flush right: [─] [□] [×]
    let close_l = cw - cap_w;
    let max_l = close_l - cap_w;
    let min_l = max_l - cap_w;
    items.push(TitleBarItemV2 {
        action: TitleBarAction::Close,
        rect: RECT { left: close_l, top: 0, right: cw, bottom: h },
        label: String::new(),
        style: PillStyle::Caption,
        device_id: None,
    });
    items.push(TitleBarItemV2 {
        action: TitleBarAction::Maximize,
        rect: RECT { left: max_l, top: 0, right: close_l, bottom: h },
        label: String::new(),
        style: PillStyle::Caption,
        device_id: None,
    });
    items.push(TitleBarItemV2 {
        action: TitleBarAction::Minimize,
        rect: RECT { left: min_l, top: 0, right: max_l, bottom: h },
        label: String::new(),
        style: PillStyle::Caption,
        device_id: None,
    });

    // 2. Divider + right-side feature pills (identical priority order as legacy compute_layout)
    let divider_x = min_l - s(6);
    let mut cursor_right = divider_x - s(8);
    let pill_top = s(5);
    let pill_bot = h - s(5);
    let gap = s(5);
    let min_left_limit = s(132);

    let zh = is_zh();
    let q_label = match RemoteQuality::from_wire(quality_wire) {
        RemoteQuality::Original => if zh { "原画质 ▾" } else { "4K ▾" },
        RemoteQuality::Qhd2k => "2K ▾",
        RemoteQuality::Fhd1k => "1K ▾",
    };
    let blank_label = if laptop_blanked {
        if zh { "☀ 亮屏" } else { "☀ Unblank" }
    } else if zh {
        "🌙 息屏"
    } else {
        "🌙 Blank"
    };
    let audio_label = if audio_enabled {
        if zh { "🔊 声音" } else { "🔊 Audio" }
    } else if zh {
        "🔇 静音"
    } else {
        "🔇 Muted"
    };

    let mut specs: Vec<(TitleBarAction, &str, i32, PillStyle)> = Vec::with_capacity(7);
    specs.push((
        TitleBarAction::Settings,
        if zh { "⚙ 系统设置" } else { "⚙ Settings" },
        if zh { s(88) } else { s(84) },
        PillStyle::Normal,
    ));
    if prefs.fullscreen {
        specs.push((
            TitleBarAction::Fullscreen,
            if zh { "⛶ 全屏" } else { "⛶ Full" },
            if zh { s(62) } else { s(58) },
            PillStyle::Normal,
        ));
    }
    if prefs.snip {
        specs.push((
            TitleBarAction::Snip,
            if zh { "✂ 截图" } else { "✂ Snip" },
            if zh { s(62) } else { s(58) },
            PillStyle::Normal,
        ));
    }
    if prefs.wake {
        specs.push((
            TitleBarAction::Wake,
            if zh { "⚡ 唤醒" } else { "⚡ Wake" },
            if zh { s(64) } else { s(62) },
            PillStyle::Normal,
        ));
    }
    if prefs.blank {
        specs.push((
            TitleBarAction::Blank,
            blank_label,
            if laptop_blanked && !zh { s(82) } else { s(68) },
            if laptop_blanked {
                PillStyle::ActiveBlue
            } else {
                PillStyle::Normal
            },
        ));
    }
    if prefs.audio {
        specs.push((
            TitleBarAction::Audio,
            audio_label,
            if zh { s(66) } else { s(72) },
            if !audio_enabled {
                PillStyle::ActiveBlue
            } else {
                PillStyle::Normal
            },
        ));
    }
    if prefs.quality {
        specs.push((
            TitleBarAction::Quality,
            q_label,
            if matches!(RemoteQuality::from_wire(quality_wire), RemoteQuality::Original) && zh {
                s(68)
            } else {
                s(54)
            },
            PillStyle::Normal,
        ));
    }

    for (action, label, w, style) in specs {
        let left = cursor_right - w;
        if left < min_left_limit && action != TitleBarAction::Settings {
            break;
        }
        items.push(TitleBarItemV2 {
            action,
            rect: RECT {
                left: left.max(s(36)),
                top: pill_top,
                right: cursor_right,
                bottom: pill_bot,
            },
            label: label.to_string(),
            style,
            device_id: None,
        });
        cursor_right = left - gap;
    }

    // 3. Dynamically allocate remaining width `avail = cursor_right - min_left_limit` for device switcher
    let avail = cursor_right - min_left_limit;
    let mut placed_multi = false;
    if devices.len() >= 2 && avail >= s(220) {
        // Ensure active device is guaranteed a direct quick-switch slot within the first 3 chips
        let mut chosen: Vec<&QuickDeviceChip> = devices.iter().take(3).collect();
        if let Some(active_dev) = devices.iter().find(|d| d.active)
            && !chosen.iter().any(|c| c.id == active_dev.id)
            && chosen.len() == 3
        {
            chosen[2] = active_dev;
        }
        let chip_meta: Vec<(&QuickDeviceChip, String, i32)> = chosen
            .into_iter()
            .map(|d| {
                let lbl = format_quick_device_chip_label(d);
                let w = s((estimate_text_units(&lbl) + 20).clamp(76, 118));
                (d, lbl, w)
            })
            .collect();

        // Try fitting k=3 down to k=2 chips (+ overflow `+M ▾` if total > k)
        let mut best_k = 0usize;
        let max_k = chip_meta.len().min(3);
        for k in (2..=max_k).rev() {
            let overflow = devices.len().saturating_sub(k);
            let overflow_w = if overflow > 0 { s(46) + gap } else { 0 };
            let chips_w: i32 = chip_meta[..k].iter().map(|(_, _, w)| *w).sum::<i32>()
                + gap * (k as i32 - 1);
            if chips_w + overflow_w <= avail {
                best_k = k;
                break;
            }
        }

        if best_k >= 2 {
            let overflow = devices.len().saturating_sub(best_k);
            if overflow > 0 {
                let ow = s(46);
                let left = cursor_right - ow;
                items.push(TitleBarItemV2 {
                    action: TitleBarAction::DevicePopup,
                    rect: RECT {
                        left,
                        top: pill_top,
                        right: cursor_right,
                        bottom: pill_bot,
                    },
                    label: format!("+{overflow} ▾"),
                    style: PillStyle::OverflowChip,
                    device_id: None,
                });
                cursor_right = left - gap;
            }
            for idx in (0..best_k).rev() {
                let (dev, ref lbl, w) = chip_meta[idx];
                let left = cursor_right - w;
                items.push(TitleBarItemV2 {
                    action: TitleBarAction::QuickDevice(idx),
                    rect: RECT {
                        left,
                        top: pill_top,
                        right: cursor_right,
                        bottom: pill_bot,
                    },
                    label: lbl.clone(),
                    style: if dev.active {
                        PillStyle::ActiveBlue
                    } else {
                        PillStyle::Normal
                    },
                    device_id: Some(dev.id.clone()),
                });
                cursor_right = left - gap;
            }
            placed_multi = true;
        }
    }

    if !placed_multi && avail >= s(74) {
        let single = format_quick_device_single_pill(devices);
        let dev_w = s((estimate_text_units(&single) + 24).clamp(74, 176)).min(avail);
        let left = cursor_right - dev_w;
        items.push(TitleBarItemV2 {
            action: TitleBarAction::DevicePopup,
            rect: RECT {
                left,
                top: pill_top,
                right: cursor_right,
                bottom: pill_bot,
            },
            label: single,
            style: PillStyle::Normal,
            device_id: None,
        });
        cursor_right = left - gap;
    }

    let title_right = (cursor_right - s(4)).max(s(40));
    TitleBarLayoutV2 {
        height: h,
        divider_x,
        title_rect: RECT {
            left: s(34),
            top: 0,
            right: title_right,
            bottom: h,
        },
        theme: TitleBarTheme::ForwardLight,
        items,
    }
}

/// Compute reverse-control title bar layout (Indigo theme, desktop monitor switcher,
/// `Ctrl+Alt+Del` highlighted on secure desktop, and red `Return Control` button).
#[allow(dead_code)]
pub fn compute_reverse_layout(
    cw: i32,
    dpi: i32,
    fullscreen: bool,
    spec: &ReverseBarSpec,
) -> TitleBarLayoutV2 {
    let s = |v: i32| scale_px(v, dpi);
    if fullscreen || cw <= 0 {
        return TitleBarLayoutV2 {
            height: 0,
            divider_x: 0,
            title_rect: RECT::default(),
            theme: TitleBarTheme::ReverseIndigo,
            items: Vec::new(),
        };
    }

    let h = s(36);
    let cap_w = s(46);
    let mut items = Vec::with_capacity(10);

    let close_l = cw - cap_w;
    let max_l = close_l - cap_w;
    let min_l = max_l - cap_w;
    items.push(TitleBarItemV2 {
        action: TitleBarAction::Close,
        rect: RECT { left: close_l, top: 0, right: cw, bottom: h },
        label: String::new(),
        style: PillStyle::Caption,
        device_id: None,
    });
    items.push(TitleBarItemV2 {
        action: TitleBarAction::Maximize,
        rect: RECT { left: max_l, top: 0, right: close_l, bottom: h },
        label: String::new(),
        style: PillStyle::Caption,
        device_id: None,
    });
    items.push(TitleBarItemV2 {
        action: TitleBarAction::Minimize,
        rect: RECT { left: min_l, top: 0, right: max_l, bottom: h },
        label: String::new(),
        style: PillStyle::Caption,
        device_id: None,
    });

    let divider_x = min_l - s(6);
    let mut cursor_right = divider_x - s(8);
    let pill_top = s(5);
    let pill_bot = h - s(5);
    let gap = s(5);
    let min_left_limit = s(132);
    let zh = is_zh();

    let q_label = match RemoteQuality::from_wire(spec.quality_wire) {
        RemoteQuality::Original => if zh { "原画质 ▾" } else { "4K ▾" },
        RemoteQuality::Qhd2k => "2K ▾",
        RemoteQuality::Fhd1k => "1K ▾",
    };
    let audio_label = if spec.audio_enabled {
        if zh { "🔊 声音" } else { "🔊 Audio" }
    } else if zh {
        "🔇 静音"
    } else {
        "🔇 Muted"
    };
    let cad_label = if spec.secure_desk {
        "🔒 🔑 CAD"
    } else {
        "🔑 CAD"
    };
    let mon_label = if spec.monitor_count > 1 {
        let cur = (spec.monitor_index + 1).min(spec.monitor_count);
        if zh {
            format!("🖥 屏 {cur}/{}", spec.monitor_count)
        } else {
            format!("🖥 Mon {cur}/{}", spec.monitor_count)
        }
    } else {
        String::new()
    };

    // Priority order right-to-left: [Mon] [Quality] [Audio] [CAD] [Fullscreen] [⏏ Return Control] │ ─ □ ×
    let mut specs: Vec<(TitleBarAction, String, i32, PillStyle)> = Vec::with_capacity(6);
    specs.push((
        TitleBarAction::ReverseReturn,
        if zh { "⏏ 归还控制权" } else { "⏏ Return" }.to_string(),
        if zh { s(100) } else { s(82) },
        PillStyle::DangerRed,
    ));
    specs.push((
        TitleBarAction::Fullscreen,
        if zh { "⛶ 全屏" } else { "⛶ Full" }.to_string(),
        if zh { s(62) } else { s(58) },
        PillStyle::Normal,
    ));
    specs.push((
        TitleBarAction::ReverseSendSas,
        cad_label.to_string(),
        if spec.secure_desk { s(84) } else { s(66) },
        if spec.secure_desk {
            PillStyle::SecureAmber
        } else {
            PillStyle::Normal
        },
    ));
    specs.push((
        TitleBarAction::Audio,
        audio_label.to_string(),
        if zh { s(66) } else { s(72) },
        if !spec.audio_enabled {
            PillStyle::ActiveBlue
        } else {
            PillStyle::Normal
        },
    ));
    specs.push((
        TitleBarAction::Quality,
        q_label.to_string(),
        if matches!(RemoteQuality::from_wire(spec.quality_wire), RemoteQuality::Original) && zh {
            s(68)
        } else {
            s(54)
        },
        PillStyle::Normal,
    ));
    if !mon_label.is_empty() {
        let mw = s((estimate_text_units(&mon_label) + 18).clamp(74, 108));
        specs.push((TitleBarAction::ReverseMonitor, mon_label, mw, PillStyle::Normal));
    }

    let mut leftmost_pill = cursor_right;
    for (action, label, w, style) in specs {
        let left = cursor_right - w;
        if left < min_left_limit && action != TitleBarAction::ReverseReturn {
            break;
        }
        let eff_right = cursor_right.clamp(0, cw);
        let eff_left = if action == TitleBarAction::ReverseReturn {
            left.max(s(8)).min(eff_right)
        } else {
            left.max(s(36)).min(eff_right)
        };
        if eff_right <= eff_left {
            continue;
        }
        items.push(TitleBarItemV2 {
            action,
            rect: RECT {
                left: eff_left,
                top: pill_top,
                right: eff_right,
                bottom: pill_bot,
            },
            label,
            style,
            device_id: None,
        });
        leftmost_pill = leftmost_pill.min(eff_left);
        cursor_right = eff_left - gap;
    }

    let title_left = s(34).min(leftmost_pill.saturating_sub(s(4)).max(0));
    let title_right = (leftmost_pill - s(4)).max(title_left);
    TitleBarLayoutV2 {
        height: h,
        divider_x,
        title_rect: RECT {
            left: title_left,
            top: 0,
            right: title_right,
            bottom: h,
        },
        theme: TitleBarTheme::ReverseIndigo,
        items,
    }
}

/// Native `WM_NCHITTEST` handler for [`TitleBarLayoutV2`].
#[allow(dead_code)]
pub fn handle_nchittest_v2(
    hwnd: isize,
    lparam: isize,
    fullscreen: bool,
    layout: &TitleBarLayoutV2,
) -> isize {
    if fullscreen {
        return HTCLIENT;
    }
    let mut pt = POINT {
        x: (lparam & 0xFFFF) as i16 as i32,
        y: ((lparam >> 16) & 0xFFFF) as i16 as i32,
    };
    unsafe {
        if ScreenToClient(hwnd, &mut pt) == 0 {
            return HTCLIENT;
        }
    }
    let client = win32::get_client_rect(hwnd);
    let cw = (client.right - client.left).max(1);
    let ch = (client.bottom - client.top).max(1);
    let dpi = win32::window_dpi(hwnd).max(96);
    let border = scale_px(6, dpi);
    let top_border = scale_px(4, dpi);

    if !win32::is_window_maximized(hwnd) {
        let on_left = pt.x < border;
        let on_right = pt.x >= cw - border;
        let on_bottom = pt.y >= ch - border;
        let on_top = pt.y < top_border;
        if on_top && on_left {
            return HTTOPLEFT;
        }
        if on_top && on_right {
            return HTTOPRIGHT;
        }
        if on_bottom && on_left {
            return HTBOTTOMLEFT;
        }
        if on_bottom && on_right {
            return HTBOTTOMRIGHT;
        }
        if on_left {
            return HTLEFT;
        }
        if on_right {
            return HTRIGHT;
        }
        if on_bottom {
            return HTBOTTOM;
        }
        if on_top && layout.hit_test(pt.x, pt.y).is_none() {
            return HTTOP;
        }
    }

    if pt.y < layout.height {
        if layout.hit_test(pt.x, pt.y).is_some() {
            HTCLIENT
        } else {
            HTCAPTION
        }
    } else {
        HTCLIENT
    }
}

/// Native `WM_NCHITTEST` supporting edge resize, title-bar drag/double-click maximize,
/// and clickable feature/caption buttons.
#[allow(dead_code)]
pub fn handle_nchittest(
    hwnd: isize,
    lparam: isize,
    fullscreen: bool,
    layout: &TitleBarLayout,
) -> isize {
    if fullscreen {
        return HTCLIENT;
    }
    let mut pt = POINT {
        x: (lparam & 0xFFFF) as i16 as i32,
        y: ((lparam >> 16) & 0xFFFF) as i16 as i32,
    };
    unsafe {
        if ScreenToClient(hwnd, &mut pt) == 0 {
            return HTCLIENT;
        }
    }
    let client = win32::get_client_rect(hwnd);
    let cw = (client.right - client.left).max(1);
    let ch = (client.bottom - client.top).max(1);
    let dpi = win32::window_dpi(hwnd).max(96);
    let border = scale_px(6, dpi);
    let top_border = scale_px(4, dpi);

    if !win32::is_window_maximized(hwnd) {
        let on_left = pt.x < border;
        let on_right = pt.x >= cw - border;
        let on_bottom = pt.y >= ch - border;
        let on_top = pt.y < top_border;
        if on_top && on_left {
            return HTTOPLEFT;
        }
        if on_top && on_right {
            return HTTOPRIGHT;
        }
        if on_bottom && on_left {
            return HTBOTTOMLEFT;
        }
        if on_bottom && on_right {
            return HTBOTTOMRIGHT;
        }
        if on_left {
            return HTLEFT;
        }
        if on_right {
            return HTRIGHT;
        }
        if on_bottom {
            return HTBOTTOM;
        }
        if on_top && layout.hit_test(pt.x, pt.y).is_none() {
            return HTTOP;
        }
    }

    if pt.y < layout.height {
        if layout.hit_test(pt.x, pt.y).is_some() {
            HTCLIENT
        } else {
            HTCAPTION
        }
    } else {
        HTCLIENT
    }
}

/// Invalidate ONLY the custom title bar strip `(0, 0, cw, height)` for zero-flicker hover/FPS updates.
pub fn invalidate_bar(hwnd: isize, height: i32) {
    if hwnd == 0 || height <= 0 {
        return;
    }
    let client = win32::get_client_rect(hwnd);
    let rc = RECT {
        left: 0,
        top: 0,
        right: (client.right - client.left).max(1),
        bottom: height,
    };
    unsafe {
        let _ = InvalidateRect(hwnd, &rc, 0);
    }
}

/// Paint ONLY the title bar strip directly onto `hwnd` during `WM_PAINT` (used when DXGI/D2D child
/// owns the video area below `y = layout.height`).
/// Returns `true` if any parent area below the title bar (`y >= layout.height`) was included in the
/// invalid paint rect (so the caller only requests a video repaint when actually needed!).
#[allow(dead_code)]
pub fn paint_bar_only(
    hwnd: isize,
    title: &str,
    layout: &TitleBarLayout,
    hovered: Option<TitleBtn>,
    pressed: Option<TitleBtn>,
    window_active: bool,
) -> bool {
    if layout.height <= 0 {
        return false;
    }
    unsafe {
        let mut ps: PaintStruct = zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc == 0 {
            return false;
        }
        let client = win32::get_client_rect(hwnd);
        let cw = (client.right - client.left).max(1);
        let ch = (client.bottom - client.top).max(1);
        let h = layout.height;

        let mem_dc = CreateCompatibleDC(hdc);
        let bmp = if mem_dc != 0 {
            CreateCompatibleBitmap(hdc, cw, h)
        } else {
            0
        };
        if mem_dc != 0 && bmp != 0 {
            let old = SelectObject(mem_dc, bmp);
            paint_into_dc(hwnd, mem_dc, cw, title, layout, hovered, pressed, window_active);
            let _ = BitBlt(hdc, 0, 0, cw, h, mem_dc, 0, 0, SRCCOPY);
            let _ = SelectObject(mem_dc, old);
            let _ = DeleteObject(bmp);
            let _ = DeleteDC(mem_dc);
        } else {
            if mem_dc != 0 {
                let _ = DeleteDC(mem_dc);
            }
            paint_into_dc(hwnd, hdc, cw, title, layout, hovered, pressed, window_active);
        }
        // Clear any uncovered parent area below the titlebar to pure #000000 black.
        // Because the parent has WS_CLIPCHILDREN, GDI automatically clips out the child video HWND
        // (zero flicker during steady-state playback), while eliminating any stale ghost titlebar
        // pixels during maximize / restore / cross-monitor DPI changes!
        let exposed_below = ch > h && ps.rc_paint.bottom > h;
        if exposed_below {
            let black = win32::create_solid_brush(win32::rgb(0, 0, 0));
            let below = RECT {
                left: 0,
                top: h,
                right: cw,
                bottom: ch,
            };
            let _ = FillRect(hdc, &below, black);
            win32::delete_gdi_object(black);
        }
        let _ = EndPaint(hwnd, &ps);
        exposed_below
    }
}

/// Draw the crisp Windows 11 custom title bar into an existing backbuffer DC at `(0, 0, cw, layout.height)`.
#[allow(dead_code, clippy::too_many_arguments)]
pub fn paint_into_dc(
    hwnd: isize,
    dc: isize,
    cw: i32,
    title: &str,
    layout: &TitleBarLayout,
    hovered: Option<TitleBtn>,
    pressed: Option<TitleBtn>,
    window_active: bool,
) {
    if layout.height <= 0 || cw <= 0 {
        return;
    }
    let dpi = win32::window_dpi(hwnd).max(96);
    let s = |v: i32| scale_px(v, dpi);
    let h = layout.height;
    let zoomed = win32::is_window_maximized(hwnd);

    let bg_color = if window_active {
        win32::rgb(248, 250, 252)
    } else {
        win32::rgb(241, 245, 249)
    };
    let fg_title = if window_active {
        win32::rgb(15, 23, 42)
    } else {
        win32::rgb(100, 116, 139)
    };

    unsafe {
        // 1. Background fill + subtle bottom hairline border
        let bg_br = win32::create_solid_brush(bg_color);
        let full = RECT { left: 0, top: 0, right: cw, bottom: h };
        let _ = FillRect(dc, &full, bg_br);
        win32::delete_gdi_object(bg_br);

        let border_pen = CreatePen(PS_SOLID, 1, win32::rgb(226, 232, 240));
        let old_p = SelectObject(dc, border_pen);
        let _ = MoveToEx(dc, 0, h - 1, null_mut());
        let _ = LineTo(dc, cw, h - 1);

        // 2. App icon on left
        let icon_sz = s(16);
        let icon = win32::load_app_icon(false);
        if icon != 0 {
            let _ = DrawIconEx(
                dc,
                s(10),
                (h - icon_sz) / 2,
                icon,
                icon_sz,
                icon_sz,
                0,
                0,
                DI_NORMAL,
            );
        }

        // 3. Title status text (ellipsized before the leftmost feature pill)
        let f_title = win32::create_font("Microsoft YaHei UI", s(12), 600);
        let f_pill = win32::create_font("Microsoft YaHei UI", s(12), 600);
        let f_gear = win32::create_font("Segoe UI Symbol", s(15), 400);
        let old_f = SelectObject(dc, f_title);
        if layout.title_rect.right > layout.title_rect.left + s(16) {
            win32::set_dc_colors(dc, fg_title, bg_color, true);
            let wt = win32::to_wide(title);
            let mut trc = layout.title_rect;
            let _ = DrawTextW(
                dc,
                wt.as_ptr(),
                (wt.len().saturating_sub(1)) as i32,
                &mut trc,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
            );
        }

        // 4. Vertical divider right before Minimize button
        if layout.divider_x > s(40) {
            let div_pen = CreatePen(PS_SOLID, 1, win32::rgb(203, 213, 225));
            let _ = SelectObject(dc, div_pen);
            let _ = MoveToEx(dc, layout.divider_x, s(8), null_mut());
            let _ = LineTo(dc, layout.divider_x, h - s(8));
            let _ = SelectObject(dc, border_pen);
            let _ = DeleteObject(div_pen);
        }

        // 5. Feature pills + crisp vector caption controls
        let _ = SelectObject(dc, f_pill);
        let stroke = (dpi / 96).max(1);
        for item in &layout.items {
            let is_hov = hovered == Some(item.id);
            let is_prs = pressed == Some(item.id);
            match item.id {
                TitleBtn::Minimize | TitleBtn::Maximize | TitleBtn::Close => {
                    let is_close = item.id == TitleBtn::Close;
                    let fill = if is_close && (is_hov || is_prs) {
                        Some(if is_prs {
                            win32::rgb(178, 34, 24)
                        } else {
                            win32::rgb(196, 43, 28)
                        })
                    } else if is_prs {
                        Some(win32::rgb(203, 213, 225))
                    } else if is_hov {
                        Some(win32::rgb(226, 232, 240))
                    } else {
                        None
                    };
                    if let Some(c) = fill {
                        let br = win32::create_solid_brush(c);
                        let _ = FillRect(dc, &item.rect, br);
                        win32::delete_gdi_object(br);
                    }
                    let glyph_col = if is_close && (is_hov || is_prs) {
                        win32::rgb(255, 255, 255)
                    } else if window_active {
                        win32::rgb(30, 41, 59)
                    } else {
                        win32::rgb(100, 116, 139)
                    };
                    let gpen = CreatePen(PS_SOLID, stroke, glyph_col);
                    let _ = SelectObject(dc, gpen);
                    let cx = (item.rect.left + item.rect.right) / 2;
                    let cy = (item.rect.top + item.rect.bottom) / 2;
                    let half = s(5);
                    match item.id {
                        TitleBtn::Minimize => {
                            let _ = MoveToEx(dc, cx - half, cy, null_mut());
                            let _ = LineTo(dc, cx + half + 1, cy);
                        }
                        TitleBtn::Maximize => {
                            let ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
                            if zoomed {
                                let off = s(2);
                                let sz = s(8);
                                let _ = Rectangle(
                                    dc,
                                    cx - half,
                                    cy - half + off,
                                    cx - half + sz,
                                    cy - half + off + sz,
                                );
                                let _ = MoveToEx(dc, cx - half + off, cy - half, null_mut());
                                let _ = LineTo(dc, cx - half + off + sz - 1, cy - half);
                                let _ = LineTo(dc, cx - half + off + sz - 1, cy - half + sz - 1);
                            } else {
                                let _ = Rectangle(
                                    dc,
                                    cx - half,
                                    cy - half,
                                    cx + half + 1,
                                    cy + half + 1,
                                );
                            }
                            let _ = SelectObject(dc, ob);
                        }
                        TitleBtn::Close => {
                            let _ = MoveToEx(dc, cx - half, cy - half, null_mut());
                            let _ = LineTo(dc, cx + half + 1, cy + half + 1);
                            let _ = MoveToEx(dc, cx + half, cy - half, null_mut());
                            let _ = LineTo(dc, cx - half - 1, cy + half + 1);
                        }
                        _ => {}
                    }
                    let _ = SelectObject(dc, border_pen);
                    let _ = DeleteObject(gpen);
                }
                _ => {
                    let (fill_col, bd_col, txt_col) = if item.active {
                        if is_prs {
                            (
                                win32::rgb(3, 105, 161),
                                win32::rgb(3, 105, 161),
                                win32::rgb(255, 255, 255),
                            )
                        } else if is_hov {
                            (
                                win32::rgb(14, 165, 233),
                                win32::rgb(2, 132, 199),
                                win32::rgb(255, 255, 255),
                            )
                        } else {
                            (
                                win32::rgb(2, 132, 199),
                                win32::rgb(3, 105, 161),
                                win32::rgb(255, 255, 255),
                            )
                        }
                    } else if item.id == TitleBtn::Settings && (is_hov || is_prs) {
                        (
                            if is_prs {
                                win32::rgb(186, 230, 253)
                            } else {
                                win32::rgb(224, 242, 254)
                            },
                            win32::rgb(56, 189, 248),
                            win32::rgb(3, 105, 161),
                        )
                    } else if is_prs {
                        (
                            win32::rgb(203, 213, 225),
                            win32::rgb(148, 163, 184),
                            win32::rgb(15, 23, 42),
                        )
                    } else if is_hov {
                        (
                            win32::rgb(226, 232, 240),
                            win32::rgb(148, 163, 184),
                            win32::rgb(15, 23, 42),
                        )
                    } else {
                        (
                            win32::rgb(255, 255, 255),
                            win32::rgb(203, 213, 225),
                            win32::rgb(30, 41, 59),
                        )
                    };

                    let br = win32::create_solid_brush(fill_col);
                    let pen = CreatePen(PS_SOLID, 1, bd_col);
                    let ob = SelectObject(dc, br);
                    let _ = SelectObject(dc, pen);
                    let r = s(6);
                    let _ = RoundRect(
                        dc,
                        item.rect.left,
                        item.rect.top,
                        item.rect.right,
                        item.rect.bottom,
                        r,
                        r,
                    );
                    let _ = SelectObject(dc, ob);
                    let _ = SelectObject(dc, border_pen);
                    let _ = DeleteObject(pen);
                    win32::delete_gdi_object(br);

                    win32::set_dc_colors(dc, txt_col, fill_col, true);
                    let use_gear_font = item.label == "⚙" && f_gear != 0;
                    if use_gear_font {
                        let _ = SelectObject(dc, f_gear);
                    }
                    let wl = win32::to_wide(&item.label);
                    let mut lrc = item.rect;
                    let _ = DrawTextW(
                        dc,
                        wl.as_ptr(),
                        (wl.len().saturating_sub(1)) as i32,
                        &mut lrc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
                    );
                    if use_gear_font {
                        let _ = SelectObject(dc, f_pill);
                    }
                }
            }
        }

        let _ = SelectObject(dc, old_f);
        let _ = SelectObject(dc, old_p);
        let _ = DeleteObject(border_pen);
        win32::delete_gdi_object(f_title);
        win32::delete_gdi_object(f_pill);
        win32::delete_gdi_object(f_gear);
    }
}

/// Paint ONLY the v2 custom title bar strip (`ForwardLight` or `ReverseIndigo`) onto `hwnd`.
#[allow(dead_code)]
pub fn paint_bar_only_v2(
    hwnd: isize,
    title: &str,
    layout: &TitleBarLayoutV2,
    hovered: Option<TitleBarAction>,
    pressed: Option<TitleBarAction>,
    window_active: bool,
) -> bool {
    if layout.height <= 0 {
        return false;
    }
    unsafe {
        let mut ps: PaintStruct = zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc == 0 {
            return false;
        }
        let client = win32::get_client_rect(hwnd);
        let cw = (client.right - client.left).max(1);
        let ch = (client.bottom - client.top).max(1);
        let h = layout.height;

        let mem_dc = CreateCompatibleDC(hdc);
        let bmp = if mem_dc != 0 {
            CreateCompatibleBitmap(hdc, cw, h)
        } else {
            0
        };
        if mem_dc != 0 && bmp != 0 {
            let old = SelectObject(mem_dc, bmp);
            paint_into_dc_v2(hwnd, mem_dc, cw, title, layout, hovered, pressed, window_active);
            let _ = BitBlt(hdc, 0, 0, cw, h, mem_dc, 0, 0, SRCCOPY);
            let _ = SelectObject(mem_dc, old);
            let _ = DeleteObject(bmp);
            let _ = DeleteDC(mem_dc);
        } else {
            if mem_dc != 0 {
                let _ = DeleteDC(mem_dc);
            }
            paint_into_dc_v2(hwnd, hdc, cw, title, layout, hovered, pressed, window_active);
        }
        let exposed_below = ch > h && ps.rc_paint.bottom > h;
        if exposed_below {
            let black = win32::create_solid_brush(win32::rgb(0, 0, 0));
            let below = RECT {
                left: 0,
                top: h,
                right: cw,
                bottom: ch,
            };
            let _ = FillRect(hdc, &below, black);
            win32::delete_gdi_object(black);
        }
        let _ = EndPaint(hwnd, &ps);
        exposed_below
    }
}

/// Draw [`TitleBarLayoutV2`] (supporting multi-device quick-switch pills and Reverse Indigo theme).
#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub fn paint_into_dc_v2(
    hwnd: isize,
    dc: isize,
    cw: i32,
    title: &str,
    layout: &TitleBarLayoutV2,
    hovered: Option<TitleBarAction>,
    pressed: Option<TitleBarAction>,
    window_active: bool,
) {
    if layout.height <= 0 || cw <= 0 {
        return;
    }
    let dpi = win32::window_dpi(hwnd).max(96);
    let s = |v: i32| scale_px(v, dpi);
    let h = layout.height;
    let zoomed = win32::is_window_maximized(hwnd);

    let (bg_color, border_color, fg_title, div_color) = match layout.theme {
        TitleBarTheme::ForwardLight => (
            if window_active {
                win32::rgb(248, 250, 252)
            } else {
                win32::rgb(241, 245, 249)
            },
            win32::rgb(226, 232, 240),
            if window_active {
                win32::rgb(15, 23, 42)
            } else {
                win32::rgb(100, 116, 139)
            },
            win32::rgb(203, 213, 225),
        ),
        TitleBarTheme::ReverseIndigo => (
            if window_active {
                win32::rgb(238, 242, 255)
            } else {
                win32::rgb(224, 231, 255)
            },
            win32::rgb(199, 210, 254),
            if window_active {
                win32::rgb(49, 46, 129)
            } else {
                win32::rgb(79, 70, 229)
            },
            win32::rgb(165, 180, 252),
        ),
    };

    unsafe {
        let bg_br = win32::create_solid_brush(bg_color);
        let full = RECT { left: 0, top: 0, right: cw, bottom: h };
        let _ = FillRect(dc, &full, bg_br);
        win32::delete_gdi_object(bg_br);

        let border_pen = CreatePen(PS_SOLID, 1, border_color);
        let old_p = SelectObject(dc, border_pen);
        let _ = MoveToEx(dc, 0, h - 1, null_mut());
        let _ = LineTo(dc, cw, h - 1);

        let icon_sz = s(16);
        let icon = win32::load_app_icon(false);
        if icon != 0 {
            let _ = DrawIconEx(
                dc,
                s(10),
                (h - icon_sz) / 2,
                icon,
                icon_sz,
                icon_sz,
                0,
                0,
                DI_NORMAL,
            );
        }

        let f_title = win32::create_font("Microsoft YaHei UI", s(12), 600);
        let f_pill = win32::create_font("Microsoft YaHei UI", s(12), 600);
        let old_f = SelectObject(dc, f_title);
        if layout.title_rect.right > layout.title_rect.left + s(16) {
            win32::set_dc_colors(dc, fg_title, bg_color, true);
            let wt = win32::to_wide(title);
            let mut trc = layout.title_rect;
            let _ = DrawTextW(
                dc,
                wt.as_ptr(),
                (wt.len().saturating_sub(1)) as i32,
                &mut trc,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
            );
        }

        if layout.divider_x > s(40) {
            let div_pen = CreatePen(PS_SOLID, 1, div_color);
            let _ = SelectObject(dc, div_pen);
            let _ = MoveToEx(dc, layout.divider_x, s(8), null_mut());
            let _ = LineTo(dc, layout.divider_x, h - s(8));
            let _ = SelectObject(dc, border_pen);
            let _ = DeleteObject(div_pen);
        }

        let _ = SelectObject(dc, f_pill);
        let stroke = (dpi / 96).max(1);
        for item in &layout.items {
            let is_hov = hovered == Some(item.action);
            let is_prs = pressed == Some(item.action);
            match item.action {
                TitleBarAction::Minimize | TitleBarAction::Maximize | TitleBarAction::Close => {
                    let is_close = item.action == TitleBarAction::Close;
                    let fill = if is_close && (is_hov || is_prs) {
                        Some(if is_prs {
                            win32::rgb(178, 34, 24)
                        } else {
                            win32::rgb(196, 43, 28)
                        })
                    } else if is_prs {
                        Some(win32::rgb(203, 213, 225))
                    } else if is_hov {
                        Some(win32::rgb(226, 232, 240))
                    } else {
                        None
                    };
                    if let Some(c) = fill {
                        let br = win32::create_solid_brush(c);
                        let _ = FillRect(dc, &item.rect, br);
                        win32::delete_gdi_object(br);
                    }
                    let glyph_col = if is_close && (is_hov || is_prs) {
                        win32::rgb(255, 255, 255)
                    } else if window_active {
                        win32::rgb(30, 41, 59)
                    } else {
                        win32::rgb(100, 116, 139)
                    };
                    let gpen = CreatePen(PS_SOLID, stroke, glyph_col);
                    let _ = SelectObject(dc, gpen);
                    let cx = (item.rect.left + item.rect.right) / 2;
                    let cy = (item.rect.top + item.rect.bottom) / 2;
                    let half = s(5);
                    match item.action {
                        TitleBarAction::Minimize => {
                            let _ = MoveToEx(dc, cx - half, cy, null_mut());
                            let _ = LineTo(dc, cx + half + 1, cy);
                        }
                        TitleBarAction::Maximize => {
                            let ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
                            if zoomed {
                                let off = s(2);
                                let sz = s(8);
                                let _ = Rectangle(
                                    dc,
                                    cx - half,
                                    cy - half + off,
                                    cx - half + sz,
                                    cy - half + off + sz,
                                );
                                let _ = MoveToEx(dc, cx - half + off, cy - half, null_mut());
                                let _ = LineTo(dc, cx - half + off + sz - 1, cy - half);
                                let _ =
                                    LineTo(dc, cx - half + off + sz - 1, cy - half + sz - 1);
                            } else {
                                let _ = Rectangle(
                                    dc,
                                    cx - half,
                                    cy - half,
                                    cx + half + 1,
                                    cy + half + 1,
                                );
                            }
                            let _ = SelectObject(dc, ob);
                        }
                        TitleBarAction::Close => {
                            let _ = MoveToEx(dc, cx - half, cy - half, null_mut());
                            let _ = LineTo(dc, cx + half + 1, cy + half + 1);
                            let _ = MoveToEx(dc, cx + half, cy - half, null_mut());
                            let _ = LineTo(dc, cx - half - 1, cy + half + 1);
                        }
                        _ => {}
                    }
                    let _ = SelectObject(dc, border_pen);
                    let _ = DeleteObject(gpen);
                }
                _ => {
                    let (fill_col, bd_col, txt_col) = match item.style {
                        PillStyle::DangerRed => {
                            if is_prs {
                                (
                                    win32::rgb(185, 28, 28),
                                    win32::rgb(153, 27, 27),
                                    win32::rgb(255, 255, 255),
                                )
                            } else if is_hov {
                                (
                                    win32::rgb(239, 68, 68),
                                    win32::rgb(220, 38, 38),
                                    win32::rgb(255, 255, 255),
                                )
                            } else {
                                (
                                    win32::rgb(220, 38, 38),
                                    win32::rgb(185, 28, 28),
                                    win32::rgb(255, 255, 255),
                                )
                            }
                        }
                        PillStyle::SecureAmber => {
                            if is_prs {
                                (
                                    win32::rgb(180, 83, 9),
                                    win32::rgb(146, 64, 14),
                                    win32::rgb(255, 255, 255),
                                )
                            } else if is_hov {
                                (
                                    win32::rgb(245, 158, 11),
                                    win32::rgb(217, 119, 6),
                                    win32::rgb(255, 255, 255),
                                )
                            } else {
                                (
                                    win32::rgb(217, 119, 6),
                                    win32::rgb(180, 83, 9),
                                    win32::rgb(255, 255, 255),
                                )
                            }
                        }
                        PillStyle::ActiveBlue => {
                            if is_prs {
                                (
                                    win32::rgb(3, 105, 161),
                                    win32::rgb(3, 105, 161),
                                    win32::rgb(255, 255, 255),
                                )
                            } else if is_hov {
                                (
                                    win32::rgb(14, 165, 233),
                                    win32::rgb(2, 132, 199),
                                    win32::rgb(255, 255, 255),
                                )
                            } else {
                                (
                                    win32::rgb(2, 132, 199),
                                    win32::rgb(3, 105, 161),
                                    win32::rgb(255, 255, 255),
                                )
                            }
                        }
                        PillStyle::OverflowChip => {
                            if is_prs {
                                (
                                    win32::rgb(203, 213, 225),
                                    win32::rgb(148, 163, 184),
                                    win32::rgb(15, 23, 42),
                                )
                            } else if is_hov {
                                (
                                    win32::rgb(224, 242, 254),
                                    win32::rgb(56, 189, 248),
                                    win32::rgb(3, 105, 161),
                                )
                            } else {
                                (
                                    win32::rgb(241, 245, 249),
                                    win32::rgb(148, 163, 184),
                                    win32::rgb(30, 41, 59),
                                )
                            }
                        }
                        PillStyle::Normal | PillStyle::Caption => {
                            if item.action == TitleBarAction::Settings && (is_hov || is_prs) {
                                (
                                    if is_prs {
                                        win32::rgb(186, 230, 253)
                                    } else {
                                        win32::rgb(224, 242, 254)
                                    },
                                    win32::rgb(56, 189, 248),
                                    win32::rgb(3, 105, 161),
                                )
                            } else if is_prs {
                                (
                                    win32::rgb(203, 213, 225),
                                    win32::rgb(148, 163, 184),
                                    win32::rgb(15, 23, 42),
                                )
                            } else if is_hov {
                                (
                                    win32::rgb(226, 232, 240),
                                    win32::rgb(148, 163, 184),
                                    win32::rgb(15, 23, 42),
                                )
                            } else {
                                (
                                    win32::rgb(255, 255, 255),
                                    win32::rgb(203, 213, 225),
                                    win32::rgb(30, 41, 59),
                                )
                            }
                        }
                    };

                    let br = win32::create_solid_brush(fill_col);
                    let pen = CreatePen(PS_SOLID, 1, bd_col);
                    let ob = SelectObject(dc, br);
                    let _ = SelectObject(dc, pen);
                    let r = s(6);
                    let _ = RoundRect(
                        dc,
                        item.rect.left,
                        item.rect.top,
                        item.rect.right,
                        item.rect.bottom,
                        r,
                        r,
                    );
                    let _ = SelectObject(dc, ob);
                    let _ = SelectObject(dc, border_pen);
                    let _ = DeleteObject(pen);
                    win32::delete_gdi_object(br);

                    win32::set_dc_colors(dc, txt_col, fill_col, true);
                    let wl = win32::to_wide(&item.label);
                    let mut lrc = item.rect;
                    let _ = DrawTextW(
                        dc,
                        wl.as_ptr(),
                        (wl.len().saturating_sub(1)) as i32,
                        &mut lrc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
                    );
                }
            }
        }

        let _ = SelectObject(dc, old_f);
        let _ = SelectObject(dc, old_p);
        let _ = DeleteObject(border_pen);
        win32::delete_gdi_object(f_title);
        win32::delete_gdi_object(f_pill);
    }
}

/// Show the quick Quality selection popup menu anchored cleanly below the Quality title-bar pill.
pub fn show_quality_popup(hwnd: isize, btn_rect: RECT) {
    let mut pt = POINT {
        x: btn_rect.left,
        y: btn_rect.bottom + 2,
    };
    unsafe {
        let _ = ClientToScreen(hwnd, &mut pt);
    }
    let cur = RemoteQuality::from_wire(viewer::current_quality());
    let zh = is_zh();
    let items: [(usize, Option<&str>); 3] = [
        (
            1,
            Some(if cur == RemoteQuality::Original {
                if zh { "✓ 原画质 (原生 4K)" } else { "✓ Original (Native 4K)" }
            } else if zh {
                "   原画质 (原生 4K)"
            } else {
                "   Original (Native 4K)"
            }),
        ),
        (
            2,
            Some(if cur == RemoteQuality::Qhd2k {
                if zh { "✓ 2K 高清 (2560×1440)" } else { "✓ 2K QHD (2560x1440)" }
            } else if zh {
                "   2K 高清 (2560×1440)"
            } else {
                "   2K QHD (2560x1440)"
            }),
        ),
        (
            3,
            Some(if cur == RemoteQuality::Fhd1k {
                if zh { "✓ 1K 极速 (1920×1080)" } else { "✓ 1K FHD (1920x1080)" }
            } else if zh {
                "   1K 极速 (1920×1080)"
            } else {
                "   1K FHD (1920x1080)"
            }),
        ),
    ];
    let cmd = win32::show_popup_menu_at(hwnd, pt.x, pt.y, &items);
    let q = match cmd {
        1 => Some(RemoteQuality::Original),
        2 => Some(RemoteQuality::Qhd2k),
        3 => Some(RemoteQuality::Fhd1k),
        _ => None,
    };
    if let Some(q) = q {
        apply_quality_selection(q);
    }
}

/// Show the multi-device LAN/WAN laptop switcher popup anchored cleanly below the Device pill.
pub fn show_device_popup(hwnd: isize, btn_rect: RECT) {
    let mut pt = POINT {
        x: btn_rect.left,
        y: btn_rect.bottom + 2,
    };
    unsafe {
        let _ = ClientToScreen(hwnd, &mut pt);
    }
    let devices = server::connected_devices();
    let zh = is_zh();
    if devices.is_empty() {
        let empty_label = if zh {
            "（当前暂无已连接笔记本）"
        } else {
            "(No laptops connected)"
        };
        let items: [(usize, Option<&str>); 1] = [(0, Some(empty_label))];
        let _ = win32::show_popup_menu_at(hwnd, pt.x, pt.y, &items);
        return;
    }
    let labels: Vec<String> = devices
        .iter()
        .map(|d| {
            let check = if d.active { "✓ " } else { "   " };
            let icon = if d.is_wan { "🌐" } else { "💻" };
            let tag = if d.is_wan {
                if zh { "公网" } else { "WAN" }
            } else if zh {
                "局域网"
            } else {
                "LAN"
            };
            format!("{check}{icon} {} ({tag})", d.name)
        })
        .collect();
    let mut menu_items: Vec<(usize, Option<&str>)> = labels
        .iter()
        .enumerate()
        .map(|(i, label)| (i + 1, Some(label.as_str())))
        .collect();
    let wake_cmd = if server::can_wake_lan_device() {
        let id = devices.len() + 1;
        menu_items.push((0, None));
        menu_items.push((
            id,
            Some(if zh {
                "⚡ 唤醒家里笔记本 (WoL)"
            } else {
                "⚡ Wake Home Laptop (WoL)"
            }),
        ));
        Some(id)
    } else {
        None
    };
    let cmd = win32::show_popup_menu_at(hwnd, pt.x, pt.y, &menu_items);
    if cmd >= 1 && cmd <= devices.len() {
        let _ = server::select_active_device(&devices[cmd - 1].id);
    } else if Some(cmd) == wake_cmd {
        let _ = server::trigger_lan_wol_only();
    }
}

/// Rich multi-device switcher popup displaying RTT, hotkey slot (`Ctrl+Alt+1..9`), blank state,
/// and per-device offline LAN Wake-on-LAN entries (`offline_wake_targets: &[(id, display_name)]`).
#[allow(dead_code)]
pub fn show_device_popup_v2(
    hwnd: isize,
    btn_rect: RECT,
    devices: &[QuickDeviceChip],
    offline_wake_targets: &[(String, String)],
) -> Option<DevicePopupSelection> {
    let mut pt = POINT {
        x: btn_rect.left,
        y: btn_rect.bottom + 2,
    };
    unsafe {
        let _ = ClientToScreen(hwnd, &mut pt);
    }
    let zh = is_zh();
    if devices.is_empty() && offline_wake_targets.is_empty() {
        let empty_label = if zh {
            "（当前暂无已连接笔记本）"
        } else {
            "(No laptops connected)"
        };
        let items: [(usize, Option<&str>); 1] = [(0, Some(empty_label))];
        let _ = win32::show_popup_menu_at(hwnd, pt.x, pt.y, &items);
        return None;
    }

    let mut labels: Vec<String> = Vec::with_capacity(devices.len() + offline_wake_targets.len());
    for d in devices {
        let check = if d.active { "✓ " } else { "   " };
        let icon = if d.blanked {
            "🌙"
        } else if d.is_wan {
            "🌐"
        } else {
            "💻"
        };
        let net = if d.is_wan {
            if zh { "公网" } else { "WAN" }
        } else if zh {
            "局域网"
        } else {
            "LAN"
        };
        let mut s = format!("{check}{icon} {} · {net}", d.display_name);
        if let Some(rtt) = d.rtt_ms {
            s.push_str(&format!(" · {rtt}ms"));
        }
        if (1..=9).contains(&d.hotkey_slot) {
            s.push_str(&format!("  [Ctrl+Alt+{}]", d.hotkey_slot));
        }
        labels.push(s);
    }

    let online_count = devices.len();
    for (_id, name) in offline_wake_targets {
        labels.push(if zh {
            format!("⚡ 唤醒 {name} (WoL)")
        } else {
            format!("⚡ Wake {name} (WoL)")
        });
    }

    let mut menu_items: Vec<(usize, Option<&str>)> =
        Vec::with_capacity(labels.len() + usize::from(!offline_wake_targets.is_empty()));
    for (i, label) in labels.iter().take(online_count).enumerate() {
        menu_items.push((i + 1, Some(label.as_str())));
    }
    if !offline_wake_targets.is_empty() {
        if online_count > 0 {
            menu_items.push((0, None));
        }
        for (j, label) in labels.iter().skip(online_count).enumerate() {
            menu_items.push((online_count + j + 1, Some(label.as_str())));
        }
    }

    let cmd = win32::show_popup_menu_at(hwnd, pt.x, pt.y, &menu_items);
    if cmd >= 1 && cmd <= online_count {
        Some(DevicePopupSelection::Select(devices[cmd - 1].id.clone()))
    } else if cmd > online_count && cmd <= online_count + offline_wake_targets.len() {
        Some(DevicePopupSelection::Wake(
            offline_wake_targets[cmd - online_count - 1].0.clone(),
        ))
    } else {
        None
    }
}

fn apply_quality_selection(q: RemoteQuality) {
    viewer::set_quality(q.to_wire());
    let mut cfg = AppSettings::load();
    cfg.remote_quality = q;
    let _ = cfg.save();
    gui::notify_settings_changed();
}

// ======================= Owned "系统设置 / System Settings" Page =======================

const ID_RAD_Q_ORIG: u16 = 6101;
const ID_RAD_Q_2K: u16 = 6102;
const ID_RAD_Q_1K: u16 = 6103;
const ID_CHK_PRIVACY_BLANK: u16 = 6110;
const ID_CHK_CLIPBOARD_SYNC: u16 = 6111;
const ID_CHK_AUDIO_SYNC: u16 = 6112;
const ID_BTN_ACT_WAKE: u16 = 6120;
const ID_BTN_ACT_SNIP: u16 = 6121;
const ID_BTN_ACT_FS: u16 = 6122;
const ID_CHK_TB_QUALITY: u16 = 6130;
const ID_CHK_TB_BLANK: u16 = 6131;
const ID_CHK_TB_WAKE: u16 = 6132;
const ID_CHK_TB_SNIP: u16 = 6133;
const ID_CHK_TB_FS: u16 = 6134;
const ID_CHK_TB_AUDIO: u16 = 6135;
const ID_COMBO_SET_LANG: u16 = 6140;
const ID_BTN_OPEN_MAIN: u16 = 6150;
const ID_BTN_CLOSE_SET: u16 = 6151;

struct SettingsDlgState {
    hwnd: isize,
    owner: isize,
    bg_brush: isize,
    fonts: Vec<isize>,
    rad_orig: isize,
    rad_2k: isize,
    rad_1k: isize,
    chk_blank: isize,
    chk_clip: isize,
    chk_audio: isize,
    chk_tb_q: isize,
    chk_tb_a: isize,
    chk_tb_b: isize,
    chk_tb_w: isize,
    chk_tb_s: isize,
    chk_tb_f: isize,
    combo_lang: isize,
    grp_q: isize,
    grp_feat: isize,
    grp_tb: isize,
    grp_sys: isize,
    btn_wake: isize,
    btn_snip: isize,
    btn_fs: isize,
    lbl_lang: isize,
    btn_main: isize,
    btn_done: isize,
}

thread_local! {
    static SETTINGS_DLG: RefCell<Option<SettingsDlgState>> = const { RefCell::new(None) };
}

pub fn close_settings_if_open() {
    let hwnd = SETTINGS_DLG.with(|c| c.borrow().as_ref().map(|s| s.hwnd).unwrap_or(0));
    if hwnd != 0 {
        win32::destroy_window(hwnd);
    }
}

pub fn sync_settings_blank_state(blanked: bool) {
    SETTINGS_DLG.with(|c| {
        if let Some(ref st) = *c.borrow() {
            win32::set_checked(st.chk_blank, blanked);
        }
    });
}

pub fn sync_settings_audio_state(enabled: bool) {
    SETTINGS_DLG.with(|c| {
        if let Some(ref st) = *c.borrow() {
            win32::set_checked(st.chk_audio, enabled);
        }
    });
}

fn apply_settings_lang(st: &SettingsDlgState) {
    win32::set_window_text(st.hwnd, tr("System Settings — RustKVM", "系统设置 — RustKVM"));
    win32::set_window_text(st.grp_q, tr("1. Display Quality", "1. 远程画面画质"));
    win32::set_window_text(st.rad_orig, tr("Original (Native 4K)", "原画质 (原生 4K)"));
    win32::set_window_text(st.rad_2k, tr("2K QHD (2560x1440)", "2K 高清 (2560×1440)"));
    win32::set_window_text(st.rad_1k, tr("1K FHD (1920x1080)", "1K 极速 (1920×1080)"));

    win32::set_window_text(st.grp_feat, tr("2. Remote && Privacy Features", "2. 远程与隐私功能"));
    win32::set_window_text(
        st.chk_blank,
        tr(
            "Blank Laptop Screen (Keep Desktop Control · Ctrl+Alt+B)",
            "息屏笔记本（笔记本黑屏，台式机端继续正常操作 · Ctrl+Alt+B）",
        ),
    );
    win32::set_window_text(
        st.chk_clip,
        tr(
            "Clipboard Sync && Drag-Drop Files to Laptop Desktop",
            "剪贴板同步（文字/图片/文件）与拖拽文件直拷笔记本桌面",
        ),
    );
    win32::set_window_text(
        st.chk_audio,
        tr(
            "Laptop System Audio Sync to Desktop (WASAPI Loopback)",
            "同步笔记本系统声音到台式机播放（WASAPI 低延迟回采）",
        ),
    );
    win32::set_window_text(st.btn_wake, tr("⚡ Wake Laptop", "⚡ 远程唤醒"));
    win32::set_window_text(st.btn_snip, tr("✂ Laptop Snip", "✂ 笔记本截图"));
    win32::set_window_text(st.btn_fs, tr("⛶ Fullscreen (F11)", "⛶ 全屏 (F11)"));

    win32::set_window_text(
        st.grp_tb,
        tr(
            "3. Title Bar Quick Buttons (shown before Minimize)",
            "3. 标题栏快捷按钮（显示在最小化按钮前）",
        ),
    );
    win32::set_window_text(st.chk_tb_q, tr("Quality Switcher", "画质切换"));
    win32::set_window_text(st.chk_tb_a, tr("Audio Toggle", "声音开关"));
    win32::set_window_text(st.chk_tb_b, tr("Blank Laptop", "息屏笔记本"));
    win32::set_window_text(st.chk_tb_w, tr("Wake Laptop", "远程唤醒"));
    win32::set_window_text(st.chk_tb_s, tr("Laptop Snip", "笔记本截图"));
    win32::set_window_text(st.chk_tb_f, tr("Fullscreen", "全屏按钮"));

    win32::set_window_text(st.grp_sys, tr("4. Interface && Control Panel", "4. 界面语言与主控台"));
    win32::set_window_text(st.lbl_lang, tr("Language:", "界面语言："));
    win32::set_window_text(st.btn_main, tr("Open Main Panel...", "打开高级主控台..."));
    win32::set_window_text(st.btn_done, tr("Done", "完成"));
}

unsafe extern "system" fn settings_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    match msg {
        win32::WM_CTLCOLORSTATIC | win32::WM_CTLCOLORBTN => {
            let hdc = wparam as isize;
            win32::set_dc_colors(hdc, win32::rgb(30, 41, 59), win32::rgb(245, 247, 250), true);
            SETTINGS_DLG.with(|c| {
                c.borrow()
                    .as_ref()
                    .map(|s| s.bg_brush)
                    .unwrap_or_else(|| win32::default_wnd_proc(hwnd, msg, wparam, lparam))
            })
        }
        win32::WM_COMMAND => {
            let id = (wparam & 0xFFFF) as u16;
            let notif = ((wparam >> 16) & 0xFFFF) as u16;
            if id == ID_COMBO_SET_LANG && notif == win32::CBN_SELCHANGE {
                let lang = SETTINGS_DLG.with(|c| {
                    c.borrow()
                        .as_ref()
                        .map(|st| {
                            if win32::combo_get_sel(st.combo_lang) == 1 {
                                Lang::Zh
                            } else {
                                Lang::En
                            }
                        })
                        .unwrap_or(Lang::En)
                });
                i18n::set_lang(lang);
                let mut cfg = AppSettings::load();
                cfg.lang = lang;
                let _ = cfg.save();
                SETTINGS_DLG.with(|c| {
                    if let Some(ref st) = *c.borrow() {
                        apply_settings_lang(st);
                        win32::invalidate_window(st.hwnd);
                    }
                });
                viewer::refresh_titlebar();
                gui::notify_settings_changed();
                return 0;
            }
            if notif == win32::BN_CLICKED {
                match id {
                    ID_RAD_Q_ORIG => apply_quality_selection(RemoteQuality::Original),
                    ID_RAD_Q_2K => apply_quality_selection(RemoteQuality::Qhd2k),
                    ID_RAD_Q_1K => apply_quality_selection(RemoteQuality::Fhd1k),
                    ID_CHK_PRIVACY_BLANK => {
                        let want = SETTINGS_DLG.with(|c| {
                            c.borrow()
                                .as_ref()
                                .map(|st| win32::is_checked(st.chk_blank))
                                .unwrap_or(false)
                        });
                        if !server::set_laptop_blanked(want) {
                            SETTINGS_DLG.with(|c| {
                                if let Some(ref st) = *c.borrow() {
                                    win32::set_checked(st.chk_blank, !want);
                                }
                            });
                        }
                    }
                    ID_CHK_CLIPBOARD_SYNC => {
                        let want = SETTINGS_DLG.with(|c| {
                            c.borrow()
                                .as_ref()
                                .map(|st| win32::is_checked(st.chk_clip))
                                .unwrap_or(true)
                        });
                        server::set_clipboard_sync_runtime(want);
                        let mut cfg = AppSettings::load();
                        cfg.clipboard_sync = want;
                        let _ = cfg.save();
                        gui::notify_settings_changed();
                    }
                    ID_CHK_AUDIO_SYNC => {
                        let want = SETTINGS_DLG.with(|c| {
                            c.borrow()
                                .as_ref()
                                .map(|st| win32::is_checked(st.chk_audio))
                                .unwrap_or(true)
                        });
                        viewer::set_audio_enabled(want);
                    }
                    ID_BTN_ACT_WAKE => {
                        server::trigger_wake_from_viewer();
                        viewer::notify_wake_initiated();
                        win32::destroy_window(hwnd);
                    }
                    ID_BTN_ACT_SNIP => {
                        win32::destroy_window(hwnd);
                        let _ = server::trigger_laptop_snip();
                    }
                    ID_BTN_ACT_FS => {
                        win32::destroy_window(hwnd);
                        viewer::toggle_fullscreen();
                    }
                    ID_CHK_TB_QUALITY
                    | ID_CHK_TB_AUDIO
                    | ID_CHK_TB_BLANK
                    | ID_CHK_TB_WAKE
                    | ID_CHK_TB_SNIP
                    | ID_CHK_TB_FS => {
                        let prefs = SETTINGS_DLG.with(|c| {
                            c.borrow()
                                .as_ref()
                                .map(|st| ToolbarPrefs {
                                    quality: win32::is_checked(st.chk_tb_q),
                                    audio: win32::is_checked(st.chk_tb_a),
                                    blank: win32::is_checked(st.chk_tb_b),
                                    wake: win32::is_checked(st.chk_tb_w),
                                    snip: win32::is_checked(st.chk_tb_s),
                                    fullscreen: win32::is_checked(st.chk_tb_f),
                                })
                                .unwrap_or_else(current_toolbar_prefs)
                        });
                        save_toolbar_prefs(prefs);
                        viewer::refresh_titlebar();
                    }
                    ID_BTN_OPEN_MAIN => {
                        gui::show_main_window();
                    }
                    ID_BTN_CLOSE_SET => {
                        win32::destroy_window(hwnd);
                    }
                    _ => {}
                }
            }
            0
        }
        win32::WM_CLOSE => {
            win32::destroy_window(hwnd);
            0
        }
        win32::WM_DESTROY => {
            let owner = SETTINGS_DLG.with(|c| {
                let st = c.borrow_mut().take();
                if let Some(s) = st {
                    for f in s.fonts {
                        win32::delete_gdi_object(f);
                    }
                    win32::delete_gdi_object(s.bg_brush);
                    s.owner
                } else {
                    0
                }
            });
            if owner != 0 {
                win32::focus_window(owner);
            }
            0
        }
        _ => win32::default_wnd_proc(hwnd, msg, wparam, lparam),
    }
}

/// Open (or bring to front) the owned "系统设置 / System Settings" window centered over `owner_hwnd`.
/// Must be called on the Viewer UI thread.
pub fn open_settings_dialog(owner_hwnd: isize) {
    let existing = SETTINGS_DLG.with(|c| c.borrow().as_ref().map(|s| s.hwnd).unwrap_or(0));
    if existing != 0 {
        win32::bring_to_front(existing);
        return;
    }

    let bg_brush = win32::create_solid_brush(win32::rgb(245, 247, 250));
    let _ = win32::register_main_window_class(SETTINGS_CLASS, settings_wnd_proc, bg_brush);

    let dpi = win32::window_dpi(owner_hwnd).max(96);
    let s = |v: i32| scale_px(v, dpi);
    let cw = s(460);
    let ch = s(446);
    let style = win32::WS_OVERLAPPED | win32::WS_CAPTION | win32::WS_SYSMENU | win32::WS_VISIBLE;
    let mut rc = RECT { left: 0, top: 0, right: cw, bottom: ch };
    unsafe {
        let _ = AdjustWindowRectEx(&mut rc, style, 0, 0);
    }
    let ww = rc.right - rc.left;
    let wh = rc.bottom - rc.top;

    // Center neatly on top of the Viewer window (stays on the user's secondary 4K monitor!)
    let owner_rc = win32::get_window_rect(owner_hwnd);
    let ox = owner_rc.left + ((owner_rc.right - owner_rc.left) - ww) / 2;
    let oy = owner_rc.top + ((owner_rc.bottom - owner_rc.top) - wh) / 2;

    let wclass = win32::to_wide(SETTINGS_CLASS);
    let wtitle = win32::to_wide(tr("System Settings — RustKVM", "系统设置 — RustKVM"));
    let hinst = win32::current_module_handle();
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            wclass.as_ptr(),
            wtitle.as_ptr(),
            style,
            ox,
            oy,
            ww,
            wh,
            owner_hwnd,
            0,
            hinst,
            null_mut(),
        )
    };
    if hwnd == 0 {
        win32::delete_gdi_object(bg_brush);
        return;
    }

    let font_ui = win32::create_font("Microsoft YaHei UI", s(13), 400);
    let font_bold = win32::create_font("Microsoft YaHei UI", s(13), 700);

    // 1. Display Quality
    let grp_q = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_GROUPBOX, 0, s(14), s(12), s(432), s(62), 0, font_bold,
    );
    let rad_orig = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_AUTORADIOBUTTON | win32::WS_GROUP | win32::WS_TABSTOP, 0,
        s(28), s(38), s(134), s(24), ID_RAD_Q_ORIG, font_ui,
    );
    let rad_2k = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_AUTORADIOBUTTON | win32::WS_TABSTOP, 0,
        s(168), s(38), s(136), s(24), ID_RAD_Q_2K, font_ui,
    );
    let rad_1k = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_AUTORADIOBUTTON | win32::WS_TABSTOP, 0,
        s(310), s(38), s(128), s(24), ID_RAD_Q_1K, font_ui,
    );

    // 2. Remote & Privacy Features
    let grp_feat = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_GROUPBOX, 0, s(14), s(84), s(432), s(148), 0, font_bold,
    );
    let chk_blank = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_AUTOCHECKBOX | win32::WS_TABSTOP, 0,
        s(28), s(110), s(404), s(22), ID_CHK_PRIVACY_BLANK, font_ui,
    );
    let chk_clip = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_AUTOCHECKBOX | win32::WS_TABSTOP, 0,
        s(28), s(136), s(404), s(22), ID_CHK_CLIPBOARD_SYNC, font_ui,
    );
    let chk_audio = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_AUTOCHECKBOX | win32::WS_TABSTOP, 0,
        s(28), s(162), s(404), s(22), ID_CHK_AUDIO_SYNC, font_ui,
    );
    let btn_wake = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_PUSHBUTTON | win32::WS_TABSTOP, 0,
        s(28), s(192), s(126), s(28), ID_BTN_ACT_WAKE, font_ui,
    );
    let btn_snip = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_PUSHBUTTON | win32::WS_TABSTOP, 0,
        s(164), s(192), s(126), s(28), ID_BTN_ACT_SNIP, font_ui,
    );
    let btn_fs = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_PUSHBUTTON | win32::WS_TABSTOP, 0,
        s(300), s(192), s(130), s(28), ID_BTN_ACT_FS, font_ui,
    );

    // 3. Title Bar Quick Buttons customization
    let grp_tb = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_GROUPBOX, 0, s(14), s(242), s(432), s(88), 0, font_bold,
    );
    let chk_tb_q = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_AUTOCHECKBOX | win32::WS_TABSTOP, 0,
        s(28), s(268), s(130), s(22), ID_CHK_TB_QUALITY, font_ui,
    );
    let chk_tb_a = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_AUTOCHECKBOX | win32::WS_TABSTOP, 0,
        s(168), s(268), s(130), s(22), ID_CHK_TB_AUDIO, font_ui,
    );
    let chk_tb_b = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_AUTOCHECKBOX | win32::WS_TABSTOP, 0,
        s(308), s(268), s(124), s(22), ID_CHK_TB_BLANK, font_ui,
    );
    let chk_tb_w = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_AUTOCHECKBOX | win32::WS_TABSTOP, 0,
        s(28), s(296), s(130), s(22), ID_CHK_TB_WAKE, font_ui,
    );
    let chk_tb_s = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_AUTOCHECKBOX | win32::WS_TABSTOP, 0,
        s(168), s(296), s(130), s(22), ID_CHK_TB_SNIP, font_ui,
    );
    let chk_tb_f = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_AUTOCHECKBOX | win32::WS_TABSTOP, 0,
        s(308), s(296), s(124), s(22), ID_CHK_TB_FS, font_ui,
    );

    // 4. Language & Main Panel
    let grp_sys = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_GROUPBOX, 0, s(14), s(340), s(432), s(58), 0, font_bold,
    );
    let lbl_lang = win32::create_control(
        hwnd, "STATIC", "", win32::SS_LEFT | win32::SS_CENTERIMAGE, 0,
        s(28), s(364), s(82), s(24), 0, font_ui,
    );
    let combo_lang = win32::create_control(
        hwnd, "COMBOBOX", "", win32::CBS_DROPDOWNLIST | win32::WS_TABSTOP, 0,
        s(112), s(364), s(124), s(90), ID_COMBO_SET_LANG, font_ui,
    );
    win32::combo_add(combo_lang, "English");
    win32::combo_add(combo_lang, "简体中文");
    win32::combo_set_sel(combo_lang, if is_zh() { 1 } else { 0 });

    let btn_main = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_PUSHBUTTON | win32::WS_TABSTOP, 0,
        s(252), s(363), s(178), s(26), ID_BTN_OPEN_MAIN, font_ui,
    );

    let btn_done = win32::create_control(
        hwnd, "BUTTON", "", win32::BS_DEFPUSHBUTTON | win32::WS_TABSTOP, 0,
        s(350), s(408), s(96), s(28), ID_BTN_CLOSE_SET, font_bold,
    );

    // Populate current states
    let q = RemoteQuality::from_wire(viewer::current_quality());
    win32::set_checked(rad_orig, q == RemoteQuality::Original);
    win32::set_checked(rad_2k, q == RemoteQuality::Qhd2k);
    win32::set_checked(rad_1k, q == RemoteQuality::Fhd1k);
    win32::set_checked(chk_blank, server::is_laptop_blanked());
    win32::set_checked(chk_clip, AppSettings::load().clipboard_sync);
    win32::set_checked(chk_audio, viewer::is_audio_enabled());

    let prefs = current_toolbar_prefs();
    win32::set_checked(chk_tb_q, prefs.quality);
    win32::set_checked(chk_tb_a, prefs.audio);
    win32::set_checked(chk_tb_b, prefs.blank);
    win32::set_checked(chk_tb_w, prefs.wake);
    win32::set_checked(chk_tb_s, prefs.snip);
    win32::set_checked(chk_tb_f, prefs.fullscreen);

    let st = SettingsDlgState {
        hwnd,
        owner: owner_hwnd,
        bg_brush,
        fonts: vec![font_ui, font_bold],
        rad_orig,
        rad_2k,
        rad_1k,
        chk_blank,
        chk_clip,
        chk_audio,
        chk_tb_q,
        chk_tb_a,
        chk_tb_b,
        chk_tb_w,
        chk_tb_s,
        chk_tb_f,
        combo_lang,
        grp_q,
        grp_feat,
        grp_tb,
        grp_sys,
        btn_wake,
        btn_snip,
        btn_fs,
        lbl_lang,
        btn_main,
        btn_done,
    };
    apply_settings_lang(&st);
    SETTINGS_DLG.with(|c| *c.borrow_mut() = Some(st));
    win32::bring_to_front(hwnd);
}

// ---------------------------------------------------------------------------
// Auto-hide Floating Fullscreen Top Bar (`RustKvmFullscreenBar`)
// ---------------------------------------------------------------------------
// Floats cleanly over the 60/144 FPS DXGI Flip-Model SwapChain via a `WS_EX_NOACTIVATE` owned
// popup capsule at the top-center of the fullscreen monitor:
//   `[ ⤢ 退出全屏  F11 ]  [ ─ ]  [ × ]`
// - Shows for 3.5s right when entering fullscreen so the exit path is immediately discoverable.
// - Auto-hides while working; reappears whenever the mouse touches the top-center edge (`my <= 4`).
// - Never steals keyboard focus from the Viewer and auto-hides whenever Viewer loses focus.

const FS_BAR_CLASS: &str = "RustKvmFullscreenBar";
const TIMER_FS_BAR_POLL: usize = 701;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FsBarBtn {
    Device,
    ReverseReturn,
    Exit,
    Minimize,
    Close,
}

struct FsBarState {
    hwnd: isize,
    owner: isize,
    visible: bool,
    hide_after: std::time::Instant,
    hovered: Option<FsBarBtn>,
    pressed: Option<FsBarBtn>,
    tracking_leave: bool,
    device_label: String,
    reverse_mode: bool,
    reverse_host: String,
    popup_open: bool,
}

static FS_BAR_CLASS_REGISTERED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

thread_local! {
    static FS_BAR: RefCell<Option<FsBarState>> = const { RefCell::new(None) };
}

fn compute_fullscreen_bar_rect(mon: RECT, desired_w: i32, bar_h: i32, dpi: i32) -> RECT {
    let raw_mon_w = (mon.right - mon.left).max(1);
    let margin = scale_px(8, dpi);
    let max_bar_w = if raw_mon_w > margin * 2 {
        raw_mon_w - margin * 2
    } else {
        raw_mon_w
    };
    let bar_w = desired_w.min(max_bar_w).max(1);
    let left = mon.left + (raw_mon_w - bar_w) / 2;
    RECT {
        left,
        top: mon.top,
        right: (left + bar_w).min(mon.right.max(left + 1)),
        bottom: mon.top + bar_h.max(1),
    }
}

fn fs_bar_compute_layout(
    cw: i32,
    ch: i32,
    dpi: i32,
    has_device: bool,
    reverse_mode: bool,
) -> Vec<(FsBarBtn, RECT)> {
    let cw = cw.max(1);
    let ch = ch.max(1);
    let s = |v: i32| scale_px(v, dpi);
    let ctrl_w = s(38).min((cw / 4).max(1));
    let pad = s(4).min((cw / 24).max(1));
    let close_r = RECT {
        left: (cw - ctrl_w).max(0),
        top: 0,
        right: cw,
        bottom: ch,
    };
    let min_r = RECT {
        left: (close_r.left - ctrl_w).max(0),
        top: 0,
        right: close_r.left,
        bottom: ch,
    };
    let pill_top = pad.min((ch - 2).max(0));
    let pill_bot = (ch - pad).max((pill_top + 1).min(ch));
    let avail_right = (min_r.left - pad).max(pad);
    let mut out = Vec::with_capacity(4);
    let mut left_x = pad;

    if reverse_mode {
        let ret_w = if is_zh() { s(112) } else { s(96) };
        let reserve_exit = if avail_right - left_x >= ret_w + pad + s(48) {
            pad + s(48)
        } else {
            0
        };
        let ret_right = (left_x + ret_w).min(avail_right - reserve_exit).max(left_x);
        if ret_right > left_x + s(16).min((avail_right - left_x).max(0)) {
            let ret_r = RECT {
                left: left_x,
                top: pill_top,
                right: ret_right,
                bottom: pill_bot,
            };
            out.push((FsBarBtn::ReverseReturn, ret_r));
            left_x = ret_r.right + pad;
        }
    } else if has_device {
        let dev_w = s(138);
        let dev_right = (left_x + dev_w).min(avail_right - pad - s(48));
        if dev_right > left_x + s(32) {
            let dev_r = RECT {
                left: left_x,
                top: pill_top,
                right: dev_right,
                bottom: pill_bot,
            };
            out.push((FsBarBtn::Device, dev_r));
            left_x = dev_r.right + pad;
        }
    }

    if avail_right > left_x + s(24) {
        let exit_r = RECT {
            left: left_x,
            top: pill_top,
            right: avail_right,
            bottom: pill_bot,
        };
        out.push((FsBarBtn::Exit, exit_r));
    }
    if min_r.right > min_r.left {
        out.push((FsBarBtn::Minimize, min_r));
    }
    if close_r.right > close_r.left {
        out.push((FsBarBtn::Close, close_r));
    }
    out
}

fn fs_bar_current_rects(hwnd: isize) -> Vec<(FsBarBtn, RECT)> {
    let rc = win32::get_client_rect(hwnd);
    let cw = (rc.right - rc.left).max(1);
    let ch = (rc.bottom - rc.top).max(1);
    let dpi = win32::window_dpi(hwnd).max(96);
    let (has_device, reverse_mode) = FS_BAR.with(|c| {
        c.borrow()
            .as_ref()
            .map(|s| (!s.device_label.is_empty(), s.reverse_mode))
            .unwrap_or((false, false))
    });
    fs_bar_compute_layout(cw, ch, dpi, has_device, reverse_mode)
}

fn fs_bar_hit_test(hwnd: isize, mx: i32, my: i32) -> Option<FsBarBtn> {
    for (btn, r) in fs_bar_current_rects(hwnd) {
        if mx >= r.left && mx < r.right && my >= r.top && my < r.bottom {
            return Some(btn);
        }
    }
    None
}

fn paint_fs_bar(hwnd: isize) {
    let (hovered, pressed, device_label, reverse_mode) = FS_BAR.with(|c| {
        c.borrow()
            .as_ref()
            .map(|s| (s.hovered, s.pressed, s.device_label.clone(), s.reverse_mode))
            .unwrap_or((None, None, String::new(), false))
    });
    let client = win32::get_client_rect(hwnd);
    let cw = (client.right - client.left).max(1);
    let ch = (client.bottom - client.top).max(1);
    let dpi = win32::window_dpi(hwnd).max(96);
    let s = |v: i32| scale_px(v, dpi);
    let rects = fs_bar_compute_layout(cw, ch, dpi, !device_label.is_empty(), reverse_mode);

    unsafe {
        let mut ps: PaintStruct = zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc == 0 {
            return;
        }
        let mem_dc = CreateCompatibleDC(hdc);
        let bmp = if mem_dc != 0 {
            CreateCompatibleBitmap(hdc, cw, ch)
        } else {
            0
        };
        let (dc, old_bmp) = if mem_dc != 0 && bmp != 0 {
            (mem_dc, SelectObject(mem_dc, bmp))
        } else {
            (hdc, 0)
        };

        // Dark Fluent capsule background (Indigo tint in reverse-control mode)
        let bg = if reverse_mode {
            win32::rgb(30, 27, 75)
        } else {
            win32::rgb(24, 30, 42)
        };
        let bg_br = win32::create_solid_brush(bg);
        let full = RECT {
            left: 0,
            top: 0,
            right: cw,
            bottom: ch,
        };
        let _ = FillRect(dc, &full, bg_br);
        win32::delete_gdi_object(bg_br);

        let border_pen = CreatePen(
            PS_SOLID,
            1,
            if reverse_mode {
                win32::rgb(99, 102, 241)
            } else {
                win32::rgb(64, 78, 102)
            },
        );
        let old_pen = SelectObject(dc, border_pen);
        let old_br = SelectObject(dc, GetStockObject(NULL_BRUSH));
        let _ = Rectangle(dc, 0, 0, cw, ch);

        let font = win32::create_font("Microsoft YaHei UI", s(12), 600);
        let old_font = SelectObject(dc, font);
        let stroke = (dpi / 96).max(1);

        for (btn, r) in rects {
            let is_hov = hovered == Some(btn);
            let is_prs = pressed == Some(btn);
            match btn {
                FsBarBtn::Device => {
                    let pill_bg = if is_prs {
                        win32::rgb(3, 105, 161)
                    } else if is_hov {
                        win32::rgb(14, 116, 144)
                    } else {
                        win32::rgb(37, 50, 72)
                    };
                    let pill_border = if is_hov || is_prs {
                        win32::rgb(56, 189, 248)
                    } else {
                        win32::rgb(71, 85, 105)
                    };
                    let ppen = CreatePen(PS_SOLID, 1, pill_border);
                    let pbr = win32::create_solid_brush(pill_bg);
                    let _ = SelectObject(dc, ppen);
                    let _ = SelectObject(dc, pbr);
                    let rad = s(6);
                    let _ = RoundRect(dc, r.left, r.top, r.right, r.bottom, rad, rad);
                    let _ = SelectObject(dc, border_pen);
                    let _ = SelectObject(dc, GetStockObject(NULL_BRUSH));
                    let _ = DeleteObject(ppen);
                    win32::delete_gdi_object(pbr);

                    win32::set_dc_colors(dc, win32::rgb(248, 250, 252), pill_bg, true);
                    let wt = win32::to_wide(&device_label);
                    let mut trc = r;
                    let _ = DrawTextW(
                        dc,
                        wt.as_ptr(),
                        (wt.len().saturating_sub(1)) as i32,
                        &mut trc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
                    );
                }
                FsBarBtn::ReverseReturn => {
                    let pill_bg = if is_prs {
                        win32::rgb(153, 27, 27)
                    } else if is_hov {
                        win32::rgb(239, 68, 68)
                    } else {
                        win32::rgb(220, 38, 38)
                    };
                    let pill_border = win32::rgb(252, 165, 165);
                    let ppen = CreatePen(PS_SOLID, 1, pill_border);
                    let pbr = win32::create_solid_brush(pill_bg);
                    let _ = SelectObject(dc, ppen);
                    let _ = SelectObject(dc, pbr);
                    let rad = s(6);
                    let _ = RoundRect(dc, r.left, r.top, r.right, r.bottom, rad, rad);
                    let _ = SelectObject(dc, border_pen);
                    let _ = SelectObject(dc, GetStockObject(NULL_BRUSH));
                    let _ = DeleteObject(ppen);
                    win32::delete_gdi_object(pbr);

                    win32::set_dc_colors(dc, win32::rgb(255, 255, 255), pill_bg, true);
                    let label = if is_zh() { "⏏ 归还控制权" } else { "⏏ Return" };
                    let wt = win32::to_wide(label);
                    let mut trc = r;
                    let _ = DrawTextW(
                        dc,
                        wt.as_ptr(),
                        (wt.len().saturating_sub(1)) as i32,
                        &mut trc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                    );
                }
                FsBarBtn::Exit => {
                    let pill_bg = if is_prs {
                        win32::rgb(29, 78, 216)
                    } else if is_hov {
                        win32::rgb(37, 99, 235)
                    } else {
                        win32::rgb(42, 54, 76)
                    };
                    let pill_border = if is_hov || is_prs {
                        win32::rgb(96, 165, 250)
                    } else {
                        win32::rgb(74, 92, 122)
                    };
                    let ppen = CreatePen(PS_SOLID, 1, pill_border);
                    let pbr = win32::create_solid_brush(pill_bg);
                    let _ = SelectObject(dc, ppen);
                    let _ = SelectObject(dc, pbr);
                    let rad = s(6);
                    let _ = RoundRect(dc, r.left, r.top, r.right, r.bottom, rad, rad);
                    let _ = SelectObject(dc, border_pen);
                    let _ = SelectObject(dc, GetStockObject(NULL_BRUSH));
                    let _ = DeleteObject(ppen);
                    win32::delete_gdi_object(pbr);

                    win32::set_dc_colors(dc, win32::rgb(248, 250, 252), pill_bg, true);
                    let label = if is_zh() {
                        "⤢ 退出全屏 (F11)"
                    } else {
                        "⤢ Exit Fullscreen (F11)"
                    };
                    let wt = win32::to_wide(label);
                    let mut trc = r;
                    let _ = DrawTextW(
                        dc,
                        wt.as_ptr(),
                        (wt.len().saturating_sub(1)) as i32,
                        &mut trc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                    );
                }
                FsBarBtn::Minimize | FsBarBtn::Close => {
                    let is_close = btn == FsBarBtn::Close;
                    let fill = if is_close && (is_hov || is_prs) {
                        Some(if is_prs {
                            win32::rgb(178, 34, 24)
                        } else {
                            win32::rgb(196, 43, 28)
                        })
                    } else if is_prs {
                        Some(win32::rgb(51, 65, 85))
                    } else if is_hov {
                        Some(win32::rgb(45, 55, 72))
                    } else {
                        None
                    };
                    if let Some(c) = fill {
                        let br = win32::create_solid_brush(c);
                        let _ = FillRect(dc, &r, br);
                        win32::delete_gdi_object(br);
                    }
                    let gpen = CreatePen(PS_SOLID, stroke, win32::rgb(226, 232, 240));
                    let _ = SelectObject(dc, gpen);
                    let cx = (r.left + r.right) / 2;
                    let cy = (r.top + r.bottom) / 2;
                    let half = s(5);
                    if is_close {
                        let _ = MoveToEx(dc, cx - half, cy - half, null_mut());
                        let _ = LineTo(dc, cx + half + 1, cy + half + 1);
                        let _ = MoveToEx(dc, cx + half, cy - half, null_mut());
                        let _ = LineTo(dc, cx - half - 1, cy + half + 1);
                    } else {
                        let _ = MoveToEx(dc, cx - half, cy, null_mut());
                        let _ = LineTo(dc, cx + half + 1, cy);
                    }
                    let _ = SelectObject(dc, border_pen);
                    let _ = DeleteObject(gpen);
                }
            }
        }

        let _ = SelectObject(dc, old_font);
        let _ = SelectObject(dc, old_br);
        let _ = SelectObject(dc, old_pen);
        win32::delete_gdi_object(font);
        let _ = DeleteObject(border_pen);

        if mem_dc != 0 && bmp != 0 {
            let _ = BitBlt(hdc, 0, 0, cw, ch, mem_dc, 0, 0, SRCCOPY);
            let _ = SelectObject(mem_dc, old_bmp);
            let _ = DeleteObject(bmp);
            let _ = DeleteDC(mem_dc);
        } else if mem_dc != 0 {
            let _ = DeleteDC(mem_dc);
        }
        let _ = EndPaint(hwnd, &ps);
    }
}

unsafe extern "system" fn fs_bar_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    const WM_MOUSEACTIVATE: u32 = 0x0021;
    const MA_NOACTIVATE: isize = 3;
    match msg {
        WM_MOUSEACTIVATE => MA_NOACTIVATE,
        win32::WM_ERASEBKGND => 1,
        win32::WM_PAINT => {
            paint_fs_bar(hwnd);
            0
        }
        0x0200 => {
            // WM_MOUSEMOVE
            let mx = (lparam & 0xFFFF) as i16 as i32;
            let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let hit = fs_bar_hit_test(hwnd, mx, my);
            let changed = FS_BAR.with(|c| {
                if let Some(st) = c.borrow_mut().as_mut() {
                    if !st.tracking_leave {
                        st.tracking_leave = win32::track_mouse_leave(hwnd);
                    }
                    st.hide_after = std::time::Instant::now() + std::time::Duration::from_millis(450);
                    let diff = st.hovered != hit;
                    st.hovered = hit;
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
        win32::WM_MOUSELEAVE => {
            let changed = FS_BAR.with(|c| {
                if let Some(st) = c.borrow_mut().as_mut() {
                    st.tracking_leave = false;
                    st.pressed = None;
                    st.hovered.take().is_some()
                } else {
                    false
                }
            });
            if changed {
                win32::invalidate_window_no_erase(hwnd);
            }
            0
        }
        0x0201 => {
            // WM_LBUTTONDOWN
            let mx = (lparam & 0xFFFF) as i16 as i32;
            let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let hit = fs_bar_hit_test(hwnd, mx, my);
            FS_BAR.with(|c| {
                if let Some(st) = c.borrow_mut().as_mut() {
                    st.pressed = hit;
                }
            });
            if hit.is_some() {
                win32::set_capture(hwnd);
                win32::invalidate_window_no_erase(hwnd);
            }
            0
        }
        0x0202 => {
            // WM_LBUTTONUP
            let mx = (lparam & 0xFFFF) as i16 as i32;
            let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let (pressed, owner) = FS_BAR.with(|c| {
                if let Some(st) = c.borrow_mut().as_mut() {
                    (st.pressed.take(), st.owner)
                } else {
                    (None, 0)
                }
            });
            win32::release_capture();
            win32::invalidate_window_no_erase(hwnd);
            if let Some(btn) = pressed
                && fs_bar_hit_test(hwnd, mx, my) == Some(btn)
            {
                match btn {
                    FsBarBtn::Device => {
                        if let Some((_, dev_rc)) = fs_bar_current_rects(hwnd)
                            .into_iter()
                            .find(|(b, _)| *b == FsBarBtn::Device)
                        {
                            FS_BAR.with(|c| {
                                if let Some(st) = c.borrow_mut().as_mut() {
                                    st.popup_open = true;
                                }
                            });
                            show_device_popup(hwnd, dev_rc);
                            let devices = server::connected_devices();
                            let active = devices.iter().find(|d| d.active);
                            let new_lbl = if devices.len() >= 2 {
                                format_device_pill_label(active, devices.len())
                            } else {
                                String::new()
                            };
                            FS_BAR.with(|c| {
                                if let Some(st) = c.borrow_mut().as_mut() {
                                    st.popup_open = false;
                                    st.device_label = new_lbl;
                                    st.hide_after = std::time::Instant::now()
                                        + std::time::Duration::from_millis(900);
                                }
                            });
                            win32::invalidate_window_no_erase(hwnd);
                        }
                    }
                    FsBarBtn::ReverseReturn => {
                        hide_fullscreen_bar();
                        if owner != 0 {
                            unsafe {
                                let _ = win32::PostMessageW(owner, WM_APP_REVERSE_RETURN, 0, 0);
                            }
                        }
                    }
                    FsBarBtn::Exit => {
                        hide_fullscreen_bar();
                        viewer::exit_fullscreen_keep_focus();
                    }
                    FsBarBtn::Minimize => {
                        hide_fullscreen_bar();
                        if owner != 0 {
                            win32::show_window(owner, win32::SW_MINIMIZE);
                        }
                    }
                    FsBarBtn::Close => {
                        hide_fullscreen_bar();
                        if owner != 0 {
                            unsafe {
                                let _ = win32::PostMessageW(owner, win32::WM_CLOSE, 0, 0);
                            }
                        }
                    }
                }
            }
            0
        }
        win32::WM_SETCURSOR => {
            win32::apply_cursor_shape(win32::CURSOR_SHAPE_ARROW);
            1
        }
        win32::WM_TIMER if wparam == TIMER_FS_BAR_POLL => {
            let should_hide = FS_BAR.with(|c| {
                let mut g = c.borrow_mut();
                let Some(st) = g.as_mut() else {
                    return false;
                };
                if !st.visible || st.popup_open {
                    return false;
                }
                let fg = win32::get_foreground_window();
                if fg != st.owner && fg != st.hwnd {
                    return true;
                }
                if let Some(pt) = win32::get_cursor_pos() {
                    let r = win32::get_window_rect(st.hwnd);
                    let margin_x = 12;
                    let margin_y = 14;
                    if pt.x >= r.left - margin_x
                        && pt.x <= r.right + margin_x
                        && pt.y >= r.top
                        && pt.y <= r.bottom + margin_y
                    {
                        st.hide_after =
                            std::time::Instant::now() + std::time::Duration::from_millis(450);
                        return false;
                    }
                }
                std::time::Instant::now() >= st.hide_after
            });
            if should_hide {
                hide_fullscreen_bar();
            }
            0
        }
        win32::WM_DESTROY => {
            win32::kill_timer(hwnd, TIMER_FS_BAR_POLL);
            0
        }
        _ => win32::default_wnd_proc(hwnd, msg, wparam, lparam),
    }
}

pub fn is_fullscreen_bar_hwnd(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }
    FS_BAR.with(|c| c.borrow().as_ref().map(|s| s.hwnd == hwnd).unwrap_or(false))
}

/// Show (or reveal) the floating top-center fullscreen capsule on the fullscreen monitor.
/// Automatically embeds a `[💻 Name (N) ▾]` quick device switcher when 2+ laptops are connected.
pub fn show_fullscreen_bar(owner_hwnd: isize, mon: RECT, initial_grace: bool) {
    show_fullscreen_bar_impl(owner_hwnd, mon, initial_grace, false, None);
}

/// Show (or reveal) the floating fullscreen capsule in reverse-control mode with `[⏏ Return Control]`.
#[allow(dead_code)]
pub fn show_reverse_fullscreen_bar(
    owner_hwnd: isize,
    mon: RECT,
    host_name: &str,
    initial_grace: bool,
) {
    show_fullscreen_bar_impl(owner_hwnd, mon, initial_grace, true, Some(host_name));
}

fn show_fullscreen_bar_impl(
    owner_hwnd: isize,
    mon: RECT,
    initial_grace: bool,
    reverse_mode: bool,
    reverse_host: Option<&str>,
) {
    if owner_hwnd == 0 {
        return;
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
    const WS_POPUP: u32 = 0x8000_0000;
    const WS_EX_TOPMOST: u32 = 0x0000_0008;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_ROUND: u32 = 2;

    let device_label = if reverse_mode {
        String::new()
    } else {
        let devices = server::connected_devices();
        if devices.len() >= 2 {
            let active = devices.iter().find(|d| d.active);
            format_device_pill_label(active, devices.len())
        } else {
            String::new()
        }
    };
    let has_device = !device_label.is_empty();

    let dpi = win32::window_dpi(owner_hwnd).max(96);
    let s = |v: i32| scale_px(v, dpi);
    let desired_w = if reverse_mode {
        if is_zh() { s(394) } else { s(428) }
    } else if has_device {
        if is_zh() { s(410) } else { s(448) }
    } else if is_zh() {
        s(266)
    } else {
        s(304)
    };
    let bar_h = s(36);
    let rc = compute_fullscreen_bar_rect(mon, desired_w, bar_h, dpi);
    let bar_w = (rc.right - rc.left).max(1);

    let existing = FS_BAR.with(|c| c.borrow().as_ref().map(|st| st.hwnd).unwrap_or(0));
    let bar_hwnd = if existing != 0 {
        existing
    } else {
        if !FS_BAR_CLASS_REGISTERED.swap(true, std::sync::atomic::Ordering::AcqRel) {
            let bg = win32::create_solid_brush(win32::rgb(24, 30, 42));
            let _ = win32::register_main_window_class(FS_BAR_CLASS, fs_bar_wnd_proc, bg);
        }
        let wcls = win32::to_wide(FS_BAR_CLASS);
        let wtitle = win32::to_wide("RustKVM Fullscreen Controls");
        let h = unsafe {
            CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                wcls.as_ptr(),
                wtitle.as_ptr(),
                WS_POPUP,
                rc.left,
                rc.top,
                bar_w,
                bar_h,
                owner_hwnd,
                0,
                win32::current_module_handle(),
                null_mut(),
            )
        };
        if h == 0 {
            return;
        }
        unsafe {
            let pref: u32 = DWMWCP_ROUND;
            let _ = DwmSetWindowAttribute(
                h,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&pref as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
            );
        }
        FS_BAR.with(|c| {
            *c.borrow_mut() = Some(FsBarState {
                hwnd: h,
                owner: owner_hwnd,
                visible: false,
                hide_after: std::time::Instant::now(),
                hovered: None,
                pressed: None,
                tracking_leave: false,
                device_label: String::new(),
                reverse_mode: false,
                reverse_host: String::new(),
                popup_open: false,
            });
        });
        h
    };

    let grace_ms = if initial_grace { 3500 } else { 700 };
    FS_BAR.with(|c| {
        if let Some(st) = c.borrow_mut().as_mut() {
            st.owner = owner_hwnd;
            st.visible = true;
            st.hovered = None;
            st.pressed = None;
            st.device_label = device_label;
            st.reverse_mode = reverse_mode;
            if let Some(hn) = reverse_host {
                st.reverse_host = hn.to_string();
            }
            st.popup_open = false;
            st.hide_after = std::time::Instant::now() + std::time::Duration::from_millis(grace_ms);
        }
    });
    win32::set_window_pos_topmost_noactivate(bar_hwnd, rc);
    win32::show_window(bar_hwnd, win32::SW_SHOWNOACTIVATE);
    win32::invalidate_window_no_erase(bar_hwnd);
    win32::set_timer(bar_hwnd, TIMER_FS_BAR_POLL, 180);
}

/// Reveal the floating bar when the user moves the mouse to the top-center edge in fullscreen.
pub fn reveal_fullscreen_bar(owner_hwnd: isize) {
    let (already_vis, was_reverse, prev_host) = FS_BAR.with(|c| {
        c.borrow()
            .as_ref()
            .map(|s| (s.visible, s.reverse_mode, s.reverse_host.clone()))
            .unwrap_or((false, false, String::new()))
    });
    if already_vis {
        FS_BAR.with(|c| {
            if let Some(st) = c.borrow_mut().as_mut() {
                st.hide_after = std::time::Instant::now() + std::time::Duration::from_millis(700);
            }
        });
        return;
    }
    let mon = win32::get_monitor_rect_for_window(owner_hwnd);
    if was_reverse {
        show_reverse_fullscreen_bar(owner_hwnd, mon, &prev_host, false);
    } else {
        show_fullscreen_bar(owner_hwnd, mon, false);
    }
}

/// Hide the floating fullscreen bar without destroying its HWND.
pub fn hide_fullscreen_bar() {
    let h = FS_BAR.with(|c| {
        if let Some(st) = c.borrow_mut().as_mut() {
            st.visible = false;
            st.hovered = None;
            st.pressed = None;
            st.hwnd
        } else {
            0
        }
    });
    if h != 0 {
        win32::kill_timer(h, TIMER_FS_BAR_POLL);
        win32::show_window(h, win32::SW_HIDE);
    }
}

/// Destroy the floating fullscreen bar completely (on exiting fullscreen or closing Viewer).
pub fn destroy_fullscreen_bar() {
    let h = FS_BAR.with(|c| c.borrow_mut().take().map(|st| st.hwnd).unwrap_or(0));
    if h != 0 {
        win32::kill_timer(h, TIMER_FS_BAR_POLL);
        win32::destroy_window(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_titlebar_layout_places_feature_buttons_before_minimize() {
        let prefs = ToolbarPrefs::from_mask(TB_DEFAULT_MASK);
        let lay = compute_layout(
            1920,
            96,
            false,
            crate::protocol::SCREEN_QUALITY_2K,
            true,
            false,
            prefs,
            "",
        );
        assert_eq!(lay.height, 36);
        let min_rc = lay.rect_of(TitleBtn::Minimize).unwrap();
        let max_rc = lay.rect_of(TitleBtn::Maximize).unwrap();
        let close_rc = lay.rect_of(TitleBtn::Close).unwrap();
        let set_rc = lay.rect_of(TitleBtn::Settings).unwrap();
        let q_rc = lay.rect_of(TitleBtn::Quality).unwrap();
        let aud_rc = lay.rect_of(TitleBtn::Audio).unwrap();
        let blank_rc = lay.rect_of(TitleBtn::Blank).unwrap();

        assert_eq!(close_rc.right, 1920);
        assert_eq!(max_rc.right, close_rc.left);
        assert_eq!(min_rc.right, max_rc.left);
        // Feature buttons sit strictly to the left of Minimize (`─`)!
        assert!(set_rc.right < min_rc.left);
        assert!(blank_rc.right < set_rc.left);
        assert!(aud_rc.right < blank_rc.left);
        assert!(q_rc.right < aud_rc.left);
        // Title text never overlaps the leftmost button
        assert!(lay.title_rect.right < q_rc.left);
        // Hit-testing lands on the exact button
        assert_eq!(
            lay.hit_test((set_rc.left + set_rc.right) / 2, (set_rc.top + set_rc.bottom) / 2),
            Some(TitleBtn::Settings)
        );
        assert_eq!(lay.hit_test(60, 18), None);
    }

    #[test]
    fn test_toolbar_prefs_bitmask_roundtrip() {
        let p = ToolbarPrefs {
            quality: true,
            audio: true,
            blank: false,
            wake: true,
            snip: false,
            fullscreen: true,
        };
        assert_eq!(ToolbarPrefs::from_mask(p.to_mask()), p);
    }

    #[test]
    fn test_titlebar_layout_places_device_pill_before_quality_without_overlap() {
        let prefs = ToolbarPrefs::from_mask(TB_DEFAULT_MASK);
        let lay = compute_layout(
            1920,
            96,
            false,
            crate::protocol::SCREEN_QUALITY_2K,
            true,
            false,
            prefs,
            "🌐 办公本 (2) ▾",
        );
        let dev_rc = lay
            .rect_of(TitleBtn::Device)
            .expect("TitleBtn::Device must exist when device_label is non-empty");
        let q_rc = lay.rect_of(TitleBtn::Quality).unwrap();
        assert!(
            dev_rc.right < q_rc.left,
            "Device pill ({:?}) must sit strictly left of Quality pill ({:?})",
            dev_rc,
            q_rc
        );
        assert!(
            lay.title_rect.right < dev_rc.left,
            "Title text ({:?}) must not overlap Device pill ({:?})",
            lay.title_rect,
            dev_rc
        );
        // Verify pairwise non-overlap across all layout items
        for i in 0..lay.items.len() {
            for j in (i + 1)..lay.items.len() {
                let a = lay.items[i].rect;
                let b = lay.items[j].rect;
                let overlap_x = a.left < b.right && b.left < a.right;
                let overlap_y = a.top < b.bottom && b.top < a.bottom;
                assert!(
                    !(overlap_x && overlap_y),
                    "Overlap between {:?} and {:?}",
                    lay.items[i].id,
                    lay.items[j].id
                );
            }
        }
    }

    fn assert_v2_non_overlap(lay: &TitleBarLayoutV2) {
        let mut min_item_left = i32::MAX;
        for i in 0..lay.items.len() {
            let a = lay.items[i].rect;
            assert!(a.right > a.left && a.bottom > a.top, "degenerate rect {:?}", a);
            min_item_left = min_item_left.min(a.left);
            for j in (i + 1)..lay.items.len() {
                let b = lay.items[j].rect;
                let overlap_x = a.left < b.right && b.left < a.right;
                let overlap_y = a.top < b.bottom && b.top < a.bottom;
                assert!(
                    !(overlap_x && overlap_y),
                    "Overlap between {:?} ({:?}) and {:?} ({:?})",
                    lay.items[i].action,
                    a,
                    lay.items[j].action,
                    b
                );
            }
        }
        assert!(
            lay.title_rect.right < min_item_left,
            "title_rect ({:?}) must not collide with leftmost item ({min_item_left})",
            lay.title_rect
        );
    }

    fn sample_chips(n: usize, active_idx: usize) -> Vec<QuickDeviceChip> {
        (0..n)
            .map(|i| QuickDeviceChip {
                id: format!("dev-{i}"),
                display_name: format!("Laptop-{i}"),
                is_wan: i % 2 == 1,
                blanked: i == 2,
                active: i == active_idx,
                hotkey_slot: (i + 1) as u8,
                rtt_ms: Some((i as u32 + 1) * 3),
            })
            .collect()
    }

    #[test]
    fn test_forward_layout_fits_up_to_3_quick_devices_plus_overflow() {
        let prefs = ToolbarPrefs::from_mask(TB_DEFAULT_MASK);
        let devs = sample_chips(4, 0);
        let lay = compute_forward_layout(
            1920,
            96,
            false,
            crate::protocol::SCREEN_QUALITY_2K,
            true,
            false,
            prefs,
            &devs,
        );
        assert_eq!(lay.theme, TitleBarTheme::ForwardLight);
        assert_v2_non_overlap(&lay);

        let q0 = lay.rect_of(TitleBarAction::QuickDevice(0)).expect("slot 0");
        let q1 = lay.rect_of(TitleBarAction::QuickDevice(1)).expect("slot 1");
        let q2 = lay.rect_of(TitleBarAction::QuickDevice(2)).expect("slot 2");
        let ov = lay
            .items
            .iter()
            .find(|i| i.action == TitleBarAction::DevicePopup)
            .expect("+1 overflow chip");
        assert!(q0.right < q1.left && q1.right < q2.left && q2.right < ov.rect.left);
        assert_eq!(ov.style, PillStyle::OverflowChip);
        assert_eq!(ov.label, "+1 ▾");
    }

    #[test]
    fn test_forward_layout_dynamic_budget_falls_back_cleanly_at_920px() {
        let prefs = ToolbarPrefs::from_mask(TB_DEFAULT_MASK);
        let devs = sample_chips(4, 1);
        // At 920px with all 7 feature pills enabled, remaining width < 220px -> must gracefully
        // fall back to a single dropdown pill rather than overflowing or crushing the title.
        let narrow = compute_forward_layout(
            920,
            96,
            false,
            crate::protocol::SCREEN_QUALITY_2K,
            true,
            false,
            prefs,
            &devs,
        );
        assert_v2_non_overlap(&narrow);
        assert!(narrow.rect_of(TitleBarAction::QuickDevice(0)).is_none());
        let popup = narrow
            .items
            .iter()
            .find(|i| i.action == TitleBarAction::DevicePopup)
            .expect("single fallback DevicePopup pill");
        assert_eq!(popup.style, PillStyle::Normal);

        // At 1180px with 2 devices, remaining width comfortably fits 2 direct quick-switch pills.
        let two = sample_chips(2, 0);
        let mid = compute_forward_layout(
            1180,
            96,
            false,
            crate::protocol::SCREEN_QUALITY_2K,
            true,
            false,
            prefs,
            &two,
        );
        assert_v2_non_overlap(&mid);
        assert!(mid.rect_of(TitleBarAction::QuickDevice(0)).is_some());
        assert!(mid.rect_of(TitleBarAction::QuickDevice(1)).is_some());
        assert!(mid.rect_of(TitleBarAction::DevicePopup).is_none());
    }

    #[test]
    fn test_forward_layout_keeps_active_device_visible_in_first_three() {
        let prefs = ToolbarPrefs::from_mask(TB_DEFAULT_MASK);
        let devs = sample_chips(5, 4);
        let lay = compute_forward_layout(
            1920,
            96,
            false,
            crate::protocol::SCREEN_QUALITY_2K,
            true,
            false,
            prefs,
            &devs,
        );
        assert_v2_non_overlap(&lay);
        let active_item = lay
            .items
            .iter()
            .find(|i| i.device_id.as_deref() == Some("dev-4"))
            .expect("active 5th device must be promoted into direct quick-switch pills");
        assert_eq!(active_item.style, PillStyle::ActiveBlue);
    }

    #[test]
    fn test_reverse_layout_indigo_theme_secure_desk_and_narrow_preserve_return() {
        let spec = ReverseBarSpec {
            host_name: "Desktop-4090".to_string(),
            quality_wire: crate::protocol::SCREEN_QUALITY_2K,
            audio_enabled: true,
            monitor_index: 0,
            monitor_count: 2,
            secure_desk: true,
            remaining_sec: Some(905),
        };
        let wide = compute_reverse_layout(1280, 96, false, &spec);
        assert_eq!(wide.theme, TitleBarTheme::ReverseIndigo);
        assert_v2_non_overlap(&wide);
        assert!(wide.rect_of(TitleBarAction::ReverseMonitor).is_some());
        let cad = wide
            .items
            .iter()
            .find(|i| i.action == TitleBarAction::ReverseSendSas)
            .expect("CAD pill");
        assert_eq!(cad.style, PillStyle::SecureAmber);
        let ret = wide
            .items
            .iter()
            .find(|i| i.action == TitleBarAction::ReverseReturn)
            .expect("Return Control pill");
        assert_eq!(ret.style, PillStyle::DangerRed);
        assert!(format_reverse_title(&spec).contains("15:05"));

        // Even at ultra-narrow widths, ReverseReturn MUST stay fully inside client bounds,
        // non-overlapping, and hit-testable at its center point.
        for cw in [340, 260] {
            let tight = compute_reverse_layout(cw, 96, false, &spec);
            assert_v2_non_overlap(&tight);
            let r = tight
                .rect_of(TitleBarAction::ReverseReturn)
                .expect("ReverseReturn pill must exist on narrow window");
            assert!(
                r.left >= 0 && r.right <= cw && r.top >= 0 && r.bottom <= tight.height,
                "ReverseReturn rect {:?} out of bounds for cw={cw}, h={}",
                r,
                tight.height
            );
            assert!(r.right > r.left && r.bottom > r.top);
            let cx = (r.left + r.right) / 2;
            let cy = (r.top + r.bottom) / 2;
            assert_eq!(
                tight.hit_test(cx, cy),
                Some(TitleBarAction::ReverseReturn),
                "ReverseReturn center ({cx},{cy}) must hit-test on cw={cw}"
            );
        }
    }

    #[test]
    fn test_fs_bar_compute_layout_single_multi_and_reverse() {
        // Verify fullscreen bar monitor clamping on narrow displays (never overflows monitor rect).
        let narrow_mon = RECT { left: 100, top: 0, right: 340, bottom: 200 };
        let clamped = compute_fullscreen_bar_rect(narrow_mon, 428, 36, 96);
        assert!(clamped.left >= narrow_mon.left && clamped.right <= narrow_mon.right);
        assert!(clamped.right - clamped.left <= 240);

        for (cw, has_dev, rev, min_len) in [
            (266, false, false, 3usize),
            (410, true, false, 4usize),
            (394, false, true, 4usize),
            (220, false, true, 3usize),
            (180, false, true, 3usize),
        ] {
            let items = fs_bar_compute_layout(cw, 36, 96, has_dev, rev);
            assert!(items.len() >= min_len, "cw={cw} expected >={min_len} items, got {:?}", items);
            if rev {
                let (_, rr) = items
                    .iter()
                    .find(|(b, _)| *b == FsBarBtn::ReverseReturn)
                    .expect("FsBar must keep ReverseReturn even at narrow widths");
                assert!(rr.left >= 0 && rr.right <= cw && rr.top >= 0 && rr.bottom <= 36);
                let cx = (rr.left + rr.right) / 2;
                let cy = (rr.top + rr.bottom) / 2;
                let hit = items
                    .iter()
                    .find(|(_, r)| cx >= r.left && cx < r.right && cy >= r.top && cy < r.bottom)
                    .map(|(b, _)| *b);
                assert_eq!(hit, Some(FsBarBtn::ReverseReturn));
            }
            for i in 0..items.len() {
                let a = items[i].1;
                assert!(a.left >= 0 && a.right <= cw && a.top >= 0 && a.bottom <= 36);
                assert!(a.right > a.left && a.bottom > a.top);
                for j in (i + 1)..items.len() {
                    let b = items[j].1;
                    let overlap_x = a.left < b.right && b.left < a.right;
                    let overlap_y = a.top < b.bottom && b.top < a.bottom;
                    assert!(!(overlap_x && overlap_y), "FsBar overlap {:?} vs {:?}", items[i], items[j]);
                }
            }
        }
    }

}
