//! Built-in zero-dependency QQ/WeChat-style `Ctrl+Alt+A` Region Screenshot & Save tool
//! for the RustKVM Client (Laptop).
//!
//! - Captures the entire virtual screen (all monitors, native 4K DPI pixels) into a zero-flicker
//!   double-buffered fullscreen overlay (`BitBlt` + `CAPTUREBLT`).
//! - Drag with left mouse to select any region; displays live `W x H` dimension badge and floating
//!   action toolbar (`Save PNG`, `Copy`, `Full Save`, `Cancel`) with full HiDPI scaling.
//! - Saves lossless compressed PNGs via Windows built-in `GDI+` (`gdiplus.dll`) straight to the
//!   active interactive user's Desktop (`Screenshot_YYYYMMDD_HHMMSS.png`, even from `SYSTEM` service!)
//!   and refreshes Explorer icons immediately via `SHChangeNotify`, while also copying `CF_DIB` to
//!   the Windows clipboard (which RustKVM auto-syncs back to the Desktop PC).
//! - Works via:
//!   1) Host-forwarded `Ctrl+Alt+A` (yields to Laptop WeChat first when running, else RustKVM Snip),
//!   2) Laptop's own physical keyboard via non-exclusive `WH_KEYBOARD_LL` (never hogs `RegisterHotKey`
//!      so WeChat never reports a hotkey conflict; yields to WeChat whenever WeChat is running!),
//!   3) Explicit toolbar button (`TcpMessage::TriggerSnip`) and CLI `rust-kvm snip`.

use std::cell::RefCell;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::events::EventSink;
use crate::i18n::is_zh;
use crate::transfer;
use crate::win32;

const SNIP_CLASS: &str = "RustKvmSnipOverlay";
const WM_APP_SNIP_TRIGGER: u32 = win32::WM_APP + 91;

const WM_KEYDOWN: u32 = 0x0100;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_LBUTTONDBLCLK: u32 = 0x0203;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_CAPTURECHANGED: u32 = 0x0215;

const VK_RETURN: usize = 0x0D;
const VK_CONTROL_KEY: i32 = 0x11;
const VK_ESCAPE: usize = 0x1B;

const SRCCOPY: u32 = 0x00CC_0020;
const CAPTUREBLT: u32 = 0x4000_0000;
const DIB_RGB_COLORS: u32 = 0;
const BI_RGB: u32 = 0;
const TRANSPARENT: i32 = 1;
const DT_CENTER: u32 = 0x0001;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const PS_SOLID: i32 = 0;
const CS_DBLCLKS: u32 = 0x0008;
const WS_POPUP: u32 = 0x8000_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const IDC_CROSS: usize = 32515;
const IDC_HAND: usize = 32649;

static SNIP_ACTIVE: AtomicBool = AtomicBool::new(false);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RECT {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct PAINTSTRUCT {
    hdc: isize,
    f_erase: i32,
    rc_paint: RECT,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

#[repr(C)]
struct BITMAPINFOHEADER {
    bi_size: u32,
    bi_width: i32,
    bi_height: i32,
    bi_planes: u16,
    bi_bit_count: u16,
    bi_compression: u32,
    bi_size_image: u32,
    bi_x_pels_per_meter: i32,
    bi_y_pels_per_meter: i32,
    bi_clr_used: u32,
    bi_clr_important: u32,
}

#[repr(C)]
struct BITMAPINFO {
    bmi_header: BITMAPINFOHEADER,
    bmi_colors: [u32; 1],
}

#[repr(C)]
struct WNDCLASSEXW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: Option<unsafe extern "system" fn(isize, u32, usize, isize) -> isize>,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: isize,
    h_icon: isize,
    h_cursor: isize,
    hbr_background: isize,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: isize,
}

#[repr(C)]
struct SYSTEMTIME {
    w_year: u16,
    w_month: u16,
    w_day_of_week: u16,
    w_day: u16,
    w_hour: u16,
    w_minute: u16,
    w_second: u16,
    w_milliseconds: u16,
}

#[repr(C)]
struct GdiplusStartupInput {
    gdiplus_version: u32,
    debug_event_callback: usize,
    suppress_background_thread: i32,
    suppress_external_codecs: i32,
}

#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassExW(wc: *const WNDCLASSEXW) -> u16;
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
    fn DestroyWindow(hwnd: isize) -> i32;
    fn ShowWindow(hwnd: isize, cmd_show: i32) -> i32;
    fn GetForegroundWindow() -> isize;
    fn IsWindow(hwnd: isize) -> i32;
    fn BringWindowToTop(hwnd: isize) -> i32;
    fn SetForegroundWindow(hwnd: isize) -> i32;
    fn SetFocus(hwnd: isize) -> isize;
    fn SetCapture(hwnd: isize) -> isize;
    fn ReleaseCapture() -> i32;
    fn GetDC(hwnd: isize) -> isize;
    fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
    fn BeginPaint(hwnd: isize, lp_paint: *mut PAINTSTRUCT) -> isize;
    fn EndPaint(hwnd: isize, lp_paint: *const PAINTSTRUCT) -> i32;
    fn InvalidateRect(hwnd: isize, lp_rect: *const RECT, b_erase: i32) -> i32;
    fn DrawTextW(hdc: isize, text: *const u16, len: i32, lprc: *mut RECT, format: u32) -> i32;
    fn LoadCursorW(hinst: isize, name: *const u16) -> isize;
    fn SetCursor(hcursor: isize) -> isize;
    fn GetAsyncKeyState(vkey: i32) -> i16;
    fn PostQuitMessage(exit_code: i32);
    fn DefWindowProcW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn DeleteDC(hdc: isize) -> i32;
    fn CreateDIBSection(
        hdc: isize,
        pbmi: *const BITMAPINFO,
        usage: u32,
        ppv_bits: *mut *mut c_void,
        h_section: isize,
        offset: u32,
    ) -> isize;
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
    fn CreateSolidBrush(color: u32) -> isize;
    fn Rectangle(hdc: isize, left: i32, top: i32, right: i32, bottom: i32) -> i32;
    fn RoundRect(
        hdc: isize,
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
        w: i32,
        h: i32,
    ) -> i32;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn GetStockObject(i: i32) -> isize;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLocalTime(lp_system_time: *mut SYSTEMTIME);
}

#[link(name = "gdiplus")]
unsafe extern "system" {
    fn GdiplusStartup(
        token: *mut usize,
        input: *const GdiplusStartupInput,
        output: *mut c_void,
    ) -> i32;
    fn GdiplusShutdown(token: usize);
    fn GdipCreateBitmapFromScan0(
        width: i32,
        height: i32,
        stride: i32,
        format: i32,
        scan0: *mut u8,
        bitmap: *mut *mut c_void,
    ) -> i32;
    fn GdipSaveImageToFile(
        image: *mut c_void,
        filename: *const u16,
        clsid_encoder: *const [u8; 16],
        encoder_params: *const c_void,
    ) -> i32;
    fn GdipDisposeImage(image: *mut c_void) -> i32;
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

/// Generate a local wall-clock screenshot filename like `Screenshot_20261128_085512.png`.
pub fn format_timestamp_filename() -> String {
    let mut st: SYSTEMTIME = unsafe { zeroed() };
    unsafe {
        GetLocalTime(&mut st);
    }
    format!(
        "Screenshot_{:04}{:02}{:02}_{:02}{:02}{:02}.png",
        st.w_year, st.w_month, st.w_day, st.w_hour, st.w_minute, st.w_second
    )
}

/// Crop a sub-rectangle `(rx, ry, rw, rh)` from a top-down 32bpp BGRA image into a tightly packed
/// top-down BGRA buffer with opaque alpha (`0xFF`).
pub fn crop_bgra_rect(
    src: &[u8],
    src_w: usize,
    src_h: usize,
    rx: usize,
    ry: usize,
    rw: usize,
    rh: usize,
) -> Option<Vec<u8>> {
    if rw == 0 || rh == 0 || rx + rw > src_w || ry + rh > src_h || src.len() < src_w * src_h * 4 {
        return None;
    }
    let mut out = vec![0u8; rw * rh * 4];
    for row in 0..rh {
        let s_off = ((ry + row) * src_w + rx) * 4;
        let d_off = row * rw * 4;
        let dst_row = &mut out[d_off..d_off + rw * 4];
        dst_row.copy_from_slice(&src[s_off..s_off + rw * 4]);
        for px in dst_row.chunks_exact_mut(4) {
            px[3] = 0xFF;
        }
    }
    Some(out)
}

/// Convert a top-down 32bpp BGRA buffer into a Windows `CF_DIB` payload
/// (40-byte `BITMAPINFOHEADER` + bottom-up 32bpp BGRA rows for universal Ctrl+V compatibility).
pub fn bgra_to_cf_dib(bgra: &[u8], w: u32, h: u32) -> Option<Vec<u8>> {
    let stride = (w as usize).checked_mul(4)?;
    let pixel_bytes = stride.checked_mul(h as usize)?;
    if w == 0 || h == 0 || bgra.len() < pixel_bytes {
        return None;
    }
    let mut dib = Vec::with_capacity(40 + pixel_bytes);
    let hdr = BITMAPINFOHEADER {
        bi_size: 40,
        bi_width: w as i32,
        bi_height: h as i32, // positive = classic bottom-up DIB (accepted by every Windows app!)
        bi_planes: 1,
        bi_bit_count: 32,
        bi_compression: BI_RGB,
        bi_size_image: pixel_bytes as u32,
        bi_x_pels_per_meter: 0,
        bi_y_pels_per_meter: 0,
        bi_clr_used: 0,
        bi_clr_important: 0,
    };
    let hdr_bytes = unsafe { std::slice::from_raw_parts((&hdr as *const BITMAPINFOHEADER).cast::<u8>(), 40) };
    dib.extend_from_slice(hdr_bytes);
    for y in (0..h as usize).rev() {
        let off = y * stride;
        dib.extend_from_slice(&bgra[off..off + stride]);
    }
    Some(dib)
}

/// Encode a top-down 32bpp BGRA image as a lossless DEFLATE-compressed PNG using Windows GDI+.
pub fn save_bgra_as_png(bgra: &[u8], w: u32, h: u32, path: &Path) -> Result<(), String> {
    // Windows GDI+ built-in image/png encoder CLSID: {557CF406-1A04-11D3-9A73-0000F81EF32E}
    const CLSID_PNG_ENCODER: [u8; 16] = [
        0x06, 0xF4, 0x7C, 0x55, 0x04, 0x1A, 0xD3, 0x11, 0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3,
        0x2E,
    ];
    // PixelFormat32bppARGB = 10 | (32 << 8) | PixelFormatAlpha | PixelFormatGDI | PixelFormatCanonical
    const PIXEL_FORMAT_32BPP_ARGB: i32 = 0x0026_200A;

    let stride = (w as usize)
        .checked_mul(4)
        .ok_or_else(|| "dimension overflow".to_string())?;
    if w == 0 || h == 0 || bgra.len() < stride * h as usize {
        return Err("invalid image buffer".to_string());
    }
    let mut pixels = bgra[..stride * h as usize].to_vec();
    for px in pixels.chunks_exact_mut(4) {
        px[3] = 0xFF;
    }

    let input = GdiplusStartupInput {
        gdiplus_version: 1,
        debug_event_callback: 0,
        suppress_background_thread: 0,
        suppress_external_codecs: 0,
    };
    let mut token: usize = 0;
    let st = unsafe { GdiplusStartup(&mut token, &input, null_mut()) };
    if st != 0 {
        return Err(format!("GdiplusStartup failed (status {st})"));
    }

    let wpath = to_wide(&path.to_string_lossy());
    let res = unsafe {
        let mut bmp: *mut c_void = null_mut();
        let c_rc = GdipCreateBitmapFromScan0(
            w as i32,
            h as i32,
            stride as i32,
            PIXEL_FORMAT_32BPP_ARGB,
            pixels.as_mut_ptr(),
            &mut bmp,
        );
        if c_rc != 0 || bmp.is_null() {
            Err(format!("GdipCreateBitmapFromScan0 failed (status {c_rc})"))
        } else {
            let s_rc = GdipSaveImageToFile(bmp, wpath.as_ptr(), &CLSID_PNG_ENCODER, null());
            let _ = GdipDisposeImage(bmp);
            if s_rc == 0 {
                Ok(())
            } else {
                Err(format!("GdipSaveImageToFile failed (status {s_rc})"))
            }
        }
    };

    unsafe {
        GdiplusShutdown(token);
    }
    res
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ToolbarAction {
    SaveDesktop,
    CopyClipboard,
    FullSave,
    Cancel,
}

#[derive(Clone, Copy)]
struct ToolbarButton {
    action: ToolbarAction,
    rect: RECT,
}

struct GdiSurface {
    dc: isize,
    bmp: isize,
    old_bmp: isize,
    bits: *mut u8,
}

impl GdiSurface {
    fn create(ref_dc: isize, w: i32, h: i32) -> Option<Self> {
        unsafe {
            let dc = CreateCompatibleDC(ref_dc);
            if dc == 0 {
                return None;
            }
            let bmi = BITMAPINFO {
                bmi_header: BITMAPINFOHEADER {
                    bi_size: size_of::<BITMAPINFOHEADER>() as u32,
                    bi_width: w,
                    bi_height: -h, // top-down BGRA
                    bi_planes: 1,
                    bi_bit_count: 32,
                    bi_compression: BI_RGB,
                    bi_size_image: 0,
                    bi_x_pels_per_meter: 0,
                    bi_y_pels_per_meter: 0,
                    bi_clr_used: 0,
                    bi_clr_important: 0,
                },
                bmi_colors: [0],
            };
            let mut bits: *mut c_void = null_mut();
            let bmp = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &mut bits, 0, 0);
            if bmp == 0 || bits.is_null() {
                let _ = DeleteDC(dc);
                return None;
            }
            let old_bmp = SelectObject(dc, bmp);
            Some(Self {
                dc,
                bmp,
                old_bmp,
                bits: bits.cast::<u8>(),
            })
        }
    }
}

impl Drop for GdiSurface {
    fn drop(&mut self) {
        unsafe {
            let _ = SelectObject(self.dc, self.old_bmp);
            let _ = DeleteObject(self.bmp);
            let _ = DeleteDC(self.dc);
        }
    }
}

struct SnipSession {
    vs_w: i32,
    vs_h: i32,
    dpi: i32,
    prev_fg_hwnd: isize,
    closing: bool,
    orig_surf: GdiSurface,
    dim_surf: GdiSurface,
    back_surf: GdiSurface,
    orig_bgra: Vec<u8>,
    font_ui: isize,
    font_bold: isize,
    cur_cross: isize,
    cur_hand: isize,
    mouse_down: bool,
    down_x: i32,
    down_y: i32,
    dragging: bool,
    sel_rect: Option<(i32, i32, i32, i32)>,
    prev_sel_before_drag: Option<(i32, i32, i32, i32)>,
    last_click_at: Option<Instant>,
    last_click_pos: (i32, i32),
    hover_action: Option<ToolbarAction>,
    buttons: Vec<ToolbarButton>,
    sink: EventSink,
}

impl SnipSession {
    fn s(&self, v: i32) -> i32 {
        (v * self.dpi + 48) / 96
    }

    fn normalized_selection(&self) -> Option<(i32, i32, i32, i32)> {
        self.sel_rect.filter(|&(_, _, rw, rh)| rw >= 2 && rh >= 2)
    }

    fn rect_from_drag(&self, x0: i32, y0: i32, x1: i32, y1: i32) -> Option<(i32, i32, i32, i32)> {
        let lx = x0.min(x1).clamp(0, self.vs_w);
        let ty = y0.min(y1).clamp(0, self.vs_h);
        let rx = x0.max(x1).clamp(0, self.vs_w);
        let by = y0.max(y1).clamp(0, self.vs_h);
        let rw = rx - lx;
        let rh = by - ty;
        if rw >= 2 && rh >= 2 {
            Some((lx, ty, rw, rh))
        } else {
            None
        }
    }

    fn is_recent_double_click(&self, x: i32, y: i32, now: Instant) -> bool {
        let Some(prev_at) = self.last_click_at else {
            return false;
        };
        let tol = self.s(12).max(12);
        is_double_click_hit(prev_at, self.last_click_pos, now, (x, y), tol)
    }

    fn compute_toolbar(&mut self) {
        self.buttons.clear();
        if self.dragging {
            return;
        }
        let Some((rx, ry, rw, rh)) = self.normalized_selection() else {
            return;
        };
        if rw < 4 || rh < 4 {
            return;
        }

        let pad = self.s(6);
        let gap = self.s(6);
        let btn_h = self.s(30);
        let w_save = self.s(132);
        let w_copy = self.s(98);
        let w_full = self.s(88);
        let w_cancel = self.s(72);
        let total_w = pad * 2 + w_save + w_copy + w_full + w_cancel + gap * 3;
        let total_h = btn_h + pad * 2;

        let mut bar_x = (rx + rw) - total_w;
        if bar_x < self.s(8) {
            bar_x = rx.max(self.s(8));
        }
        if bar_x + total_w > self.vs_w - self.s(8) {
            bar_x = (self.vs_w - total_w - self.s(8)).max(self.s(8));
        }

        let margin = self.s(8);
        let bar_y = if ry + rh + margin + total_h <= self.vs_h - self.s(8) {
            ry + rh + margin
        } else if ry - margin - total_h >= self.s(8) {
            ry - margin - total_h
        } else {
            (ry + rh - total_h - margin).clamp(self.s(8), (self.vs_h - total_h - self.s(8)).max(8))
        };

        let mut cx = bar_x + pad;
        let by = bar_y + pad;
        for (action, bw) in [
            (ToolbarAction::SaveDesktop, w_save),
            (ToolbarAction::CopyClipboard, w_copy),
            (ToolbarAction::FullSave, w_full),
            (ToolbarAction::Cancel, w_cancel),
        ] {
            self.buttons.push(ToolbarButton {
                action,
                rect: RECT {
                    left: cx,
                    top: by,
                    right: cx + bw,
                    bottom: by + btn_h,
                },
            });
            cx += bw + gap;
        }
    }

    fn hit_toolbar(&self, x: i32, y: i32) -> Option<ToolbarAction> {
        for b in &self.buttons {
            if x >= b.rect.left && x < b.rect.right && y >= b.rect.top && y < b.rect.bottom {
                return Some(b.action);
            }
        }
        None
    }

    fn is_in_selection(&self, x: i32, y: i32) -> bool {
        if let Some((rx, ry, rw, rh)) = self.normalized_selection() {
            x >= rx && x < rx + rw && y >= ry && y < ry + rh
        } else {
            false
        }
    }

    fn commit_copy(&self, full_screen: bool) -> bool {
        let (rx, ry, rw, rh) = if full_screen {
            (0, 0, self.vs_w as usize, self.vs_h as usize)
        } else if let Some((x, y, w, h)) = self.normalized_selection() {
            (x as usize, y as usize, w as usize, h as usize)
        } else {
            (0, 0, self.vs_w as usize, self.vs_h as usize)
        };
        let Some(crop) = crop_bgra_rect(
            &self.orig_bgra,
            self.vs_w as usize,
            self.vs_h as usize,
            rx,
            ry,
            rw,
            rh,
        ) else {
            return false;
        };
        let Some(dib) = bgra_to_cf_dib(&crop, rw as u32, rh as u32) else {
            return false;
        };
        let ok = win32::set_clipboard_dib(&dib);
        if ok {
            self.sink.log(if is_zh() {
                format!("[截图] ✓ 已复制区域截图 ({rw}×{rh}) 到剪贴板，可直接 Ctrl+V 粘贴！")
            } else {
                format!("[Snip] ✓ Copied screenshot ({rw}x{rh}) to clipboard — ready to Ctrl+V!")
            });
        }
        ok
    }

    fn commit_save_desktop(&self, full_screen: bool) -> Option<PathBuf> {
        let (rx, ry, rw, rh) = if full_screen {
            (0, 0, self.vs_w as usize, self.vs_h as usize)
        } else if let Some((x, y, w, h)) = self.normalized_selection() {
            (x as usize, y as usize, w as usize, h as usize)
        } else {
            (0, 0, self.vs_w as usize, self.vs_h as usize)
        };
        let crop = crop_bgra_rect(
            &self.orig_bgra,
            self.vs_w as usize,
            self.vs_h as usize,
            rx,
            ry,
            rw,
            rh,
        )?;
        // Always copy to clipboard too so user can both keep the PNG file AND Ctrl+V immediately!
        if let Some(dib) = bgra_to_cf_dib(&crop, rw as u32, rh as u32) {
            let _ = win32::set_clipboard_dib(&dib);
        }

        let desktop = win32::active_user_desktop_dir().unwrap_or_else(std::env::temp_dir);
        let _ = std::fs::create_dir_all(&desktop);
        let fname = format_timestamp_filename();
        let dest = transfer::unique_dest_path(&desktop, Path::new(&fname));
        match save_bgra_as_png(&crop, rw as u32, rh as u32, &dest) {
            Ok(()) => {
                win32::notify_shell_dir_updated(&desktop);
                self.sink.log(if is_zh() {
                    format!(
                        "[截图] ✓ 已保存截图 ({rw}×{rh}) 到桌面并复制：{}",
                        dest.display()
                    )
                } else {
                    format!(
                        "[Snip] ✓ Saved screenshot ({rw}x{rh}) to Desktop & clipboard: {}",
                        dest.display()
                    )
                });
                Some(dest)
            }
            Err(e) => {
                self.sink.log(if is_zh() {
                    format!("[截图] 保存 PNG 失败（已复制到剪贴板）：{e}")
                } else {
                    format!("[Snip] Failed saving PNG (copied to clipboard): {e}")
                });
                None
            }
        }
    }

    fn paint(&mut self, hwnd: isize) {
        self.compute_toolbar();
        unsafe {
            let mut ps: PAINTSTRUCT = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            if hdc == 0 {
                return;
            }
            let bdc = self.back_surf.dc;

            // 1. Dimmed frozen desktop backdrop
            let _ = BitBlt(bdc, 0, 0, self.vs_w, self.vs_h, self.dim_surf.dc, 0, 0, SRCCOPY);

            // 2. Crisp original selection + border + handles + WxH badge
            if let Some((rx, ry, rw, rh)) = self.normalized_selection() {
                let _ = BitBlt(bdc, rx, ry, rw, rh, self.orig_surf.dc, rx, ry, SRCCOPY);

                let border_w = self.s(2).max(2);
                let pen = CreatePen(PS_SOLID, border_w, rgb(14, 165, 233));
                let null_brush = GetStockObject(5); // HOLLOW_BRUSH
                let old_pen = SelectObject(bdc, pen);
                let old_br = SelectObject(bdc, null_brush);
                let _ = Rectangle(bdc, rx, ry, rx + rw, ry + rh);
                let _ = SelectObject(bdc, old_pen);
                let _ = SelectObject(bdc, old_br);
                let _ = DeleteObject(pen);

                // Corner & edge midpoint handles
                let hs = self.s(4).max(3);
                let handle_pen = CreatePen(PS_SOLID, 1, rgb(14, 165, 233));
                let handle_br = CreateSolidBrush(rgb(255, 255, 255));
                let op = SelectObject(bdc, handle_pen);
                let ob = SelectObject(bdc, handle_br);
                let mx = rx + rw / 2;
                let my = ry + rh / 2;
                for (hx, hy) in [
                    (rx, ry),
                    (mx, ry),
                    (rx + rw, ry),
                    (rx, my),
                    (rx + rw, my),
                    (rx, ry + rh),
                    (mx, ry + rh),
                    (rx + rw, ry + rh),
                ] {
                    let _ = Rectangle(bdc, hx - hs, hy - hs, hx + hs, hy + hs);
                }
                let _ = SelectObject(bdc, op);
                let _ = SelectObject(bdc, ob);
                let _ = DeleteObject(handle_pen);
                let _ = DeleteObject(handle_br);

                // Dimension pill badge
                let badge_w = self.s(112);
                let badge_h = self.s(24);
                let bx = rx.clamp(self.s(6), (self.vs_w - badge_w - self.s(6)).max(6));
                let by = if ry >= badge_h + self.s(8) {
                    ry - badge_h - self.s(6)
                } else {
                    ry + self.s(6)
                };
                let mut badge_rc = RECT {
                    left: bx,
                    top: by,
                    right: bx + badge_w,
                    bottom: by + badge_h,
                };
                let pill_br = CreateSolidBrush(rgb(15, 23, 42));
                let pill_pen = CreatePen(PS_SOLID, 1, rgb(56, 189, 248));
                let op = SelectObject(bdc, pill_pen);
                let ob = SelectObject(bdc, pill_br);
                let _ = RoundRect(
                    bdc,
                    badge_rc.left,
                    badge_rc.top,
                    badge_rc.right,
                    badge_rc.bottom,
                    self.s(8),
                    self.s(8),
                );
                let _ = SelectObject(bdc, op);
                let _ = SelectObject(bdc, ob);
                let _ = DeleteObject(pill_pen);
                let _ = DeleteObject(pill_br);

                let old_font = SelectObject(bdc, self.font_bold);
                let _ = SetBkMode(bdc, TRANSPARENT);
                let _ = SetTextColor(bdc, rgb(248, 250, 252));
                let dim_txt = to_wide(&format!("{rw} × {rh}"));
                let _ = DrawTextW(
                    bdc,
                    dim_txt.as_ptr(),
                    (dim_txt.len() - 1) as i32,
                    &mut badge_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );
                let _ = SelectObject(bdc, old_font);
            } else {
                // Top-center instruction banner before dragging
                let hint_w = self.s(640).min(self.vs_w - self.s(24));
                let hint_h = self.s(36);
                let hx = (self.vs_w - hint_w) / 2;
                let hy = self.s(22);
                let mut hint_rc = RECT {
                    left: hx,
                    top: hy,
                    right: hx + hint_w,
                    bottom: hy + hint_h,
                };
                let pill_br = CreateSolidBrush(rgb(15, 23, 42));
                let pill_pen = CreatePen(PS_SOLID, 1, rgb(56, 189, 248));
                let op = SelectObject(bdc, pill_pen);
                let ob = SelectObject(bdc, pill_br);
                let _ = RoundRect(
                    bdc,
                    hint_rc.left,
                    hint_rc.top,
                    hint_rc.right,
                    hint_rc.bottom,
                    self.s(10),
                    self.s(10),
                );
                let _ = SelectObject(bdc, op);
                let _ = SelectObject(bdc, ob);
                let _ = DeleteObject(pill_pen);
                let _ = DeleteObject(pill_br);

                let old_font = SelectObject(bdc, self.font_ui);
                let _ = SetBkMode(bdc, TRANSPARENT);
                let _ = SetTextColor(bdc, rgb(241, 245, 249));
                let hint = if is_zh() {
                    "拖选区域后：双击 / Enter 自动截图复制  |  Ctrl+S / 保存桌面 存PNG  |  Esc / 右键 取消"
                } else {
                    "Drag region -> Double-click / Enter to capture  |  Ctrl+S Save PNG  |  Esc Cancel"
                };
                let whint = to_wide(hint);
                let _ = DrawTextW(
                    bdc,
                    whint.as_ptr(),
                    (whint.len() - 1) as i32,
                    &mut hint_rc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );
                let _ = SelectObject(bdc, old_font);
            }

            // 3. Floating action toolbar
            if !self.buttons.is_empty() {
                let pad = self.s(6);
                let first = self.buttons.first().unwrap().rect;
                let last = self.buttons.last().unwrap().rect;
                let bar_rc = RECT {
                    left: first.left - pad,
                    top: first.top - pad,
                    right: last.right + pad,
                    bottom: last.bottom + pad,
                };
                let bar_br = CreateSolidBrush(rgb(15, 23, 42));
                let bar_pen = CreatePen(PS_SOLID, 1, rgb(71, 85, 105));
                let op = SelectObject(bdc, bar_pen);
                let ob = SelectObject(bdc, bar_br);
                let _ = RoundRect(
                    bdc,
                    bar_rc.left,
                    bar_rc.top,
                    bar_rc.right,
                    bar_rc.bottom,
                    self.s(10),
                    self.s(10),
                );
                let _ = SelectObject(bdc, op);
                let _ = SelectObject(bdc, ob);
                let _ = DeleteObject(bar_pen);
                let _ = DeleteObject(bar_br);

                let _ = SetBkMode(bdc, TRANSPARENT);
                for b in &self.buttons {
                    let hovered = self.hover_action == Some(b.action);
                    let (bg, fg, label, bold) = match b.action {
                        ToolbarAction::SaveDesktop => (
                            if hovered { rgb(22, 163, 74) } else { rgb(21, 128, 61) },
                            rgb(255, 255, 255),
                            if is_zh() { "保存桌面 (Ctrl+S)" } else { "Save PNG (Ctrl+S)" },
                            true,
                        ),
                        ToolbarAction::CopyClipboard => (
                            if hovered { rgb(14, 165, 233) } else { rgb(2, 132, 199) },
                            rgb(255, 255, 255),
                            if is_zh() { "复制 (Enter)" } else { "Copy (Enter)" },
                            true,
                        ),
                        ToolbarAction::FullSave => (
                            if hovered { rgb(51, 65, 85) } else { rgb(30, 41, 59) },
                            rgb(226, 232, 240),
                            if is_zh() { "全屏保存" } else { "Full Save" },
                            false,
                        ),
                        ToolbarAction::Cancel => (
                            if hovered { rgb(185, 28, 28) } else { rgb(51, 65, 85) },
                            rgb(248, 250, 252),
                            if is_zh() { "取消" } else { "Cancel" },
                            false,
                        ),
                    };
                    let bbr = CreateSolidBrush(bg);
                    let bpen = CreatePen(PS_SOLID, 1, bg);
                    let op = SelectObject(bdc, bpen);
                    let ob = SelectObject(bdc, bbr);
                    let _ = RoundRect(
                        bdc,
                        b.rect.left,
                        b.rect.top,
                        b.rect.right,
                        b.rect.bottom,
                        self.s(6),
                        self.s(6),
                    );
                    let _ = SelectObject(bdc, op);
                    let _ = SelectObject(bdc, ob);
                    let _ = DeleteObject(bpen);
                    let _ = DeleteObject(bbr);

                    let old_f = SelectObject(bdc, if bold { self.font_bold } else { self.font_ui });
                    let _ = SetTextColor(bdc, fg);
                    let mut trc = b.rect;
                    let wlbl = to_wide(label);
                    let _ = DrawTextW(
                        bdc,
                        wlbl.as_ptr(),
                        (wlbl.len() - 1) as i32,
                        &mut trc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                    let _ = SelectObject(bdc, old_f);
                }
            }

            // 4. Present offscreen backbuffer in one flicker-free BitBlt
            let _ = BitBlt(hdc, 0, 0, self.vs_w, self.vs_h, bdc, 0, 0, SRCCOPY);
            let _ = EndPaint(hwnd, &ps);
        }
    }
}

impl Drop for SnipSession {
    fn drop(&mut self) {
        win32::delete_gdi_object(self.font_ui);
        win32::delete_gdi_object(self.font_bold);
    }
}

thread_local! {
    static SNIP_STATE: RefCell<Option<SnipSession>> = const { RefCell::new(None) };
}

fn lparam_xy(lparam: isize) -> (i32, i32) {
    let x = (lparam & 0xFFFF) as u16 as i16 as i32;
    let y = ((lparam >> 16) & 0xFFFF) as u16 as i16 as i32;
    (x, y)
}

fn is_double_click_hit(
    prev_at: Instant,
    prev_pos: (i32, i32),
    now: Instant,
    cur_pos: (i32, i32),
    tol_px: i32,
) -> bool {
    now.duration_since(prev_at) <= Duration::from_millis(450)
        && (cur_pos.0 - prev_pos.0).abs() <= tol_px
        && (cur_pos.1 - prev_pos.1).abs() <= tol_px
}

fn execute_action_and_close(hwnd: isize, action: ToolbarAction) {
    let prev_fg = SNIP_STATE.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(st) = borrow.as_mut() else {
            return None;
        };
        if st.closing {
            return None;
        }
        st.closing = true;
        Some(st.prev_fg_hwnd)
    });
    let Some(prev_fg) = prev_fg else {
        return;
    };

    // 1. Transfer foreground focus back to the exact previous window BEFORE hiding (guaranteed foreground lock!),
    //    then hide overlay instantaneously (< 1 ms!) so the user's original page reappears immediately.
    unsafe {
        let _ = ReleaseCapture();
        if prev_fg != 0 && prev_fg != hwnd && IsWindow(prev_fg) != 0 {
            let _ = BringWindowToTop(prev_fg);
            let _ = SetForegroundWindow(prev_fg);
        }
        let _ = ShowWindow(hwnd, 0); // SW_HIDE
    }

    // 2. Commit screenshot copy / PNG save after the previous page is already restored
    SNIP_STATE.with(|cell| {
        if let Some(st) = cell.borrow().as_ref() {
            match action {
                ToolbarAction::SaveDesktop => {
                    let _ = st.commit_save_desktop(false);
                }
                ToolbarAction::CopyClipboard => {
                    let _ = st.commit_copy(false);
                }
                ToolbarAction::FullSave => {
                    let _ = st.commit_save_desktop(true);
                }
                ToolbarAction::Cancel => {}
            }
        }
    });

    // 3. Re-assert previous foreground window in case shell/clipboard touched Z-order, then destroy overlay
    unsafe {
        if prev_fg != 0 && prev_fg != hwnd && IsWindow(prev_fg) != 0 {
            let _ = SetForegroundWindow(prev_fg);
        }
        let _ = DestroyWindow(hwnd);
    }
}

unsafe extern "system" fn snip_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    match msg {
        win32::WM_ERASEBKGND => 1,
        win32::WM_SETCURSOR => {
            let cur = SNIP_STATE.with(|cell| {
                cell.borrow().as_ref().map(|st| {
                    if st.hover_action.is_some() {
                        st.cur_hand
                    } else {
                        st.cur_cross
                    }
                })
            });
            if let Some(c) = cur
                && c != 0
            {
                unsafe {
                    let _ = SetCursor(c);
                }
                return 1;
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        win32::WM_PAINT => {
            SNIP_STATE.with(|cell| {
                if let Some(st) = cell.borrow_mut().as_mut() {
                    st.paint(hwnd);
                }
            });
            0
        }
        WM_LBUTTONDOWN => {
            let (x, y) = lparam_xy(lparam);
            let hit = SNIP_STATE.with(|cell| cell.borrow().as_ref().and_then(|st| st.hit_toolbar(x, y)));
            if let Some(action) = hit {
                execute_action_and_close(hwnd, action);
                return 0;
            }
            // Manual double-click fallback (450ms / ±12px DPI-scaled) so double-click ALWAYS triggers
            // reliably even over 4K Remote Desktop SendInput jitter!
            let now = Instant::now();
            let is_dbl = SNIP_STATE.with(|cell| {
                cell.borrow()
                    .as_ref()
                    .map(|st| {
                        st.is_recent_double_click(x, y, now)
                            && (st.is_in_selection(x, y) || st.sel_rect.is_none())
                    })
                    .unwrap_or(false)
            });
            if is_dbl {
                execute_action_and_close(hwnd, ToolbarAction::CopyClipboard);
                return 0;
            }

            // Do NOT clear existing selection on mouse-down — only start a new drag once pointer moves >= 4px!
            SNIP_STATE.with(|cell| {
                if let Some(st) = cell.borrow_mut().as_mut() {
                    st.mouse_down = true;
                    st.down_x = x;
                    st.down_y = y;
                    st.dragging = false;
                    st.prev_sel_before_drag = st.sel_rect;
                    st.hover_action = None;
                }
            });
            unsafe {
                let _ = SetCapture(hwnd);
            }
            0
        }
        WM_MOUSEMOVE => {
            let (x, y) = lparam_xy(lparam);
            let need_repaint = SNIP_STATE.with(|cell| {
                if let Some(st) = cell.borrow_mut().as_mut() {
                    if st.mouse_down {
                        let cx = x.clamp(0, st.vs_w);
                        let cy = y.clamp(0, st.vs_h);
                        if !st.dragging && ((cx - st.down_x).abs() >= 4 || (cy - st.down_y).abs() >= 4)
                        {
                            st.dragging = true;
                            st.last_click_at = None;
                        }
                        if st.dragging {
                            st.sel_rect = st.rect_from_drag(st.down_x, st.down_y, cx, cy);
                            true
                        } else {
                            false
                        }
                    } else {
                        let next_hover = st.hit_toolbar(x, y);
                        if next_hover != st.hover_action {
                            st.hover_action = next_hover;
                            true
                        } else {
                            false
                        }
                    }
                } else {
                    false
                }
            });
            if need_repaint {
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_LBUTTONUP => {
            let (x, y) = lparam_xy(lparam);
            let need_repaint = SNIP_STATE.with(|cell| {
                if let Some(st) = cell.borrow_mut().as_mut() {
                    if st.mouse_down {
                        st.mouse_down = false;
                        if st.dragging {
                            st.dragging = false;
                            let cx = x.clamp(0, st.vs_w);
                            let cy = y.clamp(0, st.vs_h);
                            let next = st
                                .rect_from_drag(st.down_x, st.down_y, cx, cy)
                                .filter(|&(_, _, rw, rh)| rw >= 4 && rh >= 4);
                            st.sel_rect = next.or(st.prev_sel_before_drag);
                            st.last_click_at = None;
                            true
                        } else {
                            // Pure click without dragging (e.g. Click #1 of a double-click):
                            // keep existing selection intact and arm double-click timer!
                            st.last_click_at = Some(Instant::now());
                            st.last_click_pos = (x, y);
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                }
            });
            unsafe {
                let _ = ReleaseCapture();
                if need_repaint {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_LBUTTONDBLCLK => {
            let (x, y) = lparam_xy(lparam);
            let hit_bar = SNIP_STATE.with(|cell| {
                cell.borrow()
                    .as_ref()
                    .and_then(|st| st.hit_toolbar(x, y))
            });
            if let Some(action) = hit_bar {
                execute_action_and_close(hwnd, action);
                return 0;
            }
            let should_finish = SNIP_STATE.with(|cell| {
                cell.borrow()
                    .as_ref()
                    .map(|st| st.is_in_selection(x, y) || st.sel_rect.is_none())
                    .unwrap_or(false)
            });
            if should_finish {
                execute_action_and_close(hwnd, ToolbarAction::CopyClipboard);
            }
            0
        }
        WM_CAPTURECHANGED => {
            SNIP_STATE.with(|cell| {
                if let Some(st) = cell.borrow_mut().as_mut() {
                    st.mouse_down = false;
                    st.dragging = false;
                }
            });
            0
        }
        WM_RBUTTONDOWN | WM_RBUTTONUP => {
            if msg == WM_RBUTTONUP {
                execute_action_and_close(hwnd, ToolbarAction::Cancel);
            }
            0
        }
        WM_KEYDOWN => {
            let ctrl_held = unsafe { (GetAsyncKeyState(VK_CONTROL_KEY) as u16 & 0x8000) != 0 };
            match wparam {
                VK_ESCAPE => execute_action_and_close(hwnd, ToolbarAction::Cancel),
                VK_RETURN => execute_action_and_close(hwnd, ToolbarAction::CopyClipboard),
                0x53 => {
                    // 'S' or Ctrl+S -> Save PNG to Desktop + Copy to Clipboard
                    execute_action_and_close(hwnd, ToolbarAction::SaveDesktop);
                }
                0x43 if ctrl_held => {
                    // Ctrl+C -> Copy to Clipboard
                    execute_action_and_close(hwnd, ToolbarAction::CopyClipboard);
                }
                0x41 if ctrl_held => {
                    // Ctrl+A -> Select entire screen
                    SNIP_STATE.with(|cell| {
                        if let Some(st) = cell.borrow_mut().as_mut() {
                            st.mouse_down = false;
                            st.dragging = false;
                            st.sel_rect = Some((0, 0, st.vs_w, st.vs_h));
                        }
                    });
                    unsafe {
                        let _ = InvalidateRect(hwnd, null(), 0);
                    }
                }
                _ => {}
            }
            0
        }
        win32::WM_DESTROY => {
            unsafe {
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Launch the interactive `Ctrl+Alt+A` region screenshot overlay in a dedicated UI thread.
/// Safe to call from `client.rs` (both `SYSTEM` service and normal user mode).
pub fn launch_screenshot_overlay(sink: EventSink) {
    if SNIP_ACTIVE.swap(true, Ordering::AcqRel) {
        return;
    }
    let spawned = thread::Builder::new()
        .name("snip-overlay".into())
        .spawn(move || {
            run_overlay_blocking(sink);
            SNIP_ACTIVE.store(false, Ordering::Release);
        });
    if spawned.is_err() {
        SNIP_ACTIVE.store(false, Ordering::Release);
    }
}

/// Blocking entrypoint (also used by `rust-kvm snip` CLI command).
pub fn run_overlay_blocking(sink: EventSink) {
    win32::enable_per_monitor_dpi();
    let _ = win32::sync_thread_to_input_desktop();

    let vs = win32::virtual_screen();
    if vs.width <= 0 || vs.height <= 0 {
        return;
    }

    let screen_dc = unsafe { GetDC(0) };
    if screen_dc == 0 {
        return;
    }

    let Some(orig_surf) = GdiSurface::create(screen_dc, vs.width, vs.height) else {
        unsafe {
            let _ = ReleaseDC(0, screen_dc);
        }
        return;
    };
    let Some(dim_surf) = GdiSurface::create(screen_dc, vs.width, vs.height) else {
        unsafe {
            let _ = ReleaseDC(0, screen_dc);
        }
        return;
    };
    let Some(back_surf) = GdiSurface::create(screen_dc, vs.width, vs.height) else {
        unsafe {
            let _ = ReleaseDC(0, screen_dc);
        }
        return;
    };

    // Freeze entire virtual screen into orig_surf in one native BitBlt
    unsafe {
        let _ = BitBlt(
            orig_surf.dc,
            0,
            0,
            vs.width,
            vs.height,
            screen_dc,
            vs.left,
            vs.top,
            SRCCOPY | CAPTUREBLT,
        );
        let _ = ReleaseDC(0, screen_dc);
    }

    let byte_len = (vs.width as usize) * (vs.height as usize) * 4;
    let orig_slice = unsafe { std::slice::from_raw_parts_mut(orig_surf.bits, byte_len) };
    let dim_slice = unsafe { std::slice::from_raw_parts_mut(dim_surf.bits, byte_len) };
    for (o, d) in orig_slice.chunks_exact_mut(4).zip(dim_slice.chunks_exact_mut(4)) {
        o[3] = 0xFF;
        // Fast ~47% brightness dimmed backdrop
        d[0] = (o[0] >> 1).saturating_sub(o[0] >> 5);
        d[1] = (o[1] >> 1).saturating_sub(o[1] >> 5);
        d[2] = (o[2] >> 1).saturating_sub(o[2] >> 5);
        d[3] = 0xFF;
    }
    let orig_bgra = orig_slice.to_vec();

    let hinst = win32::current_module_handle();
    let wclass = to_wide(SNIP_CLASS);
    let cur_cross = unsafe { LoadCursorW(0, IDC_CROSS as *const u16) };
    let cur_hand = unsafe { LoadCursorW(0, IDC_HAND as *const u16) };

    unsafe {
        let mut wc: WNDCLASSEXW = zeroed();
        wc.cb_size = size_of::<WNDCLASSEXW>() as u32;
        wc.style = CS_DBLCLKS;
        wc.lpfn_wnd_proc = Some(snip_wnd_proc);
        wc.h_instance = hinst;
        wc.h_cursor = cur_cross;
        wc.lpsz_class_name = wclass.as_ptr();
        let _ = RegisterClassExW(&wc);
    }

    // Remember the active window/page BEFORE creating the snip overlay so closing restores it cleanly!
    let prev_fg_hwnd = unsafe { GetForegroundWindow() };

    let wtitle = to_wide("RustKVM Snip");
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            wclass.as_ptr(),
            wtitle.as_ptr(),
            WS_POPUP | WS_VISIBLE,
            vs.left,
            vs.top,
            vs.width,
            vs.height,
            0,
            0,
            hinst,
            null_mut(),
        )
    };
    if hwnd == 0 {
        return;
    }

    let dpi = win32::window_dpi(hwnd).max(96);
    let s = |v: i32| -> i32 { (v * dpi + 48) / 96 };
    let font_ui = win32::create_font("Segoe UI", s(13), 400);
    let font_bold = win32::create_font("Segoe UI", s(13), 600);

    SNIP_STATE.with(|cell| {
        *cell.borrow_mut() = Some(SnipSession {
            vs_w: vs.width,
            vs_h: vs.height,
            dpi,
            prev_fg_hwnd,
            closing: false,
            orig_surf,
            dim_surf,
            back_surf,
            orig_bgra,
            font_ui,
            font_bold,
            cur_cross,
            cur_hand,
            mouse_down: false,
            down_x: 0,
            down_y: 0,
            dragging: false,
            sel_rect: None,
            prev_sel_before_drag: None,
            last_click_at: None,
            last_click_pos: (0, 0),
            hover_action: None,
            buttons: Vec::new(),
            sink,
        });
    });

    unsafe {
        let _ = SetForegroundWindow(hwnd);
        let _ = SetFocus(hwnd);
        let _ = InvalidateRect(hwnd, null(), 0);
    }

    let mut msg: win32::MSG = unsafe { zeroed() };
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

    SNIP_STATE.with(|cell| {
        *cell.borrow_mut() = None;
    });
}

const MOD_BIT_LCTRL: u8 = 1 << 0;
const MOD_BIT_RCTRL: u8 = 1 << 1;
const MOD_BIT_LALT: u8 = 1 << 2;
const MOD_BIT_RALT: u8 = 1 << 3;
const MOD_BIT_LSHIFT: u8 = 1 << 4;
const MOD_BIT_RSHIFT: u8 = 1 << 5;
const MOD_BIT_LWIN: u8 = 1 << 6;
const MOD_BIT_RWIN: u8 = 1 << 7;
const MOD_CTRL_MASK: u8 = MOD_BIT_LCTRL | MOD_BIT_RCTRL;
const MOD_ALT_MASK: u8 = MOD_BIT_LALT | MOD_BIT_RALT;
const MOD_SHIFT_OR_WIN_MASK: u8 = MOD_BIT_LSHIFT | MOD_BIT_RSHIFT | MOD_BIT_LWIN | MOD_BIT_RWIN;

static SNIP_HOOK_HHK: AtomicIsize = AtomicIsize::new(0);
static SNIP_HOOK_TID: AtomicU32 = AtomicU32::new(0);
static SNIP_HOOK_MODS: AtomicU8 = AtomicU8::new(0);
static SNIP_HOOK_A_HELD: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SnipKeyDecision {
    PassThrough,
    SuppressRepeat,
    TriggerSnip,
}

fn update_snip_mod_mask(mask: &AtomicU8, vk: u16, down: bool) -> u8 {
    let bits = match vk {
        win32::VK_LCONTROL => MOD_BIT_LCTRL,
        win32::VK_RCONTROL => MOD_BIT_RCTRL,
        win32::VK_CONTROL => MOD_CTRL_MASK,
        win32::VK_LMENU => MOD_BIT_LALT,
        win32::VK_RMENU => MOD_BIT_RALT,
        win32::VK_MENU => MOD_ALT_MASK,
        win32::VK_LSHIFT => MOD_BIT_LSHIFT,
        win32::VK_RSHIFT => MOD_BIT_RSHIFT,
        win32::VK_LWIN => MOD_BIT_LWIN,
        win32::VK_RWIN => MOD_BIT_RWIN,
        _ => return mask.load(Ordering::Acquire),
    };
    if down {
        mask.fetch_or(bits, Ordering::AcqRel) | bits
    } else {
        mask.fetch_and(!bits, Ordering::AcqRel) & !bits
    }
}

/// Pure, lock-free decision logic for the Laptop local physical `Ctrl+Alt+A` listener:
/// - Always ignores injected / `RUST_KVM_EXTRA_INFO` events so Host-forwarded keys are never
///   double-handled (those go exclusively through `client.rs`).
/// - Yields 100% to WeChat (`PassThrough`) whenever WeChat (`WeChat.exe`/`Weixin.exe`) is running.
/// - Triggers RustKVM's screenshot overlay only when WeChat is NOT running and no overlay is active.
#[allow(clippy::too_many_arguments)]
fn eval_snip_hook_key(
    vk: u16,
    flags: u32,
    extra_info: usize,
    is_down: bool,
    is_up: bool,
    mod_mask: &AtomicU8,
    a_held: &AtomicBool,
    wechat_running: bool,
    snip_active: bool,
) -> SnipKeyDecision {
    if (flags & win32::LLKHF_INJECTED) != 0 || extra_info == win32::RUST_KVM_EXTRA_INFO {
        return SnipKeyDecision::PassThrough;
    }

    let mods = update_snip_mod_mask(mod_mask, vk, is_down && !is_up);

    if vk == b'A' as u16 {
        if is_up {
            return if a_held.swap(false, Ordering::AcqRel) {
                SnipKeyDecision::SuppressRepeat
            } else {
                SnipKeyDecision::PassThrough
            };
        }
        if is_down {
            let ctrl = (mods & MOD_CTRL_MASK) != 0;
            let alt = (mods & MOD_ALT_MASK) != 0;
            let shift_or_win = (mods & MOD_SHIFT_OR_WIN_MASK) != 0;
            if ctrl && alt && !shift_or_win {
                if wechat_running || snip_active {
                    return SnipKeyDecision::PassThrough;
                }
                if a_held.swap(true, Ordering::AcqRel) {
                    return SnipKeyDecision::SuppressRepeat;
                }
                return SnipKeyDecision::TriggerSnip;
            }
        }
    }

    SnipKeyDecision::PassThrough
}

unsafe extern "system" fn snip_kbd_hook_proc(code: i32, wparam: usize, lparam: isize) -> isize {
    let hhk = SNIP_HOOK_HHK.load(Ordering::Acquire);
    if code < 0 {
        return unsafe { win32::CallNextHookEx(hhk, code, wparam, lparam) };
    }
    let kb = unsafe { *(lparam as *const win32::KBDLLHOOKSTRUCT) };
    let vk = kb.vk_code as u16;
    let is_down = wparam == win32::WM_KEYDOWN || wparam == win32::WM_SYSKEYDOWN;
    let is_up = wparam == win32::WM_KEYUP || wparam == win32::WM_SYSKEYUP;

    // Strictly lock-free 1ns cached check — NEVER enumerate processes inside WH_KEYBOARD_LL!
    let wechat_running = win32::is_wechat_running_cached();
    let snip_active = SNIP_ACTIVE.load(Ordering::Acquire);

    match eval_snip_hook_key(
        vk,
        kb.flags,
        kb.dw_extra_info,
        is_down,
        is_up,
        &SNIP_HOOK_MODS,
        &SNIP_HOOK_A_HELD,
        wechat_running,
        snip_active,
    ) {
        SnipKeyDecision::PassThrough => unsafe { win32::CallNextHookEx(hhk, code, wparam, lparam) },
        SnipKeyDecision::SuppressRepeat => 1,
        SnipKeyDecision::TriggerSnip => {
            // Self-heal stale modifier mask if a prior Ctrl/Alt key-up was lost across UAC/Secure Desktop
            let live_ctrl = win32::get_async_key_state(win32::VK_CONTROL);
            let live_alt = win32::get_async_key_state(win32::VK_MENU);
            if !live_ctrl || !live_alt {
                if !live_ctrl {
                    SNIP_HOOK_MODS.fetch_and(!MOD_CTRL_MASK, Ordering::AcqRel);
                }
                if !live_alt {
                    SNIP_HOOK_MODS.fetch_and(!MOD_ALT_MASK, Ordering::AcqRel);
                }
                SNIP_HOOK_A_HELD.store(false, Ordering::Release);
                return unsafe { win32::CallNextHookEx(hhk, code, wparam, lparam) };
            }
            let tid = SNIP_HOOK_TID.load(Ordering::Acquire);
            if tid != 0 {
                unsafe {
                    let _ = win32::PostThreadMessageW(tid, WM_APP_SNIP_TRIGGER, 0, 0);
                }
            }
            1
        }
    }
}

/// RAII non-exclusive `WH_KEYBOARD_LL` listener for `Ctrl+Alt+A` on the Laptop's physical keyboard.
///
/// Unlike `RegisterHotKey`, this NEVER claims the global `Ctrl+Alt+A` hotkey slot, so WeChat
/// (`WeChat.exe` / `Weixin.exe`) can start before or after RustKVM with zero hotkey conflicts and
/// always takes priority whenever it is running!
pub struct HotkeyGuard {
    stop: Arc<AtomicBool>,
    tid: Arc<AtomicU32>,
    handle: Option<thread::JoinHandle<()>>,
}

impl HotkeyGuard {
    pub fn start(parent_shutdown: Arc<AtomicBool>, sink: EventSink) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let tid = Arc::new(AtomicU32::new(0));
        let (ready_tx, ready_rx) = mpsc::sync_channel::<()>(1);
        let t_stop = Arc::clone(&stop);
        let t_tid = Arc::clone(&tid);
        let handle = thread::Builder::new()
            .name("snip-hotkey".into())
            .spawn(move || {
                // Bind to the active interactive input desktop BEFORE touching User32's message
                // queue (`PeekMessageW`), otherwise `SetThreadDesktop` can fail with ERROR_BUSY (170)
                // when launched inside the Session-1 SYSTEM service!
                let _ = win32::sync_thread_to_input_desktop();
                // Force creation of this thread's message queue BEFORE publishing `tid`, so Drop's
                // `PostThreadMessageW(WM_QUIT)` is guaranteed never to race with queue startup.
                win32::pump_sent_messages_once();
                let my_tid = unsafe { win32::GetCurrentThreadId() };
                t_tid.store(my_tid, Ordering::Release);
                let _ = ready_tx.send(());

                if t_stop.load(Ordering::Acquire) || parent_shutdown.load(Ordering::Acquire) {
                    return;
                }

                let _ = win32::refresh_wechat_running_cache();

                SNIP_HOOK_MODS.store(0, Ordering::Release);
                SNIP_HOOK_A_HELD.store(false, Ordering::Release);
                SNIP_HOOK_TID.store(my_tid, Ordering::Release);

                let hmod = win32::current_module_handle();
                let mut hhk = unsafe {
                    win32::SetWindowsHookExW(win32::WH_KEYBOARD_LL, snip_kbd_hook_proc, hmod, 0)
                };
                if hhk == 0 {
                    for _ in 0..3 {
                        if t_stop.load(Ordering::Acquire) || parent_shutdown.load(Ordering::Acquire)
                        {
                            SNIP_HOOK_TID.store(0, Ordering::Release);
                            return;
                        }
                        thread::sleep(Duration::from_millis(800));
                        let _ = win32::sync_thread_to_input_desktop();
                        hhk = unsafe {
                            win32::SetWindowsHookExW(
                                win32::WH_KEYBOARD_LL,
                                snip_kbd_hook_proc,
                                hmod,
                                0,
                            )
                        };
                        if hhk != 0 {
                            break;
                        }
                    }
                    if hhk == 0 {
                        SNIP_HOOK_TID.store(0, Ordering::Release);
                        return;
                    }
                }
                SNIP_HOOK_HHK.store(hhk, Ordering::Release);

                let timer_id = win32::set_thread_timer(1000);

                sink.log(if is_zh() {
                    "[截图] 已启用零冲突 Ctrl+Alt+A 截图监听（检测到微信运行时自动优先让位给微信）。"
                } else {
                    "[Snip] Non-exclusive Ctrl+Alt+A screenshot listener active (automatically yields to WeChat)."
                });

                let mut msg: win32::MSG = unsafe { zeroed() };
                while !t_stop.load(Ordering::Acquire) && !parent_shutdown.load(Ordering::Acquire) {
                    let ret = unsafe { win32::GetMessageW(&mut msg, 0, 0, 0) };
                    if ret <= 0 {
                        break;
                    }
                    if msg.message == win32::WM_TIMER {
                        let _ = win32::refresh_wechat_running_cache();
                    } else if msg.message == WM_APP_SNIP_TRIGGER {
                        // Secondary live check on this non-hook thread catches WeChat launched
                        // within the last <1s cache interval and yields gracefully.
                        if !win32::is_wechat_running_now() {
                            launch_screenshot_overlay(sink.clone());
                        }
                    }
                }

                win32::kill_thread_timer(timer_id);
                SNIP_HOOK_HHK.store(0, Ordering::Release);
                SNIP_HOOK_TID.store(0, Ordering::Release);
                SNIP_HOOK_MODS.store(0, Ordering::Release);
                SNIP_HOOK_A_HELD.store(false, Ordering::Release);
                unsafe {
                    let _ = win32::UnhookWindowsHookEx(hhk);
                }
            })
            .ok();

        if handle.is_some() {
            let _ = ready_rx.recv_timeout(Duration::from_secs(2));
        }

        Self { stop, tid, handle }
    }
}

impl Drop for HotkeyGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let tid = self.tid.load(Ordering::Acquire);
        if tid != 0 {
            unsafe {
                let _ = win32::PostThreadMessageW(tid, win32::WM_QUIT, 0, 0);
            }
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crop_and_dib_conversion() {
        // 4x3 image with distinct BGR values per pixel
        let mut src = vec![0u8; 4 * 3 * 4];
        for y in 0..3 {
            for x in 0..4 {
                let i = (y * 4 + x) * 4;
                src[i] = (x * 40) as u8;
                src[i + 1] = (y * 70) as u8;
                src[i + 2] = 200;
                src[i + 3] = 0; // alpha gets normalized to 0xFF
            }
        }
        let crop = crop_bgra_rect(&src, 4, 3, 1, 1, 2, 2).unwrap();
        assert_eq!(crop.len(), 2 * 2 * 4);
        assert_eq!(&crop[0..4], &[40, 70, 200, 255]);
        assert_eq!(&crop[12..16], &[80, 140, 200, 255]);

        let dib = bgra_to_cf_dib(&crop, 2, 2).unwrap();
        assert_eq!(dib.len(), 40 + 16);
        // Bottom-up DIB: first pixel in DIB payload is bottom-left row (y=1, x=0 of crop -> src x=1, y=2)
        assert_eq!(&dib[40..44], &[40, 140, 200, 255]);
    }

    #[test]
    fn test_save_bgra_png_creates_valid_png_file() {
        let w = 64u32;
        let h = 48u32;
        let mut bgra = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let off = ((y * w + x) * 4) as usize;
                bgra[off] = (x * 4) as u8;
                bgra[off + 1] = (y * 5) as u8;
                bgra[off + 2] = 180;
                bgra[off + 3] = 255;
            }
        }
        let path = std::env::temp_dir().join("rkvm_snip_unit_test.png");
        let _ = std::fs::remove_file(&path);
        save_bgra_as_png(&bgra, w, h, &path).expect("GDI+ PNG save should succeed");

        let bytes = std::fs::read(&path).expect("PNG file should exist");
        assert!(bytes.len() > 33, "PNG too small: {}", bytes.len());
        // Exact 8-byte PNG signature
        assert_eq!(&bytes[0..8], &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        // IHDR chunk width/height big-endian at offsets 16..24
        let png_w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let png_h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        assert_eq!((png_w, png_h), (w, h));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_timestamp_filename_format() {
        let name = format_timestamp_filename();
        assert!(name.starts_with("Screenshot_"));
        assert!(name.ends_with(".png"));
        assert_eq!(name.len(), "Screenshot_YYYYMMDD_HHMMSS.png".len());
    }

    #[test]
    fn test_double_click_hit_tolerance() {
        let t0 = Instant::now();
        assert!(is_double_click_hit(
            t0,
            (500, 400),
            t0 + Duration::from_millis(220),
            (506, 396),
            12
        ));
        assert!(!is_double_click_hit(
            t0,
            (500, 400),
            t0 + Duration::from_millis(600),
            (500, 400),
            12
        ));
        assert!(!is_double_click_hit(
            t0,
            (500, 400),
            t0 + Duration::from_millis(100),
            (540, 400),
            12
        ));
    }

    #[test]
    fn test_snip_hotkey_yields_to_wechat_and_ignores_injected() {
        let mods = AtomicU8::new(0);
        let a_held = AtomicBool::new(false);

        // 1. Injected / RUST_KVM_EXTRA_INFO events MUST pass through untouched and never mutate mods
        assert_eq!(
            eval_snip_hook_key(
                win32::VK_LCONTROL,
                win32::LLKHF_INJECTED,
                0,
                true,
                false,
                &mods,
                &a_held,
                false,
                false,
            ),
            SnipKeyDecision::PassThrough
        );
        assert_eq!(mods.load(Ordering::Acquire), 0);
        assert_eq!(
            eval_snip_hook_key(
                win32::VK_LMENU,
                0,
                win32::RUST_KVM_EXTRA_INFO,
                true,
                false,
                &mods,
                &a_held,
                false,
                false,
            ),
            SnipKeyDecision::PassThrough
        );
        assert_eq!(mods.load(Ordering::Acquire), 0);

        // 2. Physical LCtrl + LAlt + A while WeChat is running -> MUST yield (PassThrough)
        assert_eq!(
            eval_snip_hook_key(win32::VK_LCONTROL, 0, 0, true, false, &mods, &a_held, true, false),
            SnipKeyDecision::PassThrough
        );
        assert_eq!(
            eval_snip_hook_key(win32::VK_LMENU, 0, 0, true, false, &mods, &a_held, true, false),
            SnipKeyDecision::PassThrough
        );
        assert_eq!(
            eval_snip_hook_key(b'A' as u16, 0, 0, true, false, &mods, &a_held, true, false),
            SnipKeyDecision::PassThrough
        );
        assert!(!a_held.load(Ordering::Acquire));

        // 3. Same Ctrl+Alt+A when WeChat is NOT running -> TriggerSnip once, suppress auto-repeat,
        //    and swallow matching key-up
        assert_eq!(
            eval_snip_hook_key(b'A' as u16, 0, 0, true, false, &mods, &a_held, false, false),
            SnipKeyDecision::TriggerSnip
        );
        assert_eq!(
            eval_snip_hook_key(b'A' as u16, 0, 0, true, false, &mods, &a_held, false, false),
            SnipKeyDecision::SuppressRepeat
        );
        assert_eq!(
            eval_snip_hook_key(b'A' as u16, 0, 0, false, true, &mods, &a_held, false, false),
            SnipKeyDecision::SuppressRepeat
        );
        assert!(!a_held.load(Ordering::Acquire));

        // 4. Already-active overlay or extra Shift/Win modifier -> PassThrough
        assert_eq!(
            eval_snip_hook_key(b'A' as u16, 0, 0, true, false, &mods, &a_held, false, true),
            SnipKeyDecision::PassThrough
        );
        let _ = eval_snip_hook_key(win32::VK_LSHIFT, 0, 0, true, false, &mods, &a_held, false, false);
        assert_eq!(
            eval_snip_hook_key(b'A' as u16, 0, 0, true, false, &mods, &a_held, false, false),
            SnipKeyDecision::PassThrough
        );
        let _ = eval_snip_hook_key(win32::VK_LSHIFT, 0, 0, false, true, &mods, &a_held, false, false);

        // 5. Independent left/right Ctrl release: releasing LCtrl while RCtrl is held keeps Ctrl active
        let _ = eval_snip_hook_key(win32::VK_RCONTROL, 0, 0, true, false, &mods, &a_held, false, false);
        let _ = eval_snip_hook_key(win32::VK_LCONTROL, 0, 0, false, true, &mods, &a_held, false, false);
        assert_eq!(
            eval_snip_hook_key(b'A' as u16, 0, 0, true, false, &mods, &a_held, false, false),
            SnipKeyDecision::TriggerSnip
        );
        let _ = eval_snip_hook_key(b'A' as u16, 0, 0, false, true, &mods, &a_held, false, false);
        let _ = eval_snip_hook_key(win32::VK_RCONTROL, 0, 0, false, true, &mods, &a_held, false, false);
        let _ = eval_snip_hook_key(win32::VK_LMENU, 0, 0, false, true, &mods, &a_held, false, false);
        assert_eq!(mods.load(Ordering::Acquire), 0);
    }

    #[test]
    fn test_hotkey_guard_starts_and_stops_cleanly() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let guard = HotkeyGuard::start(Arc::clone(&shutdown), EventSink::cli());
        drop(guard);
        assert_eq!(SNIP_HOOK_HHK.load(Ordering::Acquire), 0);
        assert_eq!(SNIP_HOOK_TID.load(Ordering::Acquire), 0);
    }
}
