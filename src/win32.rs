//! Minimal, compile-time-verified Windows x64 FFI layer for low-level hooks,
//! SendInput injection, DPI-aware virtual desktop queries, cursor hiding, and clipboard sync.

#![cfg(windows)]
#![allow(dead_code)]

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::thread;
use std::time::Duration;

use crate::protocol::MouseButton;

pub const RUST_KVM_EXTRA_INFO: usize = 0x524B_564D; // "RKVM"

// Hook types
pub const WH_KEYBOARD_LL: i32 = 13;
pub const WH_MOUSE_LL: i32 = 14;

// Mouse messages
pub const WM_MOUSEMOVE: usize = 0x0200;
pub const WM_LBUTTONDOWN: usize = 0x0201;
pub const WM_LBUTTONUP: usize = 0x0202;
pub const WM_RBUTTONDOWN: usize = 0x0204;
pub const WM_RBUTTONUP: usize = 0x0205;
pub const WM_MBUTTONDOWN: usize = 0x0207;
pub const WM_MBUTTONUP: usize = 0x0208;
pub const WM_MOUSEWHEEL: usize = 0x020A;
pub const WM_XBUTTONDOWN: usize = 0x020B;
pub const WM_XBUTTONUP: usize = 0x020C;
pub const WM_MOUSEHWHEEL: usize = 0x020E;

// Keyboard messages
pub const WM_KEYDOWN: usize = 0x0100;
pub const WM_KEYUP: usize = 0x0101;
pub const WM_SYSKEYDOWN: usize = 0x0104;
pub const WM_SYSKEYUP: usize = 0x0105;

// Window messages
pub const WM_DESTROY: u32 = 0x0002;
pub const WM_MOVE: u32 = 0x0003;
pub const WM_SIZE: u32 = 0x0005;
pub const WM_SETFOCUS: u32 = 0x0007;
pub const WM_KILLFOCUS: u32 = 0x0008;
pub const WM_PAINT: u32 = 0x000F;
pub const WM_CLOSE: u32 = 0x0010;
pub const WM_QUIT: u32 = 0x0012;
pub const WM_ERASEBKGND: u32 = 0x0014;
pub const WM_SETCURSOR: u32 = 0x0020;
pub const WM_DRAWITEM: u32 = 0x002B;
pub const WM_SETFONT: u32 = 0x0030;
pub const WM_NCLBUTTONDOWN: u32 = 0x00A1;
pub const WM_COMMAND: u32 = 0x0111;
pub const WM_SYSCOMMAND: u32 = 0x0112;
pub const WM_TIMER: u32 = 0x0113;
pub const WM_CTLCOLOREDIT: u32 = 0x0133;
pub const WM_CTLCOLORBTN: u32 = 0x0135;
pub const WM_CTLCOLORSTATIC: u32 = 0x0138;
pub const WM_LBUTTONDBLCLK: u32 = 0x0203;
pub const WM_RBUTTONUP_MSG: u32 = 0x0205;
pub const WM_EXITSIZEMOVE: u32 = 0x0232;
pub const WM_DROPFILES: u32 = 0x0233;
pub const WM_POWERBROADCAST: u32 = 0x0218;
pub const WM_MOUSELEAVE: u32 = 0x02A3;
pub const WM_NCHITTEST: u32 = 0x0084;
pub const WM_NCLBUTTONDBLCLK: u32 = 0x00A3;
pub const WM_MOUSEMOVE_MSG: u32 = 0x0200;
pub const WM_LBUTTONDOWN_MSG: u32 = 0x0201;
pub const WM_LBUTTONUP_MSG: u32 = 0x0202;
pub const WS_POPUP: u32 = 0x8000_0000;
pub const WM_APP: u32 = 0x8000;
pub const HTTRANSPARENT: isize = -1;

pub const SC_MINIMIZE: usize = 0xF020;

// Window styles
pub const WS_OVERLAPPED: u32 = 0x0000_0000;
pub const WS_CAPTION: u32 = 0x00C0_0000;
pub const WS_SYSMENU: u32 = 0x0008_0000;
pub const WS_THICKFRAME: u32 = 0x0004_0000;
pub const WS_MINIMIZEBOX: u32 = 0x0002_0000;
pub const WS_MAXIMIZEBOX: u32 = 0x0001_0000;
pub const WS_OVERLAPPEDWINDOW: u32 =
    WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX;
pub const WS_MAXIMIZE: u32 = 0x0100_0000;
pub const WS_CLIPCHILDREN: u32 = 0x0200_0000;
pub const WS_CLIPSIBLINGS: u32 = 0x0400_0000;
pub const WS_DISABLED: u32 = 0x0800_0000;
pub const WS_VISIBLE: u32 = 0x1000_0000;
pub const WS_CHILD: u32 = 0x4000_0000;
pub const WS_TABSTOP: u32 = 0x0001_0000;
pub const WS_GROUP: u32 = 0x0002_0000;
pub const WS_VSCROLL: u32 = 0x0020_0000;
pub const WS_EX_CLIENTEDGE: u32 = 0x0000_0200;

// Button styles & messages
pub const BS_PUSHBUTTON: u32 = 0x0000_0000;
pub const BS_DEFPUSHBUTTON: u32 = 0x0000_0001;
pub const BS_AUTOCHECKBOX: u32 = 0x0000_0003;
pub const BS_AUTORADIOBUTTON: u32 = 0x0000_0009;
pub const BS_GROUPBOX: u32 = 0x0000_0007;
pub const BS_OWNERDRAW: u32 = 0x0000_000B;
pub const BM_GETCHECK: u32 = 0x00F0;
pub const BM_SETCHECK: u32 = 0x00F1;
pub const BST_UNCHECKED: usize = 0;
pub const BST_CHECKED: usize = 1;
pub const BN_CLICKED: u16 = 0;

// Edit styles & messages
pub const ES_MULTILINE: u32 = 0x0004;
pub const ES_PASSWORD: u32 = 0x0020;
pub const ES_AUTOVSCROLL: u32 = 0x0040;
pub const ES_AUTOHSCROLL: u32 = 0x0080;
pub const ES_READONLY: u32 = 0x0800;
pub const ES_NUMBER: u32 = 0x2000;
pub const EM_SETSEL: u32 = 0x00B1;
pub const EM_REPLACESEL: u32 = 0x00C2;
pub const EM_SCROLLCARET: u32 = 0x00B7;
pub const EM_LIMITTEXT: u32 = 0x00C5;
pub const EM_SETPASSWORDCHAR: u32 = 0x00CC;
pub const EM_SETCUEBANNER: u32 = 0x1501;

// Static styles
pub const SS_LEFT: u32 = 0x0000;
pub const SS_CENTERIMAGE: u32 = 0x0200;

// ComboBox styles & messages
pub const CBS_DROPDOWNLIST: u32 = 0x0003;
pub const CB_ADDSTRING: u32 = 0x0143;
pub const CB_GETCURSEL: u32 = 0x0147;
pub const CB_RESETCONTENT: u32 = 0x014B;
pub const CB_SETCURSEL: u32 = 0x014E;
pub const CBN_SELCHANGE: u16 = 1;

// ShowWindow commands
pub const SW_HIDE: i32 = 0;
pub const SW_MAXIMIZE: i32 = 3;
pub const SW_SHOWNOACTIVATE: i32 = 4;
pub const SW_SHOW: i32 = 5;
pub const SW_MINIMIZE: i32 = 6;
pub const SW_RESTORE: i32 = 9;

// Standard cursor shape IDs synced between Client (Laptop) and Host Remote Desktop Viewer
pub const CURSOR_SHAPE_ARROW: u8 = 0;
#[cfg(test)]
const CURSOR_SHAPE_IBEAM: u8 = 1;
#[cfg(test)]
const CURSOR_SHAPE_SIZEWE: u8 = 7;
#[cfg(test)]
const CURSOR_SHAPE_HAND: u8 = 11;
#[cfg(test)]
const CURSOR_SHAPE_HELP: u8 = 13;

// MessageBox flags
pub const MB_OK: u32 = 0x0000_0000;
pub const MB_ICONWARNING: u32 = 0x0000_0030;
pub const MB_ICONERROR: u32 = 0x0000_0010;

// Tray icon constants
const NIM_ADD: u32 = 0x0000_0000;
const NIM_MODIFY: u32 = 0x0000_0001;
const NIM_DELETE: u32 = 0x0000_0002;
const NIF_MESSAGE: u32 = 0x0000_0001;
const NIF_ICON: u32 = 0x0000_0002;
const NIF_TIP: u32 = 0x0000_0004;

// Menu flags
pub const MF_STRING: u32 = 0x0000_0000;
pub const MF_SEPARATOR: u32 = 0x0000_0800;
const TPM_RIGHTBUTTON: u32 = 0x0002;
const TPM_RETURNCMD: u32 = 0x0100;
const TPM_NONOTIFY: u32 = 0x0080;

// GDI constants
pub const TRANSPARENT_BK: i32 = 1;
pub const OPAQUE_BK: i32 = 2;

// Low-level hook flags
pub const LLMHF_INJECTED: u32 = 0x0000_0001;
pub const LLKHF_EXTENDED: u32 = 0x0000_0001;
pub const LLKHF_INJECTED: u32 = 0x0000_0010;
pub const LLKHF_UP: u32 = 0x0000_0080;

// Virtual keys used for hotkeys & special handling
pub const VK_SHIFT: u16 = 0x10;
pub const VK_CONTROL: u16 = 0x11;
pub const VK_MENU: u16 = 0x12;
pub const VK_ESCAPE: u16 = 0x1B;
pub const VK_Q: u16 = 0x51;
pub const VK_LWIN: u16 = 0x5B;
pub const VK_RWIN: u16 = 0x5C;
pub const VK_APPS: u16 = 0x5D;
pub const VK_F11: u16 = 0x7A;
pub const VK_F12: u16 = 0x7B;
pub const VK_SCROLL: u16 = 0x91;
pub const VK_LSHIFT: u16 = 0xA0;
pub const VK_RSHIFT: u16 = 0xA1;
pub const VK_LCONTROL: u16 = 0xA2;
pub const VK_RCONTROL: u16 = 0xA3;
pub const VK_LMENU: u16 = 0xA4;
pub const VK_RMENU: u16 = 0xA5;

// SendInput types & flags
const INPUT_MOUSE: u32 = 0;
const INPUT_KEYBOARD: u32 = 1;

const MOUSEEVENTF_MOVE: u32 = 0x0001;
const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
const MOUSEEVENTF_RIGHTDOWN: u32 = 0x0008;
const MOUSEEVENTF_RIGHTUP: u32 = 0x0010;
const MOUSEEVENTF_MIDDLEDOWN: u32 = 0x0020;
const MOUSEEVENTF_MIDDLEUP: u32 = 0x0040;
const MOUSEEVENTF_XDOWN: u32 = 0x0080;
const MOUSEEVENTF_XUP: u32 = 0x0100;
const MOUSEEVENTF_WHEEL: u32 = 0x0800;
const MOUSEEVENTF_HWHEEL: u32 = 0x1000;
const MOUSEEVENTF_VIRTUALDESK: u32 = 0x4000;
const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;

const XBUTTON1: u32 = 0x0001;
const XBUTTON2: u32 = 0x0002;

const KEYEVENTF_EXTENDEDKEY: u32 = 0x0001;
const KEYEVENTF_KEYUP: u32 = 0x0002;
const KEYEVENTF_SCANCODE: u32 = 0x0008;

// System metrics
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const SM_CXICON: i32 = 11;
const SM_CYICON: i32 = 12;
const SM_CXSMICON: i32 = 49;
const SM_CYSMICON: i32 = 50;
const SM_XVIRTUALSCREEN: i32 = 76;
const SM_YVIRTUALSCREEN: i32 = 77;
const SM_CXVIRTUALSCREEN: i32 = 78;
const SM_CYVIRTUALSCREEN: i32 = 79;

// Window creation / positioning
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const WS_EX_LAYERED: u32 = 0x0008_0000;
const WS_EX_NOACTIVATE: u32 = 0x0800_0000;

const HWND_TOPMOST: isize = -1;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_SHOWWINDOW: u32 = 0x0040;
const LWA_ALPHA: u32 = 0x0000_0002;

// Clipboard / Global memory
const CF_DIB: u32 = 8;
const CF_UNICODETEXT: u32 = 13;
const CF_HDROP: u32 = 15;
const GMEM_MOVEABLE: u32 = 0x0002;
const GMEM_ZEROINIT: u32 = 0x0040;
const DROPEFFECT_COPY: u32 = 1;

// DPI Awareness
const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: isize = -4;

pub type HookProc = unsafe extern "system" fn(code: i32, wparam: usize, lparam: isize) -> isize;
pub type WndProc =
    unsafe extern "system" fn(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
pub type CtrlHandler = unsafe extern "system" fn(ctrl_type: u32) -> i32;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct RECT {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MONITORINFO {
    cb_size: u32,
    rc_monitor: RECT,
    rc_work: RECT,
    dw_flags: u32,
}

const MONITOR_DEFAULTTONULL: u32 = 0;
const MONITOR_DEFAULTTONEAREST: u32 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct POINT {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MSG {
    pub hwnd: isize,
    pub message: u32,
    pub wparam: usize,
    pub lparam: isize,
    pub time: u32,
    pub pt: POINT,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MSLLHOOKSTRUCT {
    pub pt: POINT,
    pub mouse_data: u32,
    pub flags: u32,
    pub time: u32,
    pub dw_extra_info: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KBDLLHOOKSTRUCT {
    pub vk_code: u32,
    pub scan_code: u32,
    pub flags: u32,
    pub time: u32,
    pub dw_extra_info: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MOUSEINPUT {
    dx: i32,
    dy: i32,
    mouse_data: u32,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KEYBDINPUT {
    w_vk: u16,
    w_scan: u16,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HARDWAREINPUT {
    u_msg: u32,
    w_param_l: u16,
    w_param_h: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
union InputUnion {
    mi: MOUSEINPUT,
    ki: KEYBDINPUT,
    hi: HARDWAREINPUT,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct INPUT {
    r#type: u32,
    u: InputUnion,
}

#[repr(C)]
struct WNDCLASSEXW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: Option<WndProc>,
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
struct INITCOMMONCONTROLSEX {
    dw_size: u32,
    dw_icc: u32,
}

#[repr(C)]
struct NOTIFYICONDATAW {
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

#[repr(C)]
struct DROPFILES {
    p_files: u32,
    pt: POINT,
    f_nc: i32,
    f_wide: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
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
#[derive(Clone, Copy)]
struct BITMAPINFO {
    bmi_header: BITMAPINFOHEADER,
    bmi_colors: [u32; 1],
}

#[repr(C)]
pub struct PAINTSTRUCT {
    pub hdc: isize,
    pub f_erase: i32,
    pub rc_paint: RECT,
    pub f_restore: i32,
    pub f_inc_update: i32,
    pub rgb_reserved: [u8; 32],
}

#[repr(C)]
pub struct DrawItemStruct {
    pub ctl_type: u32,
    pub ctl_id: u32,
    pub item_id: u32,
    pub item_action: u32,
    pub item_state: u32,
    pub hwnd_item: isize,
    pub hdc: isize,
    pub rc_item: RECT,
    pub item_data: usize,
}

#[repr(C)]
struct CURSORINFO {
    cb_size: u32,
    flags: u32,
    h_cursor: isize,
    pt_screen_pos: POINT,
}

// Compile-time ABI layout verification on 64-bit Windows
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<POINT>() == 8);
    assert!(size_of::<DROPFILES>() == 20);
    assert!(size_of::<BITMAPINFOHEADER>() == 40);
    assert!(size_of::<BITMAPINFO>() == 44);
    assert!(size_of::<PAINTSTRUCT>() == 72);
    assert!(size_of::<DrawItemStruct>() == 64);
    assert!(size_of::<CURSORINFO>() == 24);
    assert!(size_of::<MSG>() == 48);
    assert!(size_of::<MSLLHOOKSTRUCT>() == 32);
    assert!(size_of::<KBDLLHOOKSTRUCT>() == 24);
    assert!(size_of::<MOUSEINPUT>() == 32);
    assert!(size_of::<KEYBDINPUT>() == 24);
    assert!(size_of::<INPUT>() == 40);
    assert!(size_of::<WNDCLASSEXW>() == 80);
    assert!(size_of::<NOTIFYICONDATAW>() == 976);
};

#[link(name = "user32")]
unsafe extern "system" {
    fn SetProcessDpiAwarenessContext(value: isize) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
    fn MonitorFromPoint(pt: POINT, dw_flags: u32) -> isize;
    fn MonitorFromWindow(hwnd: isize, dw_flags: u32) -> isize;
    fn GetMonitorInfoW(hmonitor: isize, lpmi: *mut MONITORINFO) -> i32;
    fn GetCursorPos(pt: *mut POINT) -> i32;
    fn SetCursorPos(x: i32, y: i32) -> i32;
    fn SetCursor(hcursor: isize) -> isize;
    fn SendInput(c_inputs: u32, p_inputs: *const INPUT, cb_size: i32) -> u32;
    fn MapVirtualKeyW(u_code: u32, u_map_type: u32) -> u32;
    fn VkKeyScanW(ch: u16) -> i16;
    fn GetKeyState(n_virt_key: i32) -> i16;
    fn GetAsyncKeyState(v_key: i32) -> i16;
    fn GetMessageExtraInfo() -> isize;
    pub fn SetWindowsHookExW(
        id_hook: i32,
        lpfn: HookProc,
        hmod: isize,
        dw_thread_id: u32,
    ) -> isize;
    pub fn UnhookWindowsHookEx(hhk: isize) -> i32;
    pub fn CallNextHookEx(hhk: isize, n_code: i32, wparam: usize, lparam: isize) -> isize;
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
    fn FindWindowW(class_name: *const u16, window_name: *const u16) -> isize;
    fn SetTimer(hwnd: isize, id_event: usize, elapse_ms: u32, timer_func: isize) -> usize;
    fn KillTimer(hwnd: isize, id_event: usize) -> i32;
    fn DefWindowProcW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn SetLayeredWindowAttributes(hwnd: isize, cr_key: u32, b_alpha: u8, dw_flags: u32) -> i32;
    fn SetWindowPos(
        hwnd: isize,
        insert_after: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> i32;
    fn ShowWindow(hwnd: isize, cmd_show: i32) -> i32;
    fn UpdateWindow(hwnd: isize) -> i32;
    fn GetForegroundWindow() -> isize;
    fn GetWindowThreadProcessId(hwnd: isize, lpdw_process_id: *mut u32) -> u32;
    fn OpenInputDesktop(dw_flags: u32, f_inherit: i32, dw_desired_access: u32) -> isize;
    fn GetThreadDesktop(dw_thread_id: u32) -> isize;
    fn SetThreadDesktop(h_desktop: isize) -> i32;
    fn CloseDesktop(h_desktop: isize) -> i32;
    fn GetUserObjectInformationW(
        h_obj: isize,
        n_index: i32,
        pv_info: *mut c_void,
        n_length: u32,
        lpn_length_needed: *mut u32,
    ) -> i32;
    fn SetForegroundWindow(hwnd: isize) -> i32;
    fn SetFocus(hwnd: isize) -> isize;
    fn IsIconic(hwnd: isize) -> i32;
    fn IsZoomed(hwnd: isize) -> i32;
    fn IsChild(hwnd_parent: isize, hwnd: isize) -> i32;
    fn WindowFromPoint(pt: POINT) -> isize;
    fn ScreenToClient(hwnd: isize, lp_point: *mut POINT) -> i32;
    fn TrackMouseEvent(lp_event_track: *mut TRACKMOUSEEVENT) -> i32;
    fn EnableWindow(hwnd: isize, enable: i32) -> i32;
    fn InvalidateRect(hwnd: isize, rect: *const RECT, erase: i32) -> i32;
    fn ValidateRect(hwnd: isize, rect: *const RECT) -> i32;
    fn AdjustWindowRectEx(rect: *mut RECT, style: u32, menu: i32, ex_style: u32) -> i32;
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn LoadIconW(hinstance: isize, icon_name: *const u16) -> isize;
    fn LoadImageW(
        hinst: isize,
        name: *const u16,
        r#type: u32,
        cx: i32,
        cy: i32,
        fu_load: u32,
    ) -> isize;
    fn LoadCursorW(hinstance: isize, cursor_name: *const u16) -> isize;
    pub fn SendMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn SendNotifyMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
    fn RegisterPowerSettingNotification(
        h_recipient: isize,
        power_setting_guid: *const [u8; 16],
        flags: u32,
    ) -> isize;
    fn UnregisterPowerSettingNotification(handle: isize) -> i32;
    fn RegisterSuspendResumeNotification(h_recipient: isize, flags: u32) -> isize;
    fn UnregisterSuspendResumeNotification(handle: isize) -> i32;
    fn SetWindowTextW(hwnd: isize, text: *const u16) -> i32;
    fn GetWindowTextLengthW(hwnd: isize) -> i32;
    fn GetWindowTextW(hwnd: isize, buf: *mut u16, max_count: i32) -> i32;
    fn MessageBoxW(hwnd: isize, text: *const u16, caption: *const u16, u_type: u32) -> i32;
    fn PostQuitMessage(exit_code: i32);
    fn CreatePopupMenu() -> isize;
    fn AppendMenuW(hmenu: isize, flags: u32, id_new_item: usize, new_item: *const u16) -> i32;
    fn TrackPopupMenu(
        hmenu: isize,
        flags: u32,
        x: i32,
        y: i32,
        reserved: i32,
        hwnd: isize,
        rect: *const RECT,
    ) -> i32;
    fn DestroyMenu(hmenu: isize) -> i32;
    pub fn GetMessageW(msg: *mut MSG, hwnd: isize, min: u32, max: u32) -> i32;
    pub fn IsDialogMessageW(hdlg: isize, msg: *const MSG) -> i32;
    pub fn TranslateMessage(msg: *const MSG) -> i32;
    pub fn DispatchMessageW(msg: *const MSG) -> isize;
    pub fn PostMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
    pub fn PostThreadMessageW(id_thread: u32, msg: u32, wparam: usize, lparam: isize) -> i32;

    // Clipboard
    fn OpenClipboard(hwnd_new_owner: isize) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn IsClipboardFormatAvailable(format: u32) -> i32;
    fn RegisterClipboardFormatW(lpsz_format: *const u16) -> u32;
    fn GetClipboardData(format: u32) -> isize;
    fn SetClipboardData(format: u32, hmem: isize) -> isize;

    // Screen capture & Viewer rendering
    fn GetDC(hwnd: isize) -> isize;
    fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
    pub fn BeginPaint(hwnd: isize, lp_paint: *mut PAINTSTRUCT) -> isize;
    pub fn EndPaint(hwnd: isize, lp_paint: *const PAINTSTRUCT) -> i32;
    fn FillRect(hdc: isize, lprc: *const RECT, hbr: isize) -> i32;
    fn DrawTextW(hdc: isize, text: *const u16, count: i32, rect: *mut RECT, format: u32) -> i32;
    fn GetClientRect(hwnd: isize, lp_rect: *mut RECT) -> i32;
    fn GetWindowRect(hwnd: isize, lp_rect: *mut RECT) -> i32;
    fn GetWindowPlacement(hwnd: isize, lpwndpl: *mut WindowPlacement) -> i32;
    fn SetWindowPlacement(hwnd: isize, lpwndpl: *const WindowPlacement) -> i32;
    fn GetWindowLongPtrW(hwnd: isize, n_index: i32) -> isize;
    fn SetWindowLongPtrW(hwnd: isize, n_index: i32, dw_new_long: isize) -> isize;
    fn SetCapture(hwnd: isize) -> isize;
    fn ReleaseCapture() -> i32;
    fn GetCursorInfo(pci: *mut CURSORINFO) -> i32;
    fn CopyIcon(h_icon: isize) -> isize;
    fn CreateCursor(
        h_inst: isize,
        x_hot: i32,
        y_hot: i32,
        n_width: i32,
        n_height: i32,
        pv_and_plane: *const u8,
        pv_xor_plane: *const u8,
    ) -> isize;
    fn SetSystemCursor(hcur: isize, id: u32) -> i32;
    fn DestroyCursor(hcur: isize) -> i32;
    fn SystemParametersInfoW(
        ui_action: u32,
        ui_param: u32,
        pv_param: *mut c_void,
        f_win_ini: u32,
    ) -> i32;
    fn ChangeWindowMessageFilterEx(
        hwnd: isize,
        message: u32,
        action: u32,
        change_filter: *mut c_void,
    ) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateFontW(
        height: i32,
        width: i32,
        escapement: i32,
        orientation: i32,
        weight: i32,
        italic: u32,
        underline: u32,
        strikeout: u32,
        charset: u32,
        out_precision: u32,
        clip_precision: u32,
        quality: u32,
        pitch_and_family: u32,
        face_name: *const u16,
    ) -> isize;
    fn CreateSolidBrush(color: u32) -> isize;
    fn DeleteObject(ho: isize) -> i32;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetBkColor(hdc: isize, color: u32) -> u32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn DeleteDC(hdc: isize) -> i32;
    fn SelectObject(hdc: isize, h: isize) -> isize;
    fn CreateCompatibleBitmap(hdc: isize, cx: i32, cy: i32) -> isize;
    fn CreateDIBSection(
        hdc: isize,
        lpbmi: *const BITMAPINFO,
        usage: u32,
        ppv_bits: *mut *mut c_void,
        h_section: isize,
        offset: u32,
    ) -> isize;
    fn BitBlt(
        hdc: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        hdc_src: isize,
        x1: i32,
        y1: i32,
        rop: u32,
    ) -> i32;
    fn SetStretchBltMode(hdc: isize, mode: i32) -> i32;
    fn SetBrushOrgEx(hdc: isize, x: i32, y: i32, lppt: *mut POINT) -> i32;
    fn StretchBlt(
        hdc_dest: isize,
        x_dest: i32,
        y_dest: i32,
        w_dest: i32,
        h_dest: i32,
        hdc_src: isize,
        x_src: i32,
        y_src: i32,
        w_src: i32,
        h_src: i32,
        rop: u32,
    ) -> i32;
}

#[link(name = "winmm")]
unsafe extern "system" {
    fn timeBeginPeriod(u_period: u32) -> u32;
    fn timeEndPeriod(u_period: u32) -> u32;
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    fn socket(af: i32, r#type: i32, protocol: i32) -> usize;
    fn bind(s: usize, name: *const u8, namelen: i32) -> i32;
    fn listen(s: usize, backlog: i32) -> i32;
    fn closesocket(s: usize) -> i32;
}

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(
        h_algorithm: isize,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

/// Fill `buf` with cryptographically secure random bytes from Windows CNG (`BCryptGenRandom`).
pub fn fill_csprng_bytes(buf: &mut [u8]) -> bool {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    if buf.is_empty() {
        return true;
    }
    unsafe {
        BCryptGenRandom(
            0,
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        ) == 0
    }
}

/// Generate a high-entropy 20-character URL-safe pairing secret (~119 bits) for WAN exposure.
pub fn generate_strong_secret() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut raw = [0u8; 24];
    if !fill_csprng_bytes(&mut raw) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let h = crate::auth::sha256(&nanos.to_le_bytes());
        raw.copy_from_slice(&h[..24]);
    }
    let mut out = String::with_capacity(23);
    for (i, &b) in raw.iter().take(20).enumerate() {
        if i > 0 && i % 5 == 0 {
            out.push('-');
        }
        out.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
    }
    out
}

/// Bind a dual-stack TCP listener on `[::]:port` (`IPV6_V6ONLY = 0`) accepting BOTH IPv6 and IPv4,
/// falling back cleanly to `0.0.0.0:port` if IPv6 is disabled on the host.
pub fn bind_dual_stack_tcp(port: u16) -> std::io::Result<std::net::TcpListener> {
    use std::os::windows::io::FromRawSocket;
    const AF_INET6: i32 = 23;
    const SOCK_STREAM: i32 = 1;
    const IPPROTO_TCP: i32 = 6;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_V6ONLY: i32 = 27;
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_REUSEADDR: i32 = 0x0004;
    const INVALID_SOCKET: usize = usize::MAX;

    // Ensure Winsock is initialized by Rust std before calling raw Winsock APIs
    let _ = std::net::UdpSocket::bind("127.0.0.1:0");

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    unsafe {
        let s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        if s != INVALID_SOCKET {
            let v6only: i32 = 0;
            let reuse: i32 = 1;
            let ok_v6 = setsockopt(
                s,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&v6only as *const i32).cast::<u8>(),
                size_of::<i32>() as i32,
            ) == 0;
            let _ = setsockopt(
                s,
                SOL_SOCKET,
                SO_REUSEADDR,
                (&reuse as *const i32).cast::<u8>(),
                size_of::<i32>() as i32,
            );
            let addr = SockAddrIn6 {
                sin6_family: AF_INET6 as u16,
                sin6_port: port.to_be(),
                sin6_flowinfo: 0,
                sin6_addr: [0u8; 16],
                sin6_scope_id: 0,
            };
            if ok_v6
                && bind(
                    s,
                    (&addr as *const SockAddrIn6).cast::<u8>(),
                    size_of::<SockAddrIn6>() as i32,
                ) == 0
                && listen(s, 128) == 0
            {
                return Ok(std::net::TcpListener::from_raw_socket(s as u64));
            }
            let _ = closesocket(s);
        }
    }
    std::net::TcpListener::bind(("0.0.0.0", port))
}

/// Resolve an IPv4, IPv6 (`[240e::1]` or `240e::1`), or DNS/DDNS hostname (`home.example.com[:port]`)
/// into concrete `SocketAddr` targets.
pub fn resolve_socket_addrs(
    raw_host: &str,
    default_port: u16,
) -> std::io::Result<Vec<std::net::SocketAddr>> {
    use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty host address",
        ));
    }
    // 1. Already a full SocketAddr (e.g. `1.2.3.4:24810` or `[240e::1]:24810`)
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Ok(vec![sa]);
    }
    // 2. Bare IP address (IPv4 or IPv6, optionally wrapped in `[...]`)
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, default_port)]);
    }
    // 3. Hostname or hostname:port via OS DNS / DDNS resolver
    let has_port = trimmed
        .rsplit_once(':')
        .map(|(h, p)| !h.contains(':') && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or(false);
    let lookup = if has_port {
        trimmed.to_string()
    } else {
        format!("{trimmed}:{default_port}")
    };
    let mut addrs: Vec<SocketAddr> = lookup.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("no IP addresses resolved for '{trimmed}'"),
        ));
    }
    // Prefer IPv4 first on dual-stack DDNS records when both exist (avoids slow IPv6 fallback when ISP lacks v6)
    addrs.sort_by_key(|a| a.is_ipv6());
    Ok(addrs)
}

/// Tune a Windows TCP socket for high-throughput, low-latency 4K LAN streaming:
/// sets `TCP_NODELAY` and expands `SO_SNDBUF` / `SO_RCVBUF` to 2 MiB so a 15 ms Wi-Fi link
/// never stalls on Windows' tiny 64 KiB default window!
pub fn tune_tcp_stream(stream: &std::net::TcpStream) {
    use std::os::windows::io::AsRawSocket;
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;
    let _ = stream.set_nodelay(true);
    let sock = stream.as_raw_socket() as usize;
    let buf_size: i32 = 2 * 1024 * 1024;
    unsafe {
        let _ = setsockopt(
            sock,
            SOL_SOCKET,
            SO_SNDBUF,
            (&buf_size as *const i32).cast::<u8>(),
            size_of::<i32>() as i32,
        );
        let _ = setsockopt(
            sock,
            SOL_SOCKET,
            SO_RCVBUF,
            (&buf_size as *const i32).cast::<u8>(),
            size_of::<i32>() as i32,
        );
    }
}

/// RAII guard enabling 1 ms Windows scheduler timer resolution during active screen streaming
/// AND opting out of Windows 11 22H2+/24H2 background `IGNORE_TIMER_RESOLUTION` + `EcoQoS` throttling
/// (critical when running as `RustKVMService` or minimized tray app, where Windows otherwise turns
/// `Sleep(1)` back into `15.6 ms`!).
pub struct HighResTimerGuard(bool);

impl HighResTimerGuard {
    pub fn acquire() -> Self {
        disable_win11_timer_and_power_throttling();
        let ok = unsafe { timeBeginPeriod(1) == 0 };
        Self(ok)
    }
}

impl Drop for HighResTimerGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                let _ = timeEndPeriod(1);
            }
        }
    }
}

/// Opt the current process out of Windows 11 EcoQoS CPU throttling and background timer-resolution
/// ignoring (`PROCESS_POWER_THROTTLING_EXECUTION_SPEED | PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION`),
/// and raise process priority out of inherited `BelowNormal` / `Normal` to `HIGH_PRIORITY_CLASS`
/// so Chrome/DWM bursts never starve capture, encoding, network I/O, or presentation.
pub fn disable_win11_timer_and_power_throttling() {
    #[repr(C)]
    struct ProcessPowerThrottlingState {
        version: u32,
        control_mask: u32,
        state_mask: u32,
    }
    const PROCESS_POWER_THROTTLING: i32 = 4;
    const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
    const EXECUTION_SPEED: u32 = 0x1;
    const IGNORE_TIMER_RESOLUTION: u32 = 0x4;
    const HIGH_PRIORITY_CLASS: u32 = 0x0000_0080;
    const ABOVE_NORMAL_PRIORITY_CLASS: u32 = 0x0000_8000;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> isize;
        fn SetProcessInformation(
            h_process: isize,
            info_class: i32,
            info: *const c_void,
            info_size: u32,
        ) -> i32;
        fn SetPriorityClass(h_process: isize, dw_priority_class: u32) -> i32;
    }

    let state = ProcessPowerThrottlingState {
        version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        control_mask: EXECUTION_SPEED | IGNORE_TIMER_RESOLUTION,
        state_mask: 0,
    };
    unsafe {
        let proc_h = GetCurrentProcess();
        let _ = SetProcessInformation(
            proc_h,
            PROCESS_POWER_THROTTLING,
            (&state as *const ProcessPowerThrottlingState).cast::<c_void>(),
            size_of::<ProcessPowerThrottlingState>() as u32,
        );
        if SetPriorityClass(proc_h, HIGH_PRIORITY_CLASS) == 0 {
            let _ = SetPriorityClass(proc_h, ABOVE_NORMAL_PRIORITY_CLASS);
        }
    }
}

/// Sub-millisecond (~0.5 ms) high-resolution waitable timer sleep (Windows 10 1803+ / Windows 11).
/// Avoids both busy-spin CPU burn and Windows' 10-15.6 ms background `Sleep(1)` timer coalescing!
pub fn sleep_half_ms() {
    const CREATE_WAITABLE_TIMER_HIGH_RESOLUTION: u32 = 0x0000_0002;
    const TIMER_ALL_ACCESS: u32 = 0x001F_0003;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateWaitableTimerExW(
            lp_timer_attributes: *const c_void,
            lp_timer_name: *const u16,
            dw_flags: u32,
            dw_desired_access: u32,
        ) -> isize;
        fn SetWaitableTimer(
            h_timer: isize,
            lp_due_time: *const i64,
            l_period: i32,
            pfn_completion_routine: *const c_void,
            lp_arg_to_completion_routine: *const c_void,
            f_resume: i32,
        ) -> i32;
        fn WaitForSingleObject(h_handle: isize, dw_milliseconds: u32) -> u32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    struct HighResTimer(isize);
    impl Drop for HighResTimer {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    thread_local! {
        static TL_TIMER: HighResTimer = HighResTimer(unsafe {
            CreateWaitableTimerExW(
                null(),
                null(),
                CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                TIMER_ALL_ACCESS,
            )
        });
    }

    let waited = TL_TIMER.with(|t| {
        if t.0 == 0 {
            return false;
        }
        // Negative value = relative 100ns intervals -> -5_000 = 0.5 ms!
        let due_time: i64 = -5_000;
        unsafe {
            if SetWaitableTimer(t.0, &due_time, 0, null(), null(), 0) != 0 {
                let _ = WaitForSingleObject(t.0, 4);
                true
            } else {
                false
            }
        }
    });
    if !waited {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// Raise the calling streaming/rendering thread to `THREAD_PRIORITY_ABOVE_NORMAL` (+1)
/// so Windows background tasks never preempt frame capture, GPU encoding, or presentation.
pub fn boost_current_thread_priority() {
    const THREAD_PRIORITY_ABOVE_NORMAL: i32 = 1;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentThread() -> isize;
        fn SetThreadPriority(h_thread: isize, n_priority: i32) -> i32;
    }
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    }
}

/// Dispatch any pending synchronous inter-thread `SendMessage` calls on the current UI thread
/// without removing posted messages from the queue (`PeekMessageW(..., PM_NOREMOVE)`).
/// Guarantees 100% deadlock-free teardown when synchronizing with a worker DXGI SwapChain thread.
pub fn pump_sent_messages_once() {
    const PM_NOREMOVE: u32 = 0x0000;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn PeekMessageW(
            lp_msg: *mut MSG,
            hwnd: isize,
            msg_filter_min: u32,
            msg_filter_max: u32,
            remove_msg: u32,
        ) -> i32;
    }
    let mut msg: MSG = unsafe { zeroed() };
    unsafe {
        let _ = PeekMessageW(&mut msg, 0, 0, 0, PM_NOREMOVE);
    }
}

#[link(name = "comctl32")]
unsafe extern "system" {
    fn InitCommonControlsEx(picce: *const INITCOMMONCONTROLSEX) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn Shell_NotifyIconW(dw_message: u32, lp_data: *const NOTIFYICONDATAW) -> i32;
    fn DragAcceptFiles(hwnd: isize, accept: i32);
    fn DragQueryFileW(hdrop: isize, i_file: u32, lpsz_file: *mut u16, cch: u32) -> u32;
    fn DragFinish(hdrop: isize);
    fn SHGetKnownFolderPath(
        rfid: *const [u8; 16],
        dw_flags: u32,
        h_token: isize,
        ppsz_path: *mut *mut u16,
    ) -> i32;
    fn SHChangeNotify(
        w_event_id: i32,
        u_flags: u32,
        dw_item1: *const c_void,
        dw_item2: *const c_void,
    );
    fn ShellExecuteW(
        hwnd: isize,
        operation: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show_cmd: i32,
    ) -> isize;
}

#[link(name = "wtsapi32")]
unsafe extern "system" {
    fn WTSQueryUserToken(session_id: u32, ph_token: *mut isize) -> i32;
}

#[repr(C)]
struct PROCESSENTRY32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const INVALID_HANDLE_VALUE: isize = -1;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(module_name: *const u16) -> isize;
    fn GetCurrentProcess() -> isize;
    pub fn GetCurrentThreadId() -> u32;
    fn WTSGetActiveConsoleSessionId() -> u32;
    fn GlobalAlloc(flags: u32, bytes: usize) -> isize;
    fn GlobalFree(hmem: isize) -> isize;
    fn GlobalSize(hmem: isize) -> usize;
    fn GlobalLock(hmem: isize) -> *mut c_void;
    fn GlobalUnlock(hmem: isize) -> i32;
    fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    fn SetConsoleCtrlHandler(handler: Option<CtrlHandler>, add: i32) -> i32;
    fn SetConsoleOutputCP(code_page_id: u32) -> i32;
    fn SetConsoleCP(code_page_id: u32) -> i32;
    fn AttachConsole(dw_process_id: u32) -> i32;
    fn CreateMutexW(attrs: *const c_void, initial_owner: i32, name: *const u16) -> isize;
    fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
    fn CloseHandle(handle: isize) -> i32;
    fn GetLastError() -> u32;
    fn SetThreadExecutionState(es_flags: u32) -> u32;
    fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
    fn Process32FirstW(h_snapshot: isize, lppe: *mut PROCESSENTRY32W) -> i32;
    fn Process32NextW(h_snapshot: isize, lppe: *mut PROCESSENTRY32W) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process_handle: isize, desired_access: u32, token_handle: *mut isize)
    -> i32;
    fn GetTokenInformation(
        token_handle: isize,
        token_info_class: u32,
        token_info: *mut c_void,
        token_info_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn RegOpenKeyExW(
        hkey: isize,
        sub_key: *const u16,
        options: u32,
        sam_desired: u32,
        phk_result: *mut isize,
    ) -> i32;
    fn RegQueryValueExW(
        hkey: isize,
        value_name: *const u16,
        reserved: *const u32,
        r#type: *mut u32,
        data: *mut u8,
        cb_data: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        hkey: isize,
        value_name: *const u16,
        reserved: u32,
        r#type: u32,
        data: *const u8,
        cb_data: u32,
    ) -> i32;
    fn RegDeleteValueW(hkey: isize, value_name: *const u16) -> i32;
    fn RegCloseKey(hkey: isize) -> i32;
}

const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as isize;
const KEY_QUERY_VALUE: u32 = 0x0001;
const KEY_SET_VALUE: u32 = 0x0002;
const REG_SZ: u32 = 1;
const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE_NAME: &str = "RustKVM";
const STARTUP_TASK_NAME: &str = "RustKVM";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Register a system-wide window message name (e.g. `"TaskbarCreated"` for Explorer tray recovery).
pub fn register_window_message(name: &str) -> u32 {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterWindowMessageW(lp_string: *const u16) -> u32;
    }
    let w = to_wide(name);
    unsafe { RegisterWindowMessageW(w.as_ptr()) }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn current_sam_username() -> String {
    #[link(name = "secur32")]
    unsafe extern "system" {
        fn GetUserNameExW(name_format: i32, lp_name_buffer: *mut u16, n_size: *mut u32) -> u8;
    }
    const NAME_SAM_COMPATIBLE: i32 = 2;
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    if unsafe { GetUserNameExW(NAME_SAM_COMPATIBLE, buf.as_mut_ptr(), &mut len) } != 0 && len > 0 {
        let end = (len as usize).min(buf.len());
        let trimmed = buf[..end]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(end);
        let s = String::from_utf16_lossy(&buf[..trimmed]);
        if !s.trim().is_empty() {
            return s;
        }
    }
    let user = std::env::var("USERNAME").unwrap_or_default();
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    if !domain.is_empty() && !user.is_empty() {
        format!("{domain}\\{user}")
    } else {
        user
    }
}

fn build_logon_task_xml(user_id: &str, exe_path: &str, work_dir: &str) -> String {
    let u = xml_escape(user_id);
    let cmd = xml_escape(exe_path);
    let wd = xml_escape(work_dir);
    format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n",
            "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n",
            "  <RegistrationInfo>\r\n",
            "    <Description>Launch RustKVM immediately at Windows logon</Description>\r\n",
            "  </RegistrationInfo>\r\n",
            "  <Triggers>\r\n",
            "    <LogonTrigger>\r\n",
            "      <Enabled>true</Enabled>\r\n",
            "      <UserId>{u}</UserId>\r\n",
            "    </LogonTrigger>\r\n",
            "  </Triggers>\r\n",
            "  <Principals>\r\n",
            "    <Principal id=\"Author\">\r\n",
            "      <UserId>{u}</UserId>\r\n",
            "      <LogonType>InteractiveToken</LogonType>\r\n",
            "      <RunLevel>LeastPrivilege</RunLevel>\r\n",
            "    </Principal>\r\n",
            "  </Principals>\r\n",
            "  <Settings>\r\n",
            "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n",
            "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n",
            "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n",
            "    <AllowHardTerminate>false</AllowHardTerminate>\r\n",
            "    <StartWhenAvailable>true</StartWhenAvailable>\r\n",
            "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n",
            "    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n",
            "    <Enabled>true</Enabled>\r\n",
            "    <Hidden>false</Hidden>\r\n",
            "    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n",
            "    <WakeToRun>false</WakeToRun>\r\n",
            "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n",
            "    <Priority>4</Priority>\r\n",
            "  </Settings>\r\n",
            "  <Actions Context=\"Author\">\r\n",
            "    <Exec>\r\n",
            "      <Command>{cmd}</Command>\r\n",
            "      <Arguments>--startup</Arguments>\r\n",
            "      <WorkingDirectory>{wd}</WorkingDirectory>\r\n",
            "    </Exec>\r\n",
            "  </Actions>\r\n",
            "</Task>\r\n"
        ),
        u = u,
        cmd = cmd,
        wd = wd
    )
}

fn schtasks_hidden(args: &[&str]) -> std::io::Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    let exe = std::env::var_os("SystemRoot")
        .map(|r| PathBuf::from(r).join("System32").join("schtasks.exe"))
        .filter(|p| p.exists())
        .unwrap_or_else(|| PathBuf::from("schtasks.exe"));
    std::process::Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
}

fn has_startup_task() -> bool {
    schtasks_hidden(&["/Query", "/TN", STARTUP_TASK_NAME])
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn query_startup_task_xml() -> Option<String> {
    let out = schtasks_hidden(&["/Query", "/TN", STARTUP_TASK_NAME, "/XML"]).ok()?;
    if !out.status.success() {
        return None;
    }
    // schtasks /XML may emit UTF-16LE (with BOM) or UTF-8/OEM depending on locale
    if out.stdout.len() >= 2 && out.stdout[0] == 0xFF && out.stdout[1] == 0xFE {
        let u16s: Vec<u16> = out.stdout[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&u16s))
    } else {
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

fn create_startup_task(exe: &std::path::Path) -> Result<(), String> {
    let user_id = current_sam_username();
    if user_id.is_empty() {
        return Err("Unable to resolve current Windows username".into());
    }
    let exe_str = exe.to_string_lossy();
    let work_dir = exe
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let xml = build_logon_task_xml(&user_id, &exe_str, &work_dir);

    let mut bytes = Vec::with_capacity(2 + xml.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]); // UTF-16LE BOM required by schtasks /XML
    for u in xml.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    let tmp_path = std::env::temp_dir().join(format!("rustkvm_startup_{}.xml", std::process::id()));
    std::fs::write(&tmp_path, &bytes).map_err(|e| format!("write task xml failed: {e}"))?;
    let tmp_str = tmp_path.to_string_lossy().into_owned();
    let res = schtasks_hidden(&["/Create", "/TN", STARTUP_TASK_NAME, "/XML", &tmp_str, "/F"]);
    let _ = std::fs::remove_file(&tmp_path);

    match res {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
            Err(format!("schtasks /Create failed: {} {}", err, msg).trim().to_string())
        }
        Err(e) => Err(format!("schtasks launch failed: {e}")),
    }
}

fn delete_startup_task() -> Result<(), String> {
    if !has_startup_task() {
        return Ok(());
    }
    match schtasks_hidden(&["/Delete", "/TN", STARTUP_TASK_NAME, "/F"]) {
        Ok(out) if out.status.success() => Ok(()),
        Ok(_) if !has_startup_task() => Ok(()),
        Ok(out) => Err(format!(
            "schtasks /Delete failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(e) => Err(format!("schtasks delete failed: {e}")),
    }
}

fn has_hkcu_run_entry() -> bool {
    let wsub = to_wide(RUN_SUBKEY);
    let wval = to_wide(RUN_VALUE_NAME);
    unsafe {
        let mut hkey: isize = 0;
        if RegOpenKeyExW(HKEY_CURRENT_USER, wsub.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) != 0 {
            return false;
        }
        let mut ty: u32 = 0;
        let mut len: u32 = 0;
        let rc = RegQueryValueExW(
            hkey,
            wval.as_ptr(),
            null(),
            &mut ty,
            null_mut(),
            &mut len,
        );
        let _ = RegCloseKey(hkey);
        rc == 0 && len > 2
    }
}

fn set_hkcu_run_entry(enable: bool) -> Result<(), String> {
    let wsub = to_wide(RUN_SUBKEY);
    let wval = to_wide(RUN_VALUE_NAME);
    unsafe {
        let mut hkey: isize = 0;
        let rc = RegOpenKeyExW(HKEY_CURRENT_USER, wsub.as_ptr(), 0, KEY_SET_VALUE, &mut hkey);
        if rc != 0 {
            return Err(format!("RegOpenKeyExW failed (code {rc})"));
        }
        let res = if enable {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let cmd = format!("\"{}\" --startup", exe.to_string_lossy());
            let wcmd = to_wide(&cmd);
            let bytes = (wcmd.len() * size_of::<u16>()) as u32;
            let set_rc = RegSetValueExW(
                hkey,
                wval.as_ptr(),
                0,
                REG_SZ,
                wcmd.as_ptr().cast::<u8>(),
                bytes,
            );
            if set_rc == 0 {
                Ok(())
            } else {
                Err(format!("RegSetValueExW failed (code {set_rc})"))
            }
        } else {
            let del_rc = RegDeleteValueW(hkey, wval.as_ptr());
            // ERROR_FILE_NOT_FOUND (2) is fine when disabling an already-absent entry
            if del_rc == 0 || del_rc == 2 {
                Ok(())
            } else {
                Err(format!("RegDeleteValueW failed (code {del_rc})"))
            }
        };
        let _ = RegCloseKey(hkey);
        res
    }
}

/// Check if RustKVM is registered for automatic startup at Windows login
/// (instant per-user Task Scheduler `LogonTrigger`, or legacy `HKCU\...\Run` fallback).
pub fn is_launch_on_boot_enabled() -> bool {
    has_startup_task() || has_hkcu_run_entry()
}

/// Enable or disable automatic launch at Windows login (zero UAC required).
/// Uses a per-user Windows Task Scheduler `LogonTrigger` so RustKVM launches in 0 seconds at
/// logon instead of waiting 3-5 minutes behind slow apps in Explorer's serial `HKCU\...\Run` queue.
/// Falls back automatically to `HKCU\...\Run` only if Task Scheduler is disabled by policy.
pub fn set_launch_on_boot(enable: bool) -> Result<(), String> {
    if enable {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        if create_startup_task(&exe).is_ok() {
            // Remove slow legacy HKCU\Run entry so Explorer never queues a duplicate delayed launch
            let _ = set_hkcu_run_entry(false);
            return Ok(());
        }
        // Fallback for locked-down machines where schtasks is disabled by policy
        set_hkcu_run_entry(true)
    } else {
        let task_res = delete_startup_task();
        let reg_res = set_hkcu_run_entry(false);
        task_res.and(reg_res)
    }
}

/// Background auto-migration: upgrades any existing slow `HKCU\...\Run\RustKVM` entry to the
/// instant 0-second Task Scheduler logon task and keeps the executable path up to date.
pub fn migrate_launch_on_boot_if_needed() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    if has_hkcu_run_entry() {
        let _ = set_launch_on_boot(true);
        return;
    }
    if let Some(xml) = query_startup_task_xml() {
        let expected_cmd = format!("<Command>{}</Command>", xml_escape(&exe.to_string_lossy()));
        let has_cmd = xml
            .to_ascii_lowercase()
            .contains(&expected_cmd.to_ascii_lowercase());
        let has_arg = xml.contains("<Arguments>--startup</Arguments>");
        if !has_cmd || !has_arg {
            let _ = create_startup_task(&exe);
        }
    }
}

pub fn is_process_elevated() -> bool {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: u32 = 20;
    unsafe {
        let mut token: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token == 0 {
            return false;
        }
        let mut elevation: u32 = 0;
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION,
            (&mut elevation as *mut u32).cast::<c_void>(),
            size_of::<u32>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(token);
        ok != 0 && elevation != 0
    }
}

pub fn relaunch_as_admin(hwnd: isize) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let verb = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
    let params = to_wide("--gui");
    let ret = unsafe {
        ShellExecuteW(
            hwnd,
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            null(),
            SW_SHOW,
        )
    };
    ret > 32
}

pub fn run_self_elevated(hwnd: isize, args: &str) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let verb = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
    let params = to_wide(args);
    let ret = unsafe {
        ShellExecuteW(
            hwnd,
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            null(),
            0, // SW_HIDE
        )
    };
    ret > 32
}

fn desktop_name(hdesk: isize) -> Option<String> {
    const UOI_NAME: i32 = 2;
    if hdesk == 0 {
        return None;
    }
    let mut buf = [0u16; 128];
    let mut needed: u32 = 0;
    let ok = unsafe {
        GetUserObjectInformationW(
            hdesk,
            UOI_NAME,
            buf.as_mut_ptr().cast::<c_void>(),
            (buf.len() * size_of::<u16>()) as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

/// Query the name of the currently active Windows input desktop (e.g. `"Default"` for the normal
/// interactive desktop, `"Winlogon"` for UAC Secure Desktop / Lock Screen, or `None` if inaccessible).
/// Security-sensitive callers should treat `None` or any name other than `"Default"` as Secure Desktop
/// (Fail-Closed).
pub fn query_current_input_desktop_name() -> Option<String> {
    const DESKTOP_READOBJECTS: u32 = 0x0001;
    unsafe {
        let hinput = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
        if hinput == 0 {
            return None;
        }
        let name = desktop_name(hinput);
        let _ = CloseDesktop(hinput);
        name
    }
}

/// Fail-Closed Secure Desktop detector.
/// Returns `true` whenever `OpenInputDesktop` fails, the desktop name is not `"Default"`,
/// or (when `check_foreground` is true) `GetForegroundWindow() == 0`.
pub fn is_secure_desktop_fail_closed(check_foreground: bool) -> bool {
    match query_current_input_desktop_name() {
        Some(name) if name.eq_ignore_ascii_case("Default") => {
            if check_foreground {
                unsafe { GetForegroundWindow() == 0 }
            } else {
                false
            }
        }
        _ => true,
    }
}

/// Return `true` if virtual key `vk` is currently held down according to `GetAsyncKeyState`.
pub fn get_async_key_state(vk: u16) -> bool {
    unsafe { (GetAsyncKeyState(vk as i32) as u16 & 0x8000) != 0 }
}

/// Return the extra message info (`GetMessageExtraInfo`) for the current Win32 window message.
pub fn get_message_extra_info() -> usize {
    unsafe { GetMessageExtraInfo() as usize }
}

/// Non-blocking pop of a single queued thread message (`PM_REMOVE`).
pub fn peek_message_remove(msg: &mut MSG) -> bool {
    const PM_REMOVE: u32 = 0x0001;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn PeekMessageW(
            lp_msg: *mut MSG,
            hwnd: isize,
            msg_filter_min: u32,
            msg_filter_max: u32,
            remove_msg: u32,
        ) -> i32;
    }
    unsafe { PeekMessageW(msg, 0, 0, 0, PM_REMOVE) != 0 }
}

/// Safety release for all 8 modifier keys and 5 mouse buttons tagged with `RUST_KVM_EXTRA_INFO`.
/// When `force_all` is `false`, only releases keys/buttons currently reported down.
pub fn release_all_common_modifiers_and_buttons_local(force_all: bool) {
    const MODIFIERS: [(u16, bool); 8] = [
        (VK_LCONTROL, false),
        (VK_RCONTROL, true),
        (VK_LMENU, false),
        (VK_RMENU, true),
        (VK_LSHIFT, false),
        (VK_RSHIFT, true),
        (VK_LWIN, true),
        (VK_RWIN, true),
    ];
    for (vk, extended) in MODIFIERS {
        if force_all || get_async_key_state(vk) {
            let _ = send_key_local(vk, 0, false, extended);
        }
    }
    const BUTTONS: [(MouseButton, u16); 5] = [
        (MouseButton::Left, 0x01),
        (MouseButton::Right, 0x02),
        (MouseButton::Middle, 0x04),
        (MouseButton::X1, 0x05),
        (MouseButton::X2, 0x06),
    ];
    for (btn, vk) in BUTTONS {
        if force_all || get_async_key_state(vk) {
            let _ = send_mouse_button_local(btn, false);
        }
    }
}

#[repr(C)]
struct CryptIntegerBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<CryptIntegerBlob>() == 16);
};

#[link(name = "crypt32")]
unsafe extern "system" {
    fn CryptProtectData(
        p_data_in: *const CryptIntegerBlob,
        sz_data_descr: *const u16,
        p_optional_entropy: *const CryptIntegerBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *mut c_void,
        dw_flags: u32,
        p_data_out: *mut CryptIntegerBlob,
    ) -> i32;
    fn CryptUnprotectData(
        p_data_in: *const CryptIntegerBlob,
        ppsz_data_descr: *mut *mut u16,
        p_optional_entropy: *const CryptIntegerBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *mut c_void,
        dw_flags: u32,
        p_data_out: *mut CryptIntegerBlob,
    ) -> i32;
}

const DPAPI_LOCAL_ENTROPY: &[u8] = b"RustKVM-LocalSecret-v1";
const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;
const CRYPTPROTECT_LOCAL_MACHINE: u32 = 0x04;

/// Encrypt a local secret (such as a reverse-control trust token) using Windows DPAPI
/// (`CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`) so it is machine-bound yet readable
/// by both the user-session GUI and Session-1 `LocalSystem` service on the same host.
pub fn protect_local_secret(plain: &[u8]) -> Result<Vec<u8>, String> {
    if plain.len() > 64 * 1024 {
        return Err("DPAPI plaintext exceeds 64 KiB limit".into());
    }
    let in_blob = CryptIntegerBlob {
        cb_data: plain.len() as u32,
        pb_data: plain.as_ptr() as *mut u8,
    };
    let entropy = CryptIntegerBlob {
        cb_data: DPAPI_LOCAL_ENTROPY.len() as u32,
        pb_data: DPAPI_LOCAL_ENTROPY.as_ptr() as *mut u8,
    };
    let mut out_blob = CryptIntegerBlob {
        cb_data: 0,
        pb_data: null_mut(),
    };
    unsafe {
        let ok = CryptProtectData(
            &in_blob,
            null(),
            &entropy,
            null_mut(),
            null_mut(),
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        );
        if ok == 0 {
            let err = GetLastError();
            if !out_blob.pb_data.is_null() {
                let _ = LocalFree(out_blob.pb_data.cast::<c_void>());
            }
            return Err(format!("CryptProtectData failed (win32 err={err})"));
        }
        let result = if out_blob.cb_data == 0 || out_blob.pb_data.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize).to_vec()
        };
        if !out_blob.pb_data.is_null() {
            let _ = LocalFree(out_blob.pb_data.cast::<c_void>());
        }
        Ok(result)
    }
}

/// Decrypt a Windows DPAPI ciphertext produced by `protect_local_secret`, securely zeroing and
/// freeing the DPAPI-allocated output buffer before returning.
pub fn unprotect_local_secret(cipher: &[u8]) -> Result<Vec<u8>, String> {
    if cipher.is_empty() {
        return Err("DPAPI ciphertext is empty".into());
    }
    if cipher.len() > 128 * 1024 {
        return Err("DPAPI ciphertext exceeds 128 KiB limit".into());
    }
    let in_blob = CryptIntegerBlob {
        cb_data: cipher.len() as u32,
        pb_data: cipher.as_ptr() as *mut u8,
    };
    let entropy = CryptIntegerBlob {
        cb_data: DPAPI_LOCAL_ENTROPY.len() as u32,
        pb_data: DPAPI_LOCAL_ENTROPY.as_ptr() as *mut u8,
    };
    let mut out_blob = CryptIntegerBlob {
        cb_data: 0,
        pb_data: null_mut(),
    };
    unsafe {
        let ok = CryptUnprotectData(
            &in_blob,
            null_mut(),
            &entropy,
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        );
        if ok == 0 {
            let err = GetLastError();
            if !out_blob.pb_data.is_null() {
                let _ = LocalFree(out_blob.pb_data.cast::<c_void>());
            }
            return Err(format!("CryptUnprotectData failed (win32 err={err})"));
        }
        if out_blob.cb_data > 0 && out_blob.pb_data.is_null() {
            return Err("CryptUnprotectData returned null buffer with non-zero length".into());
        }
        let result = if out_blob.cb_data == 0 {
            Vec::new()
        } else {
            let len = out_blob.cb_data as usize;
            let bytes = std::slice::from_raw_parts(out_blob.pb_data, len).to_vec();
            for i in 0..len {
                std::ptr::write_volatile(out_blob.pb_data.add(i), 0u8);
            }
            bytes
        };
        if !out_blob.pb_data.is_null() {
            let _ = LocalFree(out_blob.pb_data.cast::<c_void>());
        }
        Ok(result)
    }
}

/// Attach the calling input-injection thread to whichever Windows desktop currently owns input
/// (`Default` for normal/admin windows, or `Winlogon` for UAC Secure Desktop & Lock Screen).
/// Safe to call repeatedly on threads that do not own GUI windows/hooks.
/// Returns `true` if the active input desktop is accessible and attached.
pub fn sync_thread_to_input_desktop() -> bool {
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    thread_local! {
        static OWNED_HDESK: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
    }
    unsafe {
        let hinput = OpenInputDesktop(0, 0, MAXIMUM_ALLOWED);
        if hinput == 0 {
            return false;
        }
        let hcur = GetThreadDesktop(GetCurrentThreadId());
        let cur_name = desktop_name(hcur);
        let inp_name = desktop_name(hinput);
        if cur_name == inp_name && cur_name.is_some() {
            let _ = CloseDesktop(hinput);
            return true;
        }
        if SetThreadDesktop(hinput) != 0 {
            let prev = OWNED_HDESK.with(|c| c.replace(hinput));
            if prev != 0 && prev != hinput {
                let _ = CloseDesktop(prev);
            }
            true
        } else {
            let _ = CloseDesktop(hinput);
            false
        }
    }
}

/// Detect whether the currently focused window belongs to an elevated (Administrator/SYSTEM) process
/// that will silently drop `SendInput` from a non-elevated client due to Windows UIPI.
pub fn is_foreground_window_elevated() -> bool {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: u32 = 20;
    const ERROR_ACCESS_DENIED: u32 = 5;

    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd == 0 {
            // No foreground window on Default desktop (e.g. UAC Secure Desktop / Lock Screen!)
            return true;
        }
        let mut pid: u32 = 0;
        let _ = GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 || pid == std::process::id() {
            return false;
        }
        let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if hproc == 0 {
            // Access denied when querying a higher-integrity / protected process -> elevated!
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let mut htok: isize = 0;
        let tok_ok = OpenProcessToken(hproc, TOKEN_QUERY, &mut htok);
        let elevated = if tok_ok != 0 && htok != 0 {
            let mut elev: u32 = 0;
            let mut ret: u32 = 0;
            let ok = GetTokenInformation(
                htok,
                TOKEN_ELEVATION,
                (&mut elev as *mut u32).cast::<c_void>(),
                size_of::<u32>() as u32,
                &mut ret,
            );
            let _ = CloseHandle(htok);
            ok != 0 && elev != 0
        } else {
            GetLastError() == ERROR_ACCESS_DENIED
        };
        let _ = CloseHandle(hproc);
        elevated
    }
}

pub fn attach_parent_console() -> bool {
    unsafe { AttachConsole(0xFFFF_FFFF) != 0 }
}

/// Acquire a process-wide named Windows mutex for single-instance GUI enforcement.
/// Returns `Some(handle)` if this process is the primary instance, or `None` if another instance already exists.
pub struct SingleInstanceGuard(isize);

impl SingleInstanceGuard {
    pub fn acquire(name: &str) -> Option<Self> {
        const ERROR_ALREADY_EXISTS: u32 = 183;
        let wname = to_wide(name);
        let h = unsafe { CreateMutexW(null(), 0, wname.as_ptr()) };
        if h == 0 {
            return None;
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                let _ = CloseHandle(h);
            }
            return None;
        }
        Some(Self(h))
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub fn find_window_by_class(class_name: &str) -> isize {
    let w = to_wide(class_name);
    unsafe { FindWindowW(w.as_ptr(), null()) }
}

pub fn set_timer(hwnd: isize, id: usize, interval_ms: u32) {
    if hwnd != 0 {
        unsafe {
            let _ = SetTimer(hwnd, id, interval_ms, 0);
        }
    }
}

pub fn kill_timer(hwnd: isize, id: usize) {
    if hwnd != 0 {
        unsafe {
            let _ = KillTimer(hwnd, id);
        }
    }
}

/// Create a windowless thread-queue periodic timer delivering `WM_TIMER` to `GetMessageW`.
pub fn set_thread_timer(interval_ms: u32) -> usize {
    unsafe { SetTimer(0, 0, interval_ms, 0) }
}

/// Destroy a windowless thread-queue timer created by `set_thread_timer`.
pub fn kill_thread_timer(timer_id: usize) {
    if timer_id != 0 {
        unsafe {
            let _ = KillTimer(0, timer_id);
        }
    }
}

static WECHAT_RUNNING_CACHE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Return `true` if `name` (either a bare executable name or a full path) is a desktop WeChat
/// main process (`WeChat.exe` for WeChat 3.x or `Weixin.exe` for WeChat 4.x), case-insensitively.
pub fn is_wechat_process_name(name: &str) -> bool {
    let base = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .trim();
    base.eq_ignore_ascii_case("wechat.exe") || base.eq_ignore_ascii_case("weixin.exe")
}

/// Synchronously enumerate running Windows processes via `CreateToolhelp32Snapshot` to check
/// whether WeChat (`WeChat.exe` / `Weixin.exe`) is running right now, and update the lock-free
/// cache with the latest result.
///
/// **WARNING**: NEVER call this inside `WH_KEYBOARD_LL` / `WH_MOUSE_LL` hook callbacks! Use
/// `is_wechat_running_cached()` inside hooks and refresh periodically from a background thread.
pub fn is_wechat_running_now() -> bool {
    struct SnapHandle(isize);
    impl Drop for SnapHandle {
        fn drop(&mut self) {
            if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == 0 || snap == INVALID_HANDLE_VALUE {
        return WECHAT_RUNNING_CACHE.load(std::sync::atomic::Ordering::Acquire);
    }
    let _guard = SnapHandle(snap);

    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dw_size = size_of::<PROCESSENTRY32W>() as u32;

    let mut found = false;
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let nul = entry
                .sz_exe_file
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.sz_exe_file.len());
            let exe = String::from_utf16_lossy(&entry.sz_exe_file[..nul]);
            if is_wechat_process_name(&exe) {
                found = true;
                break;
            }
            entry.dw_size = size_of::<PROCESSENTRY32W>() as u32;
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }

    WECHAT_RUNNING_CACHE.store(found, std::sync::atomic::Ordering::Release);
    found
}

/// Refresh the lock-free cached WeChat running state from a background/timer thread.
pub fn refresh_wechat_running_cache() -> bool {
    is_wechat_running_now()
}

/// Lock-free 1ns read of the most recently cached WeChat running state.
/// Safe to call inside `WH_KEYBOARD_LL` / `WH_MOUSE_LL` hook callbacks.
pub fn is_wechat_running_cached() -> bool {
    WECHAT_RUNNING_CACHE.load(std::sync::atomic::Ordering::Acquire)
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetIpAddrTable(p_ip_addr_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
    fn GetIfTable(p_if_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
    fn SendARP(dest_ip: u32, src_ip: u32, p_mac_addr: *mut u8, phy_addr_len: *mut u32) -> u32;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibIfRow {
    wsz_name: [u16; 256],
    dw_index: u32,
    dw_type: u32,
    dw_mtu: u32,
    dw_speed: u32,
    dw_phys_addr_len: u32,
    b_phys_addr: [u8; 8],
    dw_admin_status: u32,
    dw_oper_status: u32,
    dw_last_change: u32,
    dw_in_octets: u32,
    dw_in_ucast_pkts: u32,
    dw_in_nucast_pkts: u32,
    dw_in_discards: u32,
    dw_in_errors: u32,
    dw_in_unknown_protos: u32,
    dw_out_octets: u32,
    dw_out_ucast_pkts: u32,
    dw_out_nucast_pkts: u32,
    dw_out_discards: u32,
    dw_out_errors: u32,
    dw_out_qlen: u32,
    dw_descr_len: u32,
    b_descr: [u8; 256],
}

const _: () = {
    assert!(size_of::<MibIfRow>() == 860);
};

/// Resolve the 6-byte hardware MAC address of a LAN IPv4 neighbor via Windows `SendARP`.
pub fn resolve_ipv4_mac(ip: std::net::Ipv4Addr) -> Option<[u8; 6]> {
    let dest_ip = u32::from_ne_bytes(ip.octets());
    let mut mac = [0u8; 8];
    let mut len: u32 = 6;
    let rc = unsafe { SendARP(dest_ip, 0, mac.as_mut_ptr(), &mut len) };
    if rc == 0 && len == 6 {
        let m = [mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]];
        if m != [0u8; 6] && m != [0xFF; 6] {
            return Some(m);
        }
    }
    None
}

/// Enumerate all physical Ethernet & Wi-Fi NIC MAC addresses on this machine (including
/// currently disconnected Ethernet adapters so Wake-on-LAN works over both Wi-Fi and Ethernet).
pub fn local_physical_macs() -> Vec<[u8; 6]> {
    const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
    const IF_TYPE_IEEE80211: u32 = 71;
    let mut size: u32 = 0;
    unsafe {
        let _ = GetIfTable(null_mut(), &mut size, 0);
    }
    if size < 4 {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize + 512];
    let mut actual_size = buf.len() as u32;
    let rc = unsafe { GetIfTable(buf.as_mut_ptr(), &mut actual_size, 1) };
    if rc != 0 {
        return Vec::new();
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut out = Vec::new();
    for i in 0..count {
        let off = 4 + i * size_of::<MibIfRow>();
        if off + size_of::<MibIfRow>() > buf.len() {
            break;
        }
        let row = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const MibIfRow) };
        if row.dw_type != IF_TYPE_ETHERNET_CSMACD && row.dw_type != IF_TYPE_IEEE80211 {
            continue;
        }
        if row.dw_phys_addr_len != 6 {
            continue;
        }
        let mac = [
            row.b_phys_addr[0],
            row.b_phys_addr[1],
            row.b_phys_addr[2],
            row.b_phys_addr[3],
            row.b_phys_addr[4],
            row.b_phys_addr[5],
        ];
        if mac == [0u8; 6] || mac == [0xFF; 6] || (mac[0] & 1) != 0 {
            continue;
        }
        let descr_len = (row.dw_descr_len as usize).min(row.b_descr.len());
        let descr = String::from_utf8_lossy(&row.b_descr[..descr_len])
            .trim_end_matches('\0')
            .to_ascii_lowercase();
        if descr.contains("virtual")
            || descr.contains("miniport")
            || descr.contains("loopback")
            || descr.contains("filter")
            || descr.contains("lightweight")
            || descr.contains("qos")
            || descr.contains("wfp")
            || descr.contains("npcap")
            || descr.contains("bluetooth")
            || descr.contains("hyper-v")
            || descr.contains("vmware")
            || descr.contains("tap-")
            || descr.contains("wintun")
            || descr.contains("meta")
            || descr.contains("direct")
            || descr.contains("kernel debug")
        {
            continue;
        }
        if !out.contains(&mac) {
            out.push(mac);
        }
    }
    out
}

/// Returns `true` when the PC is currently plugged into AC wall power (`ACLineStatus == 1`).
/// Used so `RustKVMService` only holds Modern Standby network/system keep-alive while on AC power
/// and releases it immediately on battery so laptop battery sleep is never hindered.
pub fn is_on_ac_power() -> bool {
    #[repr(C)]
    struct SystemPowerStatus {
        ac_line_status: u8,
        battery_flag: u8,
        battery_life_percent: u8,
        system_status_flag: u8,
        battery_life_time: u32,
        battery_full_life_time: u32,
    }
    const _: () = {
        assert!(size_of::<SystemPowerStatus>() == 12);
    };
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemPowerStatus(status: *mut SystemPowerStatus) -> i32;
    }
    let mut st: SystemPowerStatus = unsafe { zeroed() };
    unsafe { GetSystemPowerStatus(&mut st) != 0 && st.ac_line_status == 1 }
}

/// RAII AC-only Modern Standby keep-alive guard:
/// Holds `PowerRequestSystemRequired + PowerRequestExecutionRequired` (explicitly OMITTING
/// `PowerRequestDisplayRequired`!) ONLY while plugged into AC power.
/// - Display STILL turns off normally on Windows idle timeout (zero burn-in, quiet fans).
/// - Windows 11 DAM NEVER suspends RustKVM or drops Wi-Fi on AC power, so remote wake from
///   Desktop always turns the laptop display back on in <0.3s!
/// - Unplugging AC power immediately clears the request so battery sleep works 100% normally.
pub struct AcModernStandbyGuard {
    req: isize,
    held: bool,
}

impl AcModernStandbyGuard {
    pub fn new(reason_text: &str) -> Self {
        const POWER_REQUEST_CONTEXT_VERSION: u32 = 0;
        const POWER_REQUEST_CONTEXT_SIMPLE_STRING: u32 = 0x0000_0001;
        #[repr(C)]
        struct ReasonContext {
            version: u32,
            flags: u32,
            simple_reason_string: *mut u16,
            _pad: [usize; 2],
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn PowerCreateRequest(context: *const ReasonContext) -> isize;
        }
        let mut reason = to_wide(reason_text);
        let ctx = ReasonContext {
            version: POWER_REQUEST_CONTEXT_VERSION,
            flags: POWER_REQUEST_CONTEXT_SIMPLE_STRING,
            simple_reason_string: reason.as_mut_ptr(),
            _pad: [0; 2],
        };
        let req = unsafe { PowerCreateRequest(&ctx) };
        let req = if req == -1 { 0 } else { req };
        let mut g = Self { req, held: false };
        g.sync_ac_state();
        g
    }

    pub fn sync_ac_state(&mut self) {
        if self.req == 0 {
            return;
        }
        const POWER_REQUEST_SYSTEM_REQUIRED: u32 = 1;
        const POWER_REQUEST_EXECUTION_REQUIRED: u32 = 3;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn PowerSetRequest(power_request: isize, request_type: u32) -> i32;
            fn PowerClearRequest(power_request: isize, request_type: u32) -> i32;
        }
        let want_hold = is_on_ac_power();
        if want_hold && !self.held {
            unsafe {
                let _ = PowerSetRequest(self.req, POWER_REQUEST_SYSTEM_REQUIRED);
                let _ = PowerSetRequest(self.req, POWER_REQUEST_EXECUTION_REQUIRED);
            }
            self.held = true;
        } else if !want_hold && self.held {
            unsafe {
                let _ = PowerClearRequest(self.req, POWER_REQUEST_EXECUTION_REQUIRED);
                let _ = PowerClearRequest(self.req, POWER_REQUEST_SYSTEM_REQUIRED);
            }
            self.held = false;
        }
    }
}

impl Drop for AcModernStandbyGuard {
    fn drop(&mut self) {
        if self.req != 0 {
            const POWER_REQUEST_SYSTEM_REQUIRED: u32 = 1;
            const POWER_REQUEST_EXECUTION_REQUIRED: u32 = 3;
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn PowerClearRequest(power_request: isize, request_type: u32) -> i32;
            }
            if self.held {
                unsafe {
                    let _ = PowerClearRequest(self.req, POWER_REQUEST_EXECUTION_REQUIRED);
                    let _ = PowerClearRequest(self.req, POWER_REQUEST_SYSTEM_REQUIRED);
                }
            }
            unsafe {
                let _ = CloseHandle(self.req);
            }
        }
    }
}

/// Hold a kernel `PowerRequest` (`SystemRequired | DisplayRequired | ExecutionRequired`) for
/// `hold_secs` seconds via `PowerCreateRequest` / `PowerSetRequest` — the official Windows 11
/// Modern Standby (S0ix) kernel mechanism that exits DRIPS, unfreezes DAM, and powers on the display
/// (even when called from a Session-0 `LocalSystem` service!).
pub fn pulse_kernel_power_wake_request(hold_secs: u64) -> bool {
    const POWER_REQUEST_CONTEXT_VERSION: u32 = 0;
    const POWER_REQUEST_CONTEXT_SIMPLE_STRING: u32 = 0x0000_0001;
    const POWER_REQUEST_DISPLAY_REQUIRED: u32 = 0;
    const POWER_REQUEST_SYSTEM_REQUIRED: u32 = 1;
    const POWER_REQUEST_EXECUTION_REQUIRED: u32 = 3;

    #[repr(C)]
    struct ReasonContext {
        version: u32,
        flags: u32,
        simple_reason_string: *mut u16,
        _pad: [usize; 2], // matches x64 union size (Detailed = 24 bytes, total REASON_CONTEXT = 32 bytes)
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = {
        assert!(size_of::<ReasonContext>() == 32);
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn PowerCreateRequest(context: *const ReasonContext) -> isize;
        fn PowerSetRequest(power_request: isize, request_type: u32) -> i32;
        fn PowerClearRequest(power_request: isize, request_type: u32) -> i32;
    }

    let mut reason = to_wide("RustKVM remote wake");
    let ctx = ReasonContext {
        version: POWER_REQUEST_CONTEXT_VERSION,
        flags: POWER_REQUEST_CONTEXT_SIMPLE_STRING,
        simple_reason_string: reason.as_mut_ptr(),
        _pad: [0; 2],
    };
    let req = unsafe { PowerCreateRequest(&ctx) };
    if req == 0 || req == -1 {
        return false;
    }
    let ok = unsafe {
        let a = PowerSetRequest(req, POWER_REQUEST_SYSTEM_REQUIRED) != 0;
        let b = PowerSetRequest(req, POWER_REQUEST_DISPLAY_REQUIRED) != 0;
        let _ = PowerSetRequest(req, POWER_REQUEST_EXECUTION_REQUIRED);
        a || b
    };
    let secs = hold_secs.clamp(1, 30);
    let _ = thread::Builder::new()
        .name("power-req-release".into())
        .spawn(move || {
            thread::sleep(Duration::from_secs(secs));
            unsafe {
                let _ = PowerClearRequest(req, POWER_REQUEST_EXECUTION_REQUIRED);
                let _ = PowerClearRequest(req, POWER_REQUEST_DISPLAY_REQUIRED);
                let _ = PowerClearRequest(req, POWER_REQUEST_SYSTEM_REQUIRED);
                let _ = CloseHandle(req);
            }
        });
    ok
}

const S0IX_WAKE_EVENT_NAME: &str = "Global\\RustKVM_S0ixWake";
const SYS_CLIENT_STOP_EVENT_NAME: &str = "Global\\RustKVM_SysClientStop_v1";
const GUI_ACTIVATE_EVENT_NAME: &str = "Local\\RustKVM_ActivateWindow_v1";

pub fn open_gui_activate_event() -> isize {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateEventW(
            attrs: *const c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> isize;
    }
    let wname = to_wide(GUI_ACTIVATE_EVENT_NAME);
    unsafe { CreateEventW(null(), 0, 0, wname.as_ptr()) }
}

pub fn signal_gui_activate_event() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetEvent(h_event: isize) -> i32;
    }
    let h = open_gui_activate_event();
    if h != 0 {
        unsafe {
            let _ = SetEvent(h);
            let _ = CloseHandle(h);
        }
    }
}

pub fn allow_window_message(hwnd: isize, msg: u32) {
    if hwnd == 0 {
        return;
    }
    const MSGFLT_ALLOW: u32 = 1;
    unsafe {
        let _ = ChangeWindowMessageFilterEx(hwnd, msg, MSGFLT_ALLOW, null_mut());
    }
}

/// Open or create the cross-session auto-reset Win32 Event shared between Session-0 `RustKVMService`
/// and Session-1 `--system-client` (both run as `NT AUTHORITY\SYSTEM`).
pub fn open_s0ix_wake_event() -> isize {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateEventW(
            attrs: *const c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> isize;
    }
    let wname = to_wide(S0IX_WAKE_EVENT_NAME);
    unsafe { CreateEventW(null(), 0, 0, wname.as_ptr()) }
}

/// Signal Session-1 `--system-client` to perform desktop-session display wake (`SendInput` + `SC_MONITORPOWER`).
pub fn signal_s0ix_wake_event() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetEvent(h_event: isize) -> i32;
    }
    let h = open_s0ix_wake_event();
    if h != 0 {
        unsafe {
            let _ = SetEvent(h);
            let _ = CloseHandle(h);
        }
    }
}

/// Wait up to `timeout_ms` on the cross-session S0ix wake event. Returns `true` if signaled.
pub fn wait_s0ix_wake_event(handle: isize, timeout_ms: u32) -> bool {
    if handle == 0 {
        thread::sleep(Duration::from_millis(timeout_ms as u64));
        return false;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn WaitForSingleObject(h_handle: isize, dw_milliseconds: u32) -> u32;
    }
    unsafe { WaitForSingleObject(handle, timeout_ms) == 0 }
}

/// Open/create cross-session manual-reset event used by Session-0 `RustKVMService` to ask
/// Session-1 `--system-client` to exit gracefully (restoring hidden cursors cleanly via RAII).
pub fn open_sys_client_stop_event() -> isize {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateEventW(
            attrs: *const c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> isize;
    }
    let wname = to_wide(SYS_CLIENT_STOP_EVENT_NAME);
    unsafe { CreateEventW(null(), 1, 0, wname.as_ptr()) }
}

pub fn signal_sys_client_stop_event() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetEvent(h_event: isize) -> i32;
    }
    let h = open_sys_client_stop_event();
    if h != 0 {
        unsafe {
            let _ = SetEvent(h);
            let _ = CloseHandle(h);
        }
    }
}

pub fn reset_sys_client_stop_event() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn ResetEvent(h_event: isize) -> i32;
    }
    let h = open_sys_client_stop_event();
    if h != 0 {
        unsafe {
            let _ = ResetEvent(h);
            let _ = CloseHandle(h);
        }
    }
}

/// Atomically replace `dst` with `src` on NTFS (`MoveFileExW` with `REPLACE_EXISTING | WRITE_THROUGH`)
/// so concurrent readers never observe a half-written or 0-byte truncated `rust-kvm.ini`.
pub fn atomic_replace_file(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    let wsrc = to_wide(&src.to_string_lossy());
    let wdst = to_wide(&dst.to_string_lossy());
    let ok = unsafe {
        MoveFileExW(
            wsrc.as_ptr(),
            wdst.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Silently ensure Windows Firewall allows the running `rust-kvm.exe` binary on ALL profiles
/// (TCP & UDP, any port). Intended for `NT AUTHORITY\SYSTEM` services — zero UAC prompt!
pub fn ensure_firewall_rule_silent() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let exe_str = exe.to_string_lossy();
    let _ = std::process::Command::new("netsh")
        .args(["advfirewall", "firewall", "delete", "rule", "name=RustKVM"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    for proto in ["TCP", "UDP"] {
        let _ = std::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=RustKVM",
                "dir=in",
                "action=allow",
                &format!("program={exe_str}"),
                "enable=yes",
                "profile=any",
                &format!("protocol={proto}"),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
}

/// Full kernel-level wake from Windows 11 Modern Standby (S0ix) — safe to invoke directly from
/// Session-0 `RustKVMService` (`NT AUTHORITY\SYSTEM`). Exits DRIPS, unfreezes Session-1 DAM,
/// powers on the display, and notifies Session-1 `--system-client` to pulse `SendInput`.
pub fn wake_system_from_modern_standby() -> bool {
    const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
    const ES_DISPLAY_REQUIRED: u32 = 0x0000_0002;
    const HWND_BROADCAST: isize = 0xFFFF;
    const SC_MONITORPOWER: usize = 0xF170;

    let pr_ok = pulse_kernel_power_wake_request(10);
    unsafe {
        let _ = SetThreadExecutionState(ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED);
        let _ = SendNotifyMessageW(HWND_BROADCAST, WM_SYSCOMMAND, SC_MONITORPOWER, -1);
    }
    signal_s0ix_wake_event();
    pr_ok
}

/// Immediately wake the local Windows display & system from Monitor-Off / Modern Standby (S0ix).
/// Safe to call from both normal processes and `NT AUTHORITY\SYSTEM` services (even at Lock Screen).
pub fn wake_display_now() {
    const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
    const ES_DISPLAY_REQUIRED: u32 = 0x0000_0002;
    const HWND_BROADCAST: isize = 0xFFFF;
    const SC_MONITORPOWER: usize = 0xF170;
    let _ = pulse_kernel_power_wake_request(4);
    unsafe {
        let _ = SetThreadExecutionState(ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED);
    }
    let _ = sync_thread_to_input_desktop();
    // Harmless 0-delta mouse move resets Windows' display idle timer cleanly without shifting pointer
    let wake_input = INPUT {
        r#type: INPUT_MOUSE,
        u: InputUnion {
            mi: MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouse_data: 0,
                dw_flags: MOUSEEVENTF_MOVE,
                time: 0,
                dw_extra_info: 0,
            },
        },
    };
    unsafe {
        let _ = SendInput(1, &wake_input, size_of::<INPUT>() as i32);
    }
    // Non-blocking monitor power-ON notice (-1 = power on)
    unsafe {
        let _ = SendNotifyMessageW(HWND_BROADCAST, WM_SYSCOMMAND, SC_MONITORPOWER, -1);
    }
}

#[repr(C)]
struct POWERBROADCAST_SETTING {
    power_setting: [u8; 16],
    data_length: u32,
    data: [u8; 1],
}

// GUID_CONSOLE_DISPLAY_STATE = {6FE69556-704A-47A0-8F24-C28D936FDA47} (verified in winnt.h:16655)
const GUID_CONSOLE_DISPLAY_STATE: [u8; 16] = [
    0x56, 0x95, 0xE6, 0x6F, 0x4A, 0x70, 0xA0, 0x47, 0x8F, 0x24, 0xC2, 0x8D, 0x93, 0x6F, 0xDA,
    0x47,
];
// GUID_SESSION_DISPLAY_STATUS = {2B84C20E-AD23-4DDF-93DB-05FFBD7EFCA5} (verified in winnt.h:18269)
const GUID_SESSION_DISPLAY_STATUS: [u8; 16] = [
    0x0E, 0xC2, 0x84, 0x2B, 0x23, 0xAD, 0xDF, 0x4D, 0x93, 0xDB, 0x05, 0xFF, 0xBD, 0x7E, 0xFC,
    0xA5,
];
// GUID_MONITOR_POWER_ON = {02731015-4510-4526-99E6-E5A17EBD1AEA} (verified in winnt.h:16619)
const GUID_MONITOR_POWER_ON: [u8; 16] = [
    0x15, 0x10, 0x73, 0x02, 0x10, 0x45, 0x26, 0x45, 0x99, 0xE6, 0xE5, 0xA1, 0x7E, 0xBD, 0x1A,
    0xEA,
];

static POWER_STATE_CURRENT: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(crate::protocol::POWER_STATE_AWAKE);
static POWER_STATE_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Returns the latest observed Windows power/display state (`POWER_STATE_*`).
pub fn current_power_state() -> (u8, u32) {
    (
        POWER_STATE_CURRENT.load(std::sync::atomic::Ordering::Acquire),
        POWER_STATE_SEQ.load(std::sync::atomic::Ordering::Acquire),
    )
}

/// Mark power state back to Awake (e.g. right after handling `TcpMessage::WakeUp`).
pub fn set_power_state_awake() {
    let prev = POWER_STATE_CURRENT.swap(
        crate::protocol::POWER_STATE_AWAKE,
        std::sync::atomic::Ordering::AcqRel,
    );
    if prev != crate::protocol::POWER_STATE_AWAKE {
        POWER_STATE_SEQ.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }
}

unsafe extern "system" fn power_monitor_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    const PBT_APMSUSPEND: usize = 0x0004;
    const PBT_APMRESUMESUSPEND: usize = 0x0007;
    const PBT_APMRESUMEAUTOMATIC: usize = 0x0012;
    const PBT_POWERSETTINGCHANGE: usize = 0x8013;

    if msg == WM_POWERBROADCAST {
        let new_state = match wparam {
            PBT_APMSUSPEND => Some(crate::protocol::POWER_STATE_SLEEPING),
            PBT_APMRESUMESUSPEND | PBT_APMRESUMEAUTOMATIC => {
                Some(crate::protocol::POWER_STATE_AWAKE)
            }
            PBT_POWERSETTINGCHANGE if lparam != 0 => {
                let pbs = unsafe { &*(lparam as *const POWERBROADCAST_SETTING) };
                let is_display_guid = pbs.power_setting == GUID_CONSOLE_DISPLAY_STATE
                    || pbs.power_setting == GUID_SESSION_DISPLAY_STATUS
                    || pbs.power_setting == GUID_MONITOR_POWER_ON;
                if is_display_guid && pbs.data_length >= 1 {
                    match pbs.data[0] {
                        0 => Some(crate::protocol::POWER_STATE_DISPLAY_OFF),
                        1 => Some(crate::protocol::POWER_STATE_AWAKE),
                        _ => None, // 2 = dimmed (still readable)
                    }
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(st) = new_state {
            let prev = POWER_STATE_CURRENT.swap(st, std::sync::atomic::Ordering::AcqRel);
            if prev != st {
                POWER_STATE_SEQ.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            }
        }
        return 1;
    }
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// RAII background listener tracking Windows monitor power (Display Off/On) & Sleep/Hibernate
/// via all three Windows display-power GUIDs (`GUID_CONSOLE_DISPLAY_STATE`,
/// `GUID_SESSION_DISPLAY_STATUS`, `GUID_MONITOR_POWER_ON`) + `RegisterSuspendResumeNotification`.
pub struct PowerStateMonitor {
    tid: std::sync::Arc<std::sync::atomic::AtomicU32>,
    handle: Option<thread::JoinHandle<()>>,
    reg_summary: String,
}

impl PowerStateMonitor {
    pub fn start() -> Self {
        let tid = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let t_tid = std::sync::Arc::clone(&tid);
        let (tx, rx) = std::sync::mpsc::sync_channel::<String>(1);
        let handle = thread::Builder::new()
            .name("power-monitor".into())
            .spawn(move || {
                const DEVICE_NOTIFY_WINDOW_HANDLE: u32 = 0;
                t_tid.store(unsafe { GetCurrentThreadId() }, std::sync::atomic::Ordering::Release);
                let _ = sync_thread_to_input_desktop();

                let class_name = to_wide("RustKvmPowerMonitor");
                let empty = [0u16; 1];
                let hinst = current_module_handle();
                let hwnd = unsafe {
                    let mut wc: WNDCLASSEXW = zeroed();
                    wc.cb_size = size_of::<WNDCLASSEXW>() as u32;
                    wc.lpfn_wnd_proc = Some(power_monitor_wnd_proc);
                    wc.h_instance = hinst;
                    wc.lpsz_class_name = class_name.as_ptr();
                    let _ = RegisterClassExW(&wc);
                    // Must be a top-level hidden WS_POPUP window (NOT HWND_MESSAGE) to receive WM_POWERBROADCAST
                    CreateWindowExW(
                        WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                        class_name.as_ptr(),
                        empty.as_ptr(),
                        WS_POPUP,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        hinst,
                        null_mut(),
                    )
                };
                if hwnd == 0 {
                    let _ = tx.try_send("hwnd=failed".to_string());
                    return;
                }
                let h_console = unsafe {
                    RegisterPowerSettingNotification(
                        hwnd,
                        &GUID_CONSOLE_DISPLAY_STATE,
                        DEVICE_NOTIFY_WINDOW_HANDLE,
                    )
                };
                let h_session = unsafe {
                    RegisterPowerSettingNotification(
                        hwnd,
                        &GUID_SESSION_DISPLAY_STATUS,
                        DEVICE_NOTIFY_WINDOW_HANDLE,
                    )
                };
                let h_monitor = unsafe {
                    RegisterPowerSettingNotification(
                        hwnd,
                        &GUID_MONITOR_POWER_ON,
                        DEVICE_NOTIFY_WINDOW_HANDLE,
                    )
                };
                let h_susp = unsafe {
                    RegisterSuspendResumeNotification(hwnd, DEVICE_NOTIFY_WINDOW_HANDLE)
                };
                let flag = |h: isize| if h != 0 { "ok" } else { "no" };
                let _ = tx.try_send(format!(
                    "console={}, session={}, monitor={}, suspend={}",
                    flag(h_console),
                    flag(h_session),
                    flag(h_monitor),
                    flag(h_susp),
                ));

                let mut msg: MSG = unsafe { zeroed() };
                loop {
                    let ret = unsafe { GetMessageW(&mut msg, 0, 0, 0) };
                    if ret <= 0 {
                        break;
                    }
                    unsafe {
                        let _ = TranslateMessage(&msg);
                        let _ = DispatchMessageW(&msg);
                    }
                }

                unsafe {
                    if h_susp != 0 {
                        let _ = UnregisterSuspendResumeNotification(h_susp);
                    }
                    if h_monitor != 0 {
                        let _ = UnregisterPowerSettingNotification(h_monitor);
                    }
                    if h_session != 0 {
                        let _ = UnregisterPowerSettingNotification(h_session);
                    }
                    if h_console != 0 {
                        let _ = UnregisterPowerSettingNotification(h_console);
                    }
                    let _ = DestroyWindow(hwnd);
                }
            })
            .ok();
        let reg_summary = rx
            .recv_timeout(std::time::Duration::from_millis(400))
            .unwrap_or_else(|_| "pending".to_string());
        Self {
            tid,
            handle,
            reg_summary,
        }
    }

    pub fn summary(&self) -> &str {
        &self.reg_summary
    }
}

impl Drop for PowerStateMonitor {
    fn drop(&mut self) {
        let tid = self.tid.load(std::sync::atomic::Ordering::Acquire);
        if tid != 0 {
            unsafe {
                let _ = PostThreadMessageW(tid, WM_QUIT, 0, 0);
            }
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibIpAddrRow {
    dw_addr: u32,
    dw_index: u32,
    dw_mask: u32,
    dw_bcast_addr: u32,
    dw_reasm_size: u32,
    unused1: u16,
    w_type: u16,
}

const _: () = {
    assert!(size_of::<MibIpAddrRow>() == 24);
};

/// Return all active non-loopback IPv4 interfaces as `(local_ip, subnet_broadcast_ip)`.
pub fn local_ipv4_interfaces() -> Vec<(std::net::Ipv4Addr, std::net::Ipv4Addr)> {
    let mut size: u32 = 0;
    unsafe {
        let _ = GetIpAddrTable(null_mut(), &mut size, 0);
    }
    if size < 4 {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize + 64];
    let mut actual_size = buf.len() as u32;
    let status = unsafe { GetIpAddrTable(buf.as_mut_ptr(), &mut actual_size, 1) };
    if status != 0 {
        return Vec::new();
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut out = Vec::new();
    for i in 0..count {
        let off = 4 + i * size_of::<MibIpAddrRow>();
        if off + size_of::<MibIpAddrRow>() > buf.len() {
            break;
        }
        let row = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const MibIpAddrRow) };
        let ip_bytes = row.dw_addr.to_ne_bytes();
        let mask_bytes = row.dw_mask.to_ne_bytes();
        let ip = std::net::Ipv4Addr::from(ip_bytes);
        if ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() {
            continue;
        }
        let bcast = std::net::Ipv4Addr::new(
            ip_bytes[0] | !mask_bytes[0],
            ip_bytes[1] | !mask_bytes[1],
            ip_bytes[2] | !mask_bytes[2],
            ip_bytes[3] | !mask_bytes[3],
        );
        out.push((ip, bcast));
    }
    out
}

/// Return all active non-loopback IPv4 interfaces as `(local_ip, subnet_mask)`.
pub fn local_ipv4_subnets() -> Vec<(std::net::Ipv4Addr, std::net::Ipv4Addr)> {
    let mut size: u32 = 0;
    unsafe {
        let _ = GetIpAddrTable(null_mut(), &mut size, 0);
    }
    if size < 4 {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize + 64];
    let mut actual_size = buf.len() as u32;
    let status = unsafe { GetIpAddrTable(buf.as_mut_ptr(), &mut actual_size, 1) };
    if status != 0 {
        return Vec::new();
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut out = Vec::new();
    for i in 0..count {
        let off = 4 + i * size_of::<MibIpAddrRow>();
        if off + size_of::<MibIpAddrRow>() > buf.len() {
            break;
        }
        let row = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const MibIpAddrRow) };
        let ip = std::net::Ipv4Addr::from(row.dw_addr.to_ne_bytes());
        let mask = std::net::Ipv4Addr::from(row.dw_mask.to_ne_bytes());
        if ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() {
            continue;
        }
        out.push((ip, mask));
    }
    out
}

pub fn enable_utf8_console() {
    unsafe {
        let _ = SetConsoleOutputCP(65001);
        let _ = SetConsoleCP(65001);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct VirtualScreen {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
}

impl VirtualScreen {
    pub fn right(&self) -> i32 {
        self.left + self.width
    }

    pub fn bottom(&self) -> i32 {
        self.top + self.height
    }
}

pub fn enable_per_monitor_dpi() {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

pub fn virtual_screen() -> VirtualScreen {
    unsafe {
        let left = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let top = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let width = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
        let height = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
        VirtualScreen {
            left,
            top,
            width,
            height,
        }
    }
}

pub fn primary_screen() -> VirtualScreen {
    unsafe {
        let width = GetSystemMetrics(SM_CXSCREEN).max(1);
        let height = GetSystemMetrics(SM_CYSCREEN).max(1);
        VirtualScreen {
            left: 0,
            top: 0,
            width,
            height,
        }
    }
}

/// Returns the monitor bounds containing `pt` (or nearest monitor).
pub fn monitor_rect_at(pt: POINT) -> VirtualScreen {
    unsafe {
        let hmon = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
        if hmon != 0 {
            let mut mi: MONITORINFO = zeroed();
            mi.cb_size = size_of::<MONITORINFO>() as u32;
            if GetMonitorInfoW(hmon, &mut mi) != 0 {
                return VirtualScreen {
                    left: mi.rc_monitor.left,
                    top: mi.rc_monitor.top,
                    width: (mi.rc_monitor.right - mi.rc_monitor.left).max(1),
                    height: (mi.rc_monitor.bottom - mi.rc_monitor.top).max(1),
                };
            }
        }
    }
    virtual_screen()
}

/// Returns true if a physical monitor exists at point `(x, y)`.
pub fn has_monitor_at(x: i32, y: i32) -> bool {
    unsafe { MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONULL) != 0 }
}

pub fn primary_center() -> (i32, i32) {
    unsafe {
        let w = GetSystemMetrics(SM_CXSCREEN).max(100);
        let h = GetSystemMetrics(SM_CYSCREEN).max(100);
        (w / 2, h / 2)
    }
}

/// Returns `None` when the interactive desktop is temporarily inaccessible (e.g. UAC Secure Desktop or Lock Screen).
pub fn get_cursor_pos() -> Option<POINT> {
    let mut pt = POINT::default();
    if unsafe { GetCursorPos(&mut pt) } != 0 {
        Some(pt)
    } else {
        None
    }
}

pub fn set_cursor_pos(x: i32, y: i32) {
    unsafe {
        let _ = SetCursorPos(x, y);
    }
}

pub fn set_ctrl_handler(handler: CtrlHandler) {
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(handler), 1);
    }
}

pub fn current_module_handle() -> isize {
    unsafe { GetModuleHandleW(null()) }
}

/// Exact inverse mapping of Windows MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK coordinates.
pub fn pixel_to_abs(px: i32, origin: i32, size: i32) -> i32 {
    let size = size.max(1) as i64;
    let rel = (px - origin).clamp(0, (size - 1) as i32) as i64;
    (((rel * 65536) + 32768) / size).clamp(0, 65535) as i32
}

pub fn send_mouse_abs(x: i32, y: i32, vs: &VirtualScreen) -> bool {
    let abs_x = pixel_to_abs(x, vs.left, vs.width);
    let abs_y = pixel_to_abs(y, vs.top, vs.height);
    send_mouse_abs_norm(abs_x as u16, abs_y as u16)
}

/// Inject an absolute virtual-desktop mouse position directly from normalized `0..=65535` coords.
pub fn send_mouse_abs_norm(norm_x: u16, norm_y: u16) -> bool {
    let input = INPUT {
        r#type: INPUT_MOUSE,
        u: InputUnion {
            mi: MOUSEINPUT {
                dx: norm_x as i32,
                dy: norm_y as i32,
                mouse_data: 0,
                dw_flags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                time: 0,
                dw_extra_info: 0,
            },
        },
    };
    unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) > 0 }
}

pub fn send_mouse_rel(dx: i32, dy: i32) -> bool {
    if dx == 0 && dy == 0 {
        return true;
    }
    let input = INPUT {
        r#type: INPUT_MOUSE,
        u: InputUnion {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouse_data: 0,
                dw_flags: MOUSEEVENTF_MOVE,
                time: 0,
                dw_extra_info: 0,
            },
        },
    };
    unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) > 0 }
}

pub fn send_mouse_button(button: MouseButton, down: bool) -> bool {
    let (dw_flags, mouse_data) = match (button, down) {
        (MouseButton::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
        (MouseButton::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
        (MouseButton::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
        (MouseButton::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
        (MouseButton::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
        (MouseButton::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
        (MouseButton::X1, true) => (MOUSEEVENTF_XDOWN, XBUTTON1),
        (MouseButton::X1, false) => (MOUSEEVENTF_XUP, XBUTTON1),
        (MouseButton::X2, true) => (MOUSEEVENTF_XDOWN, XBUTTON2),
        (MouseButton::X2, false) => (MOUSEEVENTF_XUP, XBUTTON2),
    };
    let input = INPUT {
        r#type: INPUT_MOUSE,
        u: InputUnion {
            mi: MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouse_data,
                dw_flags,
                time: 0,
                dw_extra_info: 0,
            },
        },
    };
    unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) > 0 }
}

pub fn send_mouse_wheel(delta: i16, horizontal: bool) -> bool {
    let input = INPUT {
        r#type: INPUT_MOUSE,
        u: InputUnion {
            mi: MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouse_data: (delta as i32) as u32,
                dw_flags: if horizontal {
                    MOUSEEVENTF_HWHEEL
                } else {
                    MOUSEEVENTF_WHEEL
                },
                time: 0,
                dw_extra_info: 0,
            },
        },
    };
    unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) > 0 }
}

fn build_key_input(
    vk: u16,
    scan: u16,
    down: bool,
    extended: bool,
    extra_info: usize,
) -> KEYBDINPUT {
    const MAPVK_VK_TO_VSC: u32 = 0;

    // Mask to 8-bit AT scancode (strips 0xE0/0x02 prefix bits, e.g. AltGr synthetic LCtrl).
    let mut w_scan = scan & 0x00FF;
    if w_scan == 0 && vk != 0 {
        w_scan = (unsafe { MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC) } & 0x00FF) as u16;
    }

    let mut flags = 0u32;
    if !down {
        flags |= KEYEVENTF_KEYUP;
    }

    // Left modifiers are never extended (EXTENDEDKEY on VK_LSHIFT/LCONTROL/LMENU flips them
    // to the right-hand key in win32k); Right Shift/Ctrl/Alt and Win/Apps ARE extended in
    // SendInput virtual-key mode so Windows updates VK_RSHIFT/VK_RCONTROL/VK_RMENU accurately
    // (and without KEYEVENTF_SCANCODE, scan 0x36 never collides with invalid scancode 0xE036).
    let force_not_extended = matches!(vk, VK_LSHIFT | VK_LCONTROL | VK_LMENU);
    let force_extended = matches!(
        vk,
        VK_RSHIFT | VK_RCONTROL | VK_RMENU | VK_LWIN | VK_RWIN | VK_APPS
    );
    if !force_not_extended && (extended || force_extended) {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }

    // Populate BOTH wVk and wScan WITHOUT KEYEVENTF_SCANCODE when wVk != 0
    // (same pattern as PowerToys Mouse Without Borders, Deskflow/Synergy, and RustDesk):
    // ensures Windows updates gafAsyncKeyState, triggers global RegisterHotKey combos
    // (e.g. Ctrl+Alt+A, Alt+A, Win+Shift+S), delivers exact VK_LCONTROL/VK_LMENU to
    // WH_KEYBOARD_LL hooks, and still passes hardware scanCode to games/DirectInput.
    let w_vk = if vk != 0 {
        vk
    } else {
        flags |= KEYEVENTF_SCANCODE;
        0
    };

    KEYBDINPUT {
        w_vk,
        w_scan,
        dw_flags: flags,
        time: 0,
        dw_extra_info: extra_info,
    }
}

/// Inject a keyboard event on the Client (Laptop) with `dwExtraInfo = 0`.
pub fn send_key(vk: u16, scan: u16, down: bool, extended: bool) -> bool {
    let ki = build_key_input(vk, scan, down, extended, 0);
    let input = INPUT {
        r#type: INPUT_KEYBOARD,
        u: InputUnion { ki },
    };
    unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) > 0 }
}

/// Inject a tagged local keyboard event on the Host (e.g. releasing local modifiers on
/// Ctrl+Alt+F12 or typing from the Mobile Portal) so the Host's own `WH_KEYBOARD_LL` hook
/// skips it via `RUST_KVM_EXTRA_INFO`.
pub fn send_key_local(vk: u16, scan: u16, down: bool, extended: bool) -> bool {
    let ki = build_key_input(vk, scan, down, extended, RUST_KVM_EXTRA_INFO);
    let input = INPUT {
        r#type: INPUT_KEYBOARD,
        u: InputUnion { ki },
    };
    unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) > 0 }
}

/// Inject a UTF-8 string cleanly across BOTH normal apps AND Windows Lock Screen / Password / PIN
/// fields (`LogonUI.exe`, Windows Hello PIN, UAC, terminals, games):
/// - Printable ASCII characters (digits, letters, symbols) & Enter/Tab/Backspace are sent as real
///   virtual-key + hardware-scancode events (`VkKeyScanW` + `MapVirtualKeyW` + CapsLock-aware Shift),
///   because Windows password/PIN credential providers silently ignore `KEYEVENTF_UNICODE (wVk=0)`!
/// - Non-ASCII characters (Chinese IME, CJK punctuation, emoji) use `KEYEVENTF_UNICODE`.
pub fn send_unicode_text(text: &str, local_tag: bool) -> bool {
    const KEYEVENTF_UNICODE: u32 = 0x0004;
    const VK_BACK_U16: u16 = 0x08;
    const VK_TAB_U16: u16 = 0x09;
    const VK_RETURN_U16: u16 = 0x0D;
    const VK_CAPITAL_I32: i32 = 0x14;
    if text.is_empty() {
        return true;
    }
    let extra = if local_tag { RUST_KVM_EXTRA_INFO } else { 0 };
    let caps_on = unsafe { (GetKeyState(VK_CAPITAL_I32) & 1) != 0 };
    let multi = text.chars().count() > 1;
    let mut all_ok = true;

    let send_batch = |batch: &[INPUT]| -> bool {
        if batch.is_empty() {
            return true;
        }
        unsafe { SendInput(batch.len() as u32, batch.as_ptr(), size_of::<INPUT>() as i32) > 0 }
    };

    for ch in text.chars() {
        if ch == '\r' || ch == '\n' {
            let batch = [
                INPUT {
                    r#type: INPUT_KEYBOARD,
                    u: InputUnion {
                        ki: build_key_input(VK_RETURN_U16, 0, true, false, extra),
                    },
                },
                INPUT {
                    r#type: INPUT_KEYBOARD,
                    u: InputUnion {
                        ki: build_key_input(VK_RETURN_U16, 0, false, false, extra),
                    },
                },
            ];
            all_ok &= send_batch(&batch);
            if multi {
                std::thread::sleep(std::time::Duration::from_millis(8));
            }
            continue;
        }
        if ch == '\t' || ch == '\x08' {
            let vk = if ch == '\t' { VK_TAB_U16 } else { VK_BACK_U16 };
            let batch = [
                INPUT {
                    r#type: INPUT_KEYBOARD,
                    u: InputUnion {
                        ki: build_key_input(vk, 0, true, false, extra),
                    },
                },
                INPUT {
                    r#type: INPUT_KEYBOARD,
                    u: InputUnion {
                        ki: build_key_input(vk, 0, false, false, extra),
                    },
                },
            ];
            all_ok &= send_batch(&batch);
            if multi {
                std::thread::sleep(std::time::Duration::from_millis(6));
            }
            continue;
        }

        if ch.is_ascii() && (0x20..=0x7E).contains(&(ch as u32)) {
            let mapped = unsafe { VkKeyScanW(ch as u16) };
            if mapped != -1 {
                let vk = (mapped & 0xFF) as u16;
                let shift_state = ((mapped >> 8) & 0xFF) as u8;
                let mut need_shift = (shift_state & 1) != 0;
                if ch.is_ascii_alphabetic() && caps_on {
                    need_shift = !need_shift;
                }
                let need_ctrl = (shift_state & 2) != 0;
                let need_alt = (shift_state & 4) != 0;

                let mut batch: Vec<INPUT> = Vec::with_capacity(8);
                if need_ctrl {
                    batch.push(INPUT {
                        r#type: INPUT_KEYBOARD,
                        u: InputUnion {
                            ki: build_key_input(VK_LCONTROL, 0, true, false, extra),
                        },
                    });
                }
                if need_alt {
                    batch.push(INPUT {
                        r#type: INPUT_KEYBOARD,
                        u: InputUnion {
                            ki: build_key_input(VK_LMENU, 0, true, false, extra),
                        },
                    });
                }
                if need_shift {
                    batch.push(INPUT {
                        r#type: INPUT_KEYBOARD,
                        u: InputUnion {
                            ki: build_key_input(VK_LSHIFT, 0, true, false, extra),
                        },
                    });
                }
                batch.push(INPUT {
                    r#type: INPUT_KEYBOARD,
                    u: InputUnion {
                        ki: build_key_input(vk, 0, true, false, extra),
                    },
                });
                batch.push(INPUT {
                    r#type: INPUT_KEYBOARD,
                    u: InputUnion {
                        ki: build_key_input(vk, 0, false, false, extra),
                    },
                });
                if need_shift {
                    batch.push(INPUT {
                        r#type: INPUT_KEYBOARD,
                        u: InputUnion {
                            ki: build_key_input(VK_LSHIFT, 0, false, false, extra),
                        },
                    });
                }
                if need_alt {
                    batch.push(INPUT {
                        r#type: INPUT_KEYBOARD,
                        u: InputUnion {
                            ki: build_key_input(VK_LMENU, 0, false, false, extra),
                        },
                    });
                }
                if need_ctrl {
                    batch.push(INPUT {
                        r#type: INPUT_KEYBOARD,
                        u: InputUnion {
                            ki: build_key_input(VK_LCONTROL, 0, false, false, extra),
                        },
                    });
                }
                all_ok &= send_batch(&batch);
                if multi {
                    // Gentle cadence so Windows Lock Screen / Hello PIN Credential Provider never drops keys
                    std::thread::sleep(std::time::Duration::from_millis(8));
                }
                continue;
            }
        }

        // Non-ASCII (Chinese, emoji, symbols outside current keyboard layout): KEYEVENTF_UNICODE
        let mut utf16 = [0u16; 2];
        let units = ch.encode_utf16(&mut utf16);
        let mut batch: Vec<INPUT> = Vec::with_capacity(units.len() * 2);
        for &u in units.iter() {
            batch.push(INPUT {
                r#type: INPUT_KEYBOARD,
                u: InputUnion {
                    ki: KEYBDINPUT {
                        w_vk: 0,
                        w_scan: u,
                        dw_flags: KEYEVENTF_UNICODE,
                        time: 0,
                        dw_extra_info: extra,
                    },
                },
            });
            batch.push(INPUT {
                r#type: INPUT_KEYBOARD,
                u: InputUnion {
                    ki: KEYBDINPUT {
                        w_vk: 0,
                        w_scan: u,
                        dw_flags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                        time: 0,
                        dw_extra_info: extra,
                    },
                },
            });
        }
        all_ok &= send_batch(&batch);
    }
    all_ok
}

/// Trigger Windows Secure Attention Sequence (`Ctrl+Alt+Del`) via `sas.dll!SendSAS` when running
/// with SYSTEM / service privileges (unlocks Windows Lock Screen & Ctrl+Alt+Del screens).
pub fn trigger_secure_attention_sequence() -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(name: *const u16) -> isize;
        fn GetProcAddress(hmod: isize, name: *const u8) -> *const c_void;
        fn FreeLibrary(hmod: isize) -> i32;
    }
    unsafe {
        let dll = to_wide("sas.dll");
        let h = LoadLibraryW(dll.as_ptr());
        if h == 0 {
            return false;
        }
        let p = GetProcAddress(h, b"SendSAS\0".as_ptr());
        if p.is_null() {
            let _ = FreeLibrary(h);
            return false;
        }
        let send_sas: unsafe extern "system" fn(i32) = std::mem::transmute(p);
        send_sas(0); // FALSE = called from service / SYSTEM context
        let _ = FreeLibrary(h);
        true
    }
}

/// Inject an absolute mouse position normalized `0..=65535` within a specific monitor `rect`
/// (e.g. Desktop primary or secondary monitor) into the Windows virtual desktop.
pub fn send_mouse_abs_on_rect(
    norm_x: u16,
    norm_y: u16,
    rect: VirtualScreen,
    local_tag: bool,
) -> bool {
    let px = rect.left + ((norm_x as i64 * (rect.width.max(1) as i64 - 1)) / 65535) as i32;
    let py = rect.top + ((norm_y as i64 * (rect.height.max(1) as i64 - 1)) / 65535) as i32;
    let vs = virtual_screen();
    let abs_x = pixel_to_abs(px, vs.left, vs.width);
    let abs_y = pixel_to_abs(py, vs.top, vs.height);
    let input = INPUT {
        r#type: INPUT_MOUSE,
        u: InputUnion {
            mi: MOUSEINPUT {
                dx: abs_x,
                dy: abs_y,
                mouse_data: 0,
                dw_flags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                time: 0,
                dw_extra_info: if local_tag { RUST_KVM_EXTRA_INFO } else { 0 },
            },
        },
    };
    unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) > 0 }
}

/// Inject a local-tagged relative mouse move on the Host (ignored by Host's edge-switch hook).
pub fn send_mouse_rel_local(dx: i32, dy: i32) -> bool {
    if dx == 0 && dy == 0 {
        return true;
    }
    let input = INPUT {
        r#type: INPUT_MOUSE,
        u: InputUnion {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouse_data: 0,
                dw_flags: MOUSEEVENTF_MOVE,
                time: 0,
                dw_extra_info: RUST_KVM_EXTRA_INFO,
            },
        },
    };
    unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) > 0 }
}

/// Inject a local-tagged mouse button event on the Host.
pub fn send_mouse_button_local(button: MouseButton, down: bool) -> bool {
    let (dw_flags, mouse_data) = match (button, down) {
        (MouseButton::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
        (MouseButton::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
        (MouseButton::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
        (MouseButton::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
        (MouseButton::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
        (MouseButton::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
        (MouseButton::X1, true) => (MOUSEEVENTF_XDOWN, XBUTTON1),
        (MouseButton::X1, false) => (MOUSEEVENTF_XUP, XBUTTON1),
        (MouseButton::X2, true) => (MOUSEEVENTF_XDOWN, XBUTTON2),
        (MouseButton::X2, false) => (MOUSEEVENTF_XUP, XBUTTON2),
    };
    let input = INPUT {
        r#type: INPUT_MOUSE,
        u: InputUnion {
            mi: MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouse_data,
                dw_flags,
                time: 0,
                dw_extra_info: RUST_KVM_EXTRA_INFO,
            },
        },
    };
    unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) > 0 }
}

/// Inject a local-tagged mouse wheel event on the Host.
pub fn send_mouse_wheel_local(delta: i16, horizontal: bool) -> bool {
    let input = INPUT {
        r#type: INPUT_MOUSE,
        u: InputUnion {
            mi: MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouse_data: (delta as i32) as u32,
                dw_flags: if horizontal {
                    MOUSEEVENTF_HWHEEL
                } else {
                    MOUSEEVENTF_WHEEL
                },
                time: 0,
                dw_extra_info: RUST_KVM_EXTRA_INFO,
            },
        },
    };
    unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) > 0 }
}

/// Create a tiny virtually invisible topmost window used on the Server to hide the local cursor
/// while controlling the remote laptop, AND to receive custom `WM_APP_*` control messages.
pub fn create_hider_window(wnd_proc: WndProc) -> Option<isize> {
    let class_name: Vec<u16> = "RustKvmCursorHider\0".encode_utf16().collect();
    let empty: [u16; 1] = [0];
    let hinst = current_module_handle();

    unsafe {
        let mut wc: WNDCLASSEXW = zeroed();
        wc.cb_size = size_of::<WNDCLASSEXW>() as u32;
        wc.lpfn_wnd_proc = Some(wnd_proc);
        wc.h_instance = hinst;
        wc.lpsz_class_name = class_name.as_ptr();
        let _ = RegisterClassExW(&wc);

        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED,
            class_name.as_ptr(),
            empty.as_ptr(),
            WS_POPUP,
            0,
            0,
            32,
            32,
            0,
            0,
            hinst,
            null_mut(),
        );
        if hwnd == 0 {
            return None;
        }
        // Alpha = 1/255: invisible to eyes, yet receives WM_SETCURSOR so pointer completely hides.
        if SetLayeredWindowAttributes(hwnd, 0, 1, LWA_ALPHA) == 0 {
            let _ = DestroyWindow(hwnd);
            return None;
        }
        Some(hwnd)
    }
}

pub fn show_hider_at(hwnd: isize, cx: i32, cy: i32) {
    if hwnd == 0 {
        return;
    }
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            cx - 16,
            cy - 16,
            32,
            32,
            SWP_NOACTIVATE | SWP_SHOWWINDOW,
        );
    }
}

pub fn hide_hider(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    unsafe {
        let _ = ShowWindow(hwnd, SW_HIDE);
    }
}

pub fn destroy_window(hwnd: isize) {
    if hwnd != 0 {
        unsafe {
            let _ = DestroyWindow(hwnd);
        }
    }
}

pub fn hide_cursor_now() {
    unsafe {
        let _ = SetCursor(0);
    }
}

pub fn default_wnd_proc(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize {
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

const MAX_CLIPBOARD_UTF16_UNITS: usize = 1_048_576;

/// Decode a NUL-terminated UTF-16 clipboard buffer strictly within its allocated bounds.
/// Returns `None` if no NUL terminator exists within `units` (capped at 1M UTF-16 code units).
fn decode_bounded_utf16_nul_terminated(units: &[u16]) -> Option<String> {
    let bounded = &units[..units.len().min(MAX_CLIPBOARD_UTF16_UNITS)];
    let nul_pos = bounded.iter().position(|&u| u == 0)?;
    Some(String::from_utf16_lossy(&bounded[..nul_pos]))
}

/// Read UTF-8 text from the Windows clipboard (`CF_UNICODETEXT`).
pub fn get_clipboard_text() -> Option<String> {
    struct ClipboardGuard;
    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }
    struct GlobalLockGuard(isize);
    impl Drop for GlobalLockGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = GlobalUnlock(self.0);
            }
        }
    }

    unsafe {
        let mut opened = false;
        for _ in 0..5 {
            if OpenClipboard(0) != 0 {
                opened = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        if !opened {
            return None;
        }
        let _clip_guard = ClipboardGuard;

        let handle = GetClipboardData(CF_UNICODETEXT);
        if handle == 0 {
            return None;
        }
        let byte_len = GlobalSize(handle);
        let max_units = (byte_len / size_of::<u16>()).min(MAX_CLIPBOARD_UTF16_UNITS);
        if max_units == 0 {
            return None;
        }
        let ptr = GlobalLock(handle) as *const u16;
        if ptr.is_null() {
            return None;
        }
        let _lock_guard = GlobalLockGuard(handle);
        if (ptr as usize) % std::mem::align_of::<u16>() == 0 {
            let slice = std::slice::from_raw_parts(ptr, max_units);
            decode_bounded_utf16_nul_terminated(slice)
        } else {
            let mut copy = Vec::with_capacity(max_units);
            for i in 0..max_units {
                let u = std::ptr::read_unaligned(ptr.add(i));
                copy.push(u);
                if u == 0 {
                    break;
                }
            }
            decode_bounded_utf16_nul_terminated(&copy)
        }
    }
}

/// Write UTF-8 text to the Windows clipboard (`CF_UNICODETEXT`).
pub fn set_clipboard_text(text: &str) -> bool {
    let utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = utf16.len() * size_of::<u16>();

    unsafe {
        let mut opened = false;
        for _ in 0..5 {
            if OpenClipboard(0) != 0 {
                opened = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        if !opened {
            return false;
        }

        let _ = EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if hmem == 0 {
            let _ = CloseClipboard();
            return false;
        }

        let dst = GlobalLock(hmem) as *mut u16;
        if dst.is_null() {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return false;
        }
        std::ptr::copy_nonoverlapping(utf16.as_ptr(), dst, utf16.len());
        let _ = GlobalUnlock(hmem);

        let ok = SetClipboardData(CF_UNICODETEXT, hmem) != 0;
        if !ok {
            let _ = GlobalFree(hmem);
        }
        let _ = CloseClipboard();
        ok
    }
}

/// Read file/folder paths copied in Windows Explorer (`CF_HDROP`).
pub fn get_clipboard_files() -> Option<Vec<std::path::PathBuf>> {
    unsafe {
        if IsClipboardFormatAvailable(CF_HDROP) == 0 {
            return None;
        }
        let mut opened = false;
        for _ in 0..5 {
            if OpenClipboard(0) != 0 {
                opened = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        if !opened {
            return None;
        }

        let hdrop = GetClipboardData(CF_HDROP);
        let result = if hdrop != 0 {
            let count = DragQueryFileW(hdrop, 0xFFFF_FFFF, null_mut(), 0);
            if count > 0 && count <= 4096 {
                let mut paths = Vec::with_capacity(count as usize);
                for i in 0..count {
                    let len = DragQueryFileW(hdrop, i, null_mut(), 0);
                    if len > 0 && len < 32768 {
                        let mut buf = vec![0u16; (len + 1) as usize];
                        let copied = DragQueryFileW(hdrop, i, buf.as_mut_ptr(), buf.len() as u32);
                        if copied > 0 {
                            let s = String::from_utf16_lossy(&buf[..copied as usize]);
                            paths.push(std::path::PathBuf::from(s));
                        }
                    }
                }
                if paths.is_empty() { None } else { Some(paths) }
            } else {
                None
            }
        } else {
            None
        };

        let _ = CloseClipboard();
        result
    }
}

/// Put file/folder paths onto the Windows clipboard as `CF_HDROP` (+ `DROPEFFECT_COPY`)
/// so pressing Ctrl+V in Windows Explorer or Desktop pastes them directly!
pub fn set_clipboard_files(paths: &[std::path::PathBuf]) -> bool {
    if paths.is_empty() {
        return false;
    }
    let mut utf16_list: Vec<u16> = Vec::new();
    for p in paths {
        utf16_list.extend(p.to_string_lossy().encode_utf16());
        utf16_list.push(0);
    }
    utf16_list.push(0); // Double-null terminator required by DROPFILES

    let header_size = size_of::<DROPFILES>();
    let total_bytes = header_size + utf16_list.len() * size_of::<u16>();

    unsafe {
        let mut opened = false;
        for _ in 0..5 {
            if OpenClipboard(0) != 0 {
                opened = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        if !opened {
            return false;
        }

        let _ = EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total_bytes);
        if hmem == 0 {
            let _ = CloseClipboard();
            return false;
        }

        let ptr = GlobalLock(hmem) as *mut u8;
        if ptr.is_null() {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return false;
        }
        let header = DROPFILES {
            p_files: header_size as u32,
            pt: POINT { x: 0, y: 0 },
            f_nc: 0,
            f_wide: 1,
        };
        std::ptr::write_unaligned(ptr as *mut DROPFILES, header);
        std::ptr::copy_nonoverlapping(
            utf16_list.as_ptr() as *const u8,
            ptr.add(header_size),
            utf16_list.len() * size_of::<u16>(),
        );
        let _ = GlobalUnlock(hmem);

        let ok = SetClipboardData(CF_HDROP, hmem) != 0;
        if !ok {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return false;
        }

        // Mark preferred drop effect as COPY so Explorer copies rather than moving temp files
        let fmt_name = to_wide("Preferred DropEffect");
        let fmt_effect = RegisterClipboardFormatW(fmt_name.as_ptr());
        if fmt_effect != 0 {
            let heff = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, size_of::<u32>());
            if heff != 0 {
                let ep = GlobalLock(heff) as *mut u32;
                if !ep.is_null() {
                    *ep = DROPEFFECT_COPY;
                    let _ = GlobalUnlock(heff);
                    if SetClipboardData(fmt_effect, heff) == 0 {
                        let _ = GlobalFree(heff);
                    }
                } else {
                    let _ = GlobalFree(heff);
                }
            }
        }

        let _ = CloseClipboard();
        true
    }
}

/// Read bitmap screenshot / image bytes (`CF_DIB`) from clipboard up to `max_bytes`.
pub fn get_clipboard_dib(max_bytes: usize) -> Option<Vec<u8>> {
    unsafe {
        if IsClipboardFormatAvailable(CF_DIB) == 0 {
            return None;
        }
        let mut opened = false;
        for _ in 0..5 {
            if OpenClipboard(0) != 0 {
                opened = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        if !opened {
            return None;
        }

        let hmem = GetClipboardData(CF_DIB);
        let result = if hmem != 0 {
            let sz = GlobalSize(hmem);
            if sz >= 40 && sz <= max_bytes {
                let ptr = GlobalLock(hmem) as *const u8;
                if !ptr.is_null() {
                    let bytes = std::slice::from_raw_parts(ptr, sz).to_vec();
                    let _ = GlobalUnlock(hmem);
                    Some(bytes)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let _ = CloseClipboard();
        result
    }
}

/// Write raw `CF_DIB` bitmap bytes onto the Windows clipboard (screenshots / copied images).
pub fn set_clipboard_dib(data: &[u8]) -> bool {
    if data.len() < 40 {
        return false;
    }
    unsafe {
        let mut opened = false;
        for _ in 0..5 {
            if OpenClipboard(0) != 0 {
                opened = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        if !opened {
            return false;
        }

        let _ = EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, data.len());
        if hmem == 0 {
            let _ = CloseClipboard();
            return false;
        }
        let dst = GlobalLock(hmem) as *mut u8;
        if dst.is_null() {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return false;
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
        let _ = GlobalUnlock(hmem);

        let ok = SetClipboardData(CF_DIB, hmem) != 0;
        if !ok {
            let _ = GlobalFree(hmem);
        }
        let _ = CloseClipboard();
        ok
    }
}

// ======================= Native GUI & Tray Helpers =======================

pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

pub fn init_common_controls() {
    let icc = INITCOMMONCONTROLSEX {
        dw_size: size_of::<INITCOMMONCONTROLSEX>() as u32,
        dw_icc: 0x0000_4000 | 0x0000_00FF, // ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES
    };
    unsafe {
        let _ = InitCommonControlsEx(&icc);
    }
}

pub fn load_default_icon() -> isize {
    unsafe { LoadIconW(0, 32512usize as *const u16) } // IDI_APPLICATION
}

/// Load the embedded custom app icon (resource ID 1) at native system DPI size,
/// falling back to the default icon if unavailable.
pub fn load_app_icon(large: bool) -> isize {
    const IMAGE_ICON: u32 = 1;
    const LR_SHARED: u32 = 0x8000;
    let hinst = current_module_handle();
    let (cx, cy) = unsafe {
        if large {
            (GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON))
        } else {
            (GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON))
        }
    };
    let h = unsafe { LoadImageW(hinst, 1usize as *const u16, IMAGE_ICON, cx, cy, LR_SHARED) };
    if h != 0 { h } else { load_default_icon() }
}

pub fn load_arrow_cursor() -> isize {
    unsafe { LoadCursorW(0, 32512usize as *const u16) } // IDC_ARROW
}

pub fn create_solid_brush(color: u32) -> isize {
    unsafe { CreateSolidBrush(color) }
}

pub fn delete_gdi_object(handle: isize) {
    if handle != 0 {
        unsafe {
            let _ = DeleteObject(handle);
        }
    }
}

pub fn create_font(face: &str, height_px: i32, weight: i32) -> isize {
    let wface = to_wide(face);
    unsafe {
        CreateFontW(
            -height_px,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            1, // DEFAULT_CHARSET
            0,
            0,
            5, // CLEARTYPE_QUALITY
            0,
            wface.as_ptr(),
        )
    }
}

pub fn set_dc_colors(hdc: isize, text_color: u32, bk_color: u32, transparent: bool) {
    unsafe {
        let _ = SetTextColor(hdc, text_color);
        let _ = SetBkColor(hdc, bk_color);
        let _ = SetBkMode(hdc, if transparent { TRANSPARENT_BK } else { OPAQUE_BK });
    }
}

pub fn register_main_window_class(class_name: &str, wnd_proc: WndProc, bg_brush: isize) -> bool {
    let wclass = to_wide(class_name);
    let hinst = current_module_handle();
    unsafe {
        let mut wc: WNDCLASSEXW = zeroed();
        wc.cb_size = size_of::<WNDCLASSEXW>() as u32;
        wc.style = 0x0003; // CS_HREDRAW | CS_VREDRAW
        wc.lpfn_wnd_proc = Some(wnd_proc);
        wc.h_instance = hinst;
        wc.h_icon = load_app_icon(true);
        wc.h_icon_sm = load_app_icon(false);
        wc.h_cursor = load_arrow_cursor();
        wc.hbr_background = bg_brush;
        wc.lpsz_class_name = wclass.as_ptr();
        RegisterClassExW(&wc) != 0
    }
}

/// Create a fixed-size main window with Windows 11 rounded corners + custom `WM_NCCALCSIZE` title bar.
pub fn create_frameless_main_window(
    class_name: &str,
    title: &str,
    client_w: i32,
    client_h: i32,
) -> Option<isize> {
    let wclass = to_wide(class_name);
    let wtitle = to_wide(title);
    let hinst = current_module_handle();
    let style =
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_THICKFRAME | WS_CLIPCHILDREN;
    let prim = primary_screen();
    let x = ((prim.width - client_w) / 2).max(20);
    let y = ((prim.height - client_h) / 2).max(20);
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            wclass.as_ptr(),
            wtitle.as_ptr(),
            style,
            x,
            y,
            client_w,
            client_h,
            0,
            0,
            hinst,
            null_mut(),
        )
    };
    if hwnd == 0 { None } else { Some(hwnd) }
}

/// Resize & center a window whose top caption was reclaimed via `titlebar::handle_nccalcsize`.
pub fn resize_and_center_frameless_client(hwnd: isize, client_w: i32, client_h: i32) {
    const SM_CXSIZEFRAME: i32 = 32;
    const SM_CYSIZEFRAME: i32 = 33;
    const SM_CXPADDEDBORDER: i32 = 92;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetSystemMetricsForDpi(n_index: i32, dpi: u32) -> i32;
    }
    let dpi = window_dpi(hwnd).max(96) as u32;
    unsafe {
        let pad = GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi);
        let fx = GetSystemMetricsForDpi(SM_CXSIZEFRAME, dpi) + pad;
        let fy = GetSystemMetricsForDpi(SM_CYSIZEFRAME, dpi) + pad;
        let win_w = client_w + 2 * fx;
        let win_h = client_h + fy;
        let prim = primary_screen();
        let x = ((prim.width - win_w) / 2).max(20);
        let y = ((prim.height - win_h) / 2).max(20);
        let _ = SetWindowPos(hwnd, 0, x, y, win_w, win_h, SWP_NOZORDER | SWP_FRAMECHANGED);
    }
}

/// Create an initially hidden frameless owned modal window (`WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_CLIPCHILDREN`).
pub fn create_owned_dialog_window(
    class_name: &str,
    title: &str,
    owner: isize,
    client_w: i32,
    client_h: i32,
) -> Option<isize> {
    let wclass = to_wide(class_name);
    let wtitle = to_wide(title);
    let hinst = current_module_handle();
    let style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_CLIPCHILDREN;
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            wclass.as_ptr(),
            wtitle.as_ptr(),
            style,
            100,
            100,
            client_w,
            client_h,
            owner,
            0,
            hinst,
            null_mut(),
        )
    };
    if hwnd == 0 { None } else { Some(hwnd) }
}

/// Resize and center a frameless owned modal (`WM_NCCALCSIZE` top-reclaimed) right over `owner`.
pub fn center_dialog_on_owner(hwnd: isize, owner: isize, client_w: i32, client_h: i32) {
    const SM_CXSIZEFRAME: i32 = 32;
    const SM_CYSIZEFRAME: i32 = 33;
    const SM_CXPADDEDBORDER: i32 = 92;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetSystemMetricsForDpi(n_index: i32, dpi: u32) -> i32;
    }
    let dpi = window_dpi(hwnd).max(96) as u32;
    unsafe {
        let pad = GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi);
        let fx = GetSystemMetricsForDpi(SM_CXSIZEFRAME, dpi) + pad;
        let fy = GetSystemMetricsForDpi(SM_CYSIZEFRAME, dpi) + pad;
        let win_w = client_w + 2 * fx;
        let win_h = client_h + fy;
        let mut orc = RECT::default();
        let (x, y) = if owner != 0 && GetWindowRect(owner, &mut orc) != 0 {
            let cx = (orc.left + orc.right) / 2;
            let cy = (orc.top + orc.bottom) / 2;
            let mon = monitor_rect_at(POINT { x: cx, y: cy });
            let px = (cx - win_w / 2)
                .clamp(mon.left + 12, (mon.right() - win_w - 12).max(mon.left + 12));
            let py = (cy - win_h / 2)
                .clamp(mon.top + 12, (mon.bottom() - win_h - 12).max(mon.top + 12));
            (px, py)
        } else {
            let prim = primary_screen();
            (
                ((prim.width - win_w) / 2).max(20),
                ((prim.height - win_h) / 2).max(20),
            )
        };
        let _ = SetWindowPos(hwnd, 0, x, y, win_w, win_h, SWP_NOZORDER | SWP_FRAMECHANGED);
    }
}

/// Enable Windows 11 DWM bright light mode, native rounded corners & delicate light border.
pub fn enable_light_window_chrome(hwnd: isize, border_colorref: u32) {
    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(hwnd: isize, attr: u32, val: *const c_void, cb: u32) -> i32;
    }
    if hwnd == 0 {
        return;
    }
    unsafe {
        let dark: i32 = 0;
        let round: i32 = 2; // DWMWCP_ROUND
        let _ = DwmSetWindowAttribute(hwnd, 20, &dark as *const i32 as *const c_void, 4);
        let _ = DwmSetWindowAttribute(hwnd, 33, &round as *const i32 as *const c_void, 4);
        let _ =
            DwmSetWindowAttribute(hwnd, 34, &border_colorref as *const u32 as *const c_void, 4);
    }
}

/// Begin native OS caption dragging from a custom HTML/WebView2 title bar region.
pub fn begin_window_drag(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    unsafe {
        let _ = ReleaseCapture();
        let _ = SendMessageW(hwnd, WM_NCLBUTTONDOWN, 2 /* HTCAPTION */, 0);
    }
}

/// Apply the OS-suggested physical window rect on `WM_DPICHANGED` for seamless multi-monitor scaling.
pub fn apply_dpi_suggested_rect(hwnd: isize, lparam: isize) {
    if hwnd == 0 || lparam == 0 {
        return;
    }
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    unsafe {
        let rc = *(lparam as *const RECT);
        let _ = SetWindowPos(
            hwnd,
            0,
            rc.left,
            rc.top,
            (rc.right - rc.left).max(200),
            (rc.bottom - rc.top).max(200),
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
}

/// Enable Windows 11 DWM immersive dark mode, native rounded corners & crisp 1px keyline border.
#[allow(dead_code)]
pub fn enable_dark_window_chrome(hwnd: isize, border_colorref: u32) {
    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(hwnd: isize, attr: u32, val: *const c_void, cb: u32) -> i32;
    }
    if hwnd == 0 {
        return;
    }
    unsafe {
        let dark: i32 = 1;
        let round: i32 = 2; // DWMWCP_ROUND
        let _ = DwmSetWindowAttribute(hwnd, 20, &dark as *const i32 as *const c_void, 4);
        let _ = DwmSetWindowAttribute(hwnd, 33, &round as *const i32 as *const c_void, 4);
        let _ =
            DwmSetWindowAttribute(hwnd, 34, &border_colorref as *const u32 as *const c_void, 4);
    }
}

/// Opt the process into native Win32 dark context menus & apply dark scrollbar theme to `hwnd`.
pub fn apply_dark_scrollbar(hwnd: isize) {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryA(name: *const u8) -> isize;
        fn GetProcAddress(hmod: isize, name: *const u8) -> *const c_void;
    }
    unsafe {
        let ux = LoadLibraryA(b"uxtheme.dll\0".as_ptr());
        if ux != 0 {
            // Ordinal 135: SetPreferredAppMode(AllowDark = 1) on Windows 10 1903+ / Windows 11
            let p135 = GetProcAddress(ux, 135usize as *const u8);
            if !p135.is_null() {
                let set_mode: unsafe extern "system" fn(i32) -> i32 = std::mem::transmute(p135);
                let _ = set_mode(1);
            }
            let pst = GetProcAddress(ux, b"SetWindowTheme\0".as_ptr());
            if !pst.is_null() && hwnd != 0 {
                let set_theme: unsafe extern "system" fn(isize, *const u16, *const u16) -> i32 =
                    std::mem::transmute(pst);
                let dark = to_wide("DarkMode_Explorer");
                let _ = set_theme(hwnd, dark.as_ptr(), null());
            }
        }
    }
}

pub fn is_window_visible(hwnd: isize) -> bool {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn IsWindowVisible(hwnd: isize) -> i32;
    }
    hwnd != 0 && unsafe { IsWindowVisible(hwnd) != 0 }
}

pub fn window_dpi(hwnd: isize) -> i32 {
    let dpi = unsafe { GetDpiForWindow(hwnd) } as i32;
    if dpi >= 72 { dpi } else { 96 }
}

#[allow(clippy::too_many_arguments)]
pub fn create_control(
    parent: isize,
    class: &str,
    text: &str,
    style: u32,
    ex_style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: u16,
    font: isize,
) -> isize {
    let wclass = to_wide(class);
    let wtext = to_wide(text);
    let hinst = current_module_handle();
    let hwnd = unsafe {
        CreateWindowExW(
            ex_style,
            wclass.as_ptr(),
            wtext.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            x,
            y,
            w,
            h,
            parent,
            id as isize,
            hinst,
            null_mut(),
        )
    };
    if hwnd != 0 && font != 0 {
        unsafe {
            let _ = SendMessageW(hwnd, WM_SETFONT, font as usize, 1);
        }
    }
    hwnd
}

pub fn set_window_text(hwnd: isize, text: &str) {
    if hwnd == 0 {
        return;
    }
    let w = to_wide(text);
    unsafe {
        let _ = SetWindowTextW(hwnd, w.as_ptr());
    }
}

pub fn get_window_text(hwnd: isize) -> String {
    if hwnd == 0 {
        return String::new();
    }
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len + 1) as usize];
        let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if copied <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..copied as usize])
    }
}

pub fn set_edit_placeholder(hwnd: isize, placeholder: &str) {
    let w = to_wide(placeholder);
    unsafe {
        let _ = SendMessageW(hwnd, EM_SETCUEBANNER, 1, w.as_ptr() as isize);
    }
}

pub fn set_edit_password_char(hwnd: isize, ch: char) {
    if hwnd == 0 {
        return;
    }
    unsafe {
        let _ = SendMessageW(hwnd, EM_SETPASSWORDCHAR, ch as usize, 0);
        let _ = InvalidateRect(hwnd, null(), 1);
    }
}

pub fn is_child_window(parent: isize, child: isize) -> bool {
    parent != 0 && child != 0 && unsafe { IsChild(parent, child) != 0 }
}

pub fn set_checked(hwnd: isize, checked: bool) {
    if hwnd == 0 {
        return;
    }
    if (get_window_style(hwnd) & 0x0F) == BS_OWNERDRAW {
        const GWLP_USERDATA: i32 = -21;
        unsafe {
            let cur = GetWindowLongPtrW(hwnd, GWLP_USERDATA);
            let next = if checked { cur | 1 } else { cur & !1 };
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, next);
            let _ = InvalidateRect(hwnd, null(), 0);
        }
        return;
    }
    unsafe {
        let _ = SendMessageW(
            hwnd,
            BM_SETCHECK,
            if checked { BST_CHECKED } else { BST_UNCHECKED },
            0,
        );
    }
}

pub fn is_checked(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }
    if (get_window_style(hwnd) & 0x0F) == BS_OWNERDRAW {
        const GWLP_USERDATA: i32 = -21;
        return unsafe { (GetWindowLongPtrW(hwnd, GWLP_USERDATA) & 1) != 0 };
    }
    unsafe { SendMessageW(hwnd, BM_GETCHECK, 0, 0) as usize == BST_CHECKED }
}

pub fn combo_clear(hwnd: isize) {
    unsafe {
        let _ = SendMessageW(hwnd, CB_RESETCONTENT, 0, 0);
    }
}

pub fn combo_add(hwnd: isize, item: &str) {
    let w = to_wide(item);
    unsafe {
        let _ = SendMessageW(hwnd, CB_ADDSTRING, 0, w.as_ptr() as isize);
    }
}

pub fn combo_set_sel(hwnd: isize, idx: usize) {
    unsafe {
        let _ = SendMessageW(hwnd, CB_SETCURSEL, idx, 0);
    }
}

pub fn combo_get_sel(hwnd: isize) -> usize {
    let r = unsafe { SendMessageW(hwnd, CB_GETCURSEL, 0, 0) };
    if r < 0 { 0 } else { r as usize }
}

pub fn enable_window(hwnd: isize, enabled: bool) {
    if hwnd != 0 {
        unsafe {
            let _ = EnableWindow(hwnd, i32::from(enabled));
            let _ = InvalidateRect(hwnd, null(), 0);
        }
    }
}

pub fn show_window(hwnd: isize, cmd: i32) {
    if hwnd != 0 {
        unsafe {
            let _ = ShowWindow(hwnd, cmd);
            let _ = UpdateWindow(hwnd);
        }
    }
}

pub fn bring_to_front(hwnd: isize) {
    if hwnd != 0 {
        let style = get_window_style(hwnd);
        unsafe {
            // Never call SW_RESTORE on a maximized window — SW_RESTORE un-maximizes it!
            if IsIconic(hwnd) != 0 {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            } else if (style & WS_VISIBLE) == 0 {
                let _ = ShowWindow(hwnd, SW_SHOW);
            }
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

/// Activate and focus an already-visible window without ever altering its maximized/resized state.
pub fn focus_window(hwnd: isize) {
    if hwnd != 0 {
        unsafe {
            let _ = SetForegroundWindow(hwnd);
            let _ = SetFocus(hwnd);
        }
    }
}

pub fn is_window_maximized(hwnd: isize) -> bool {
    hwnd != 0 && unsafe { IsZoomed(hwnd) != 0 }
}

/// Return cursor position in `hwnd`'s client coordinates (fast path for `WM_SETCURSOR` where hit==HTCLIENT).
pub fn get_cursor_client_pos(hwnd: isize) -> Option<POINT> {
    if hwnd == 0 {
        return None;
    }
    let mut pt = get_cursor_pos()?;
    unsafe {
        if ScreenToClient(hwnd, &mut pt) == 0 {
            return None;
        }
    }
    Some(pt)
}

/// Return cursor position in `hwnd`'s client coordinates, ONLY if the cursor is currently over
/// `hwnd` (or any child surface inside `hwnd`, such as the DXGI Flip-Model video child window).
pub fn get_cursor_client_pos_if_over(hwnd: isize) -> Option<POINT> {
    if hwnd == 0 {
        return None;
    }
    let mut pt = get_cursor_pos()?;
    unsafe {
        let hit = WindowFromPoint(pt);
        if hit != hwnd && IsChild(hwnd, hit) == 0 {
            return None;
        }
        if ScreenToClient(hwnd, &mut pt) == 0 {
            return None;
        }
    }
    Some(pt)
}

#[repr(C)]
struct TRACKMOUSEEVENT {
    cb_size: u32,
    dw_flags: u32,
    hwnd_track: isize,
    dw_hover_time: u32,
}

/// Request a one-shot `WM_MOUSELEAVE` message when the cursor leaves `hwnd`'s client area.
pub fn track_mouse_leave(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }
    const TME_LEAVE: u32 = 0x0000_0002;
    let mut tme = TRACKMOUSEEVENT {
        cb_size: size_of::<TRACKMOUSEEVENT>() as u32,
        dw_flags: TME_LEAVE,
        hwnd_track: hwnd,
        dw_hover_time: 0,
    };
    unsafe { TrackMouseEvent(&mut tme) != 0 }
}

/// Returns `true` only if the physical cursor is currently directly over `hwnd`'s client area
/// (and not covered by another window). Used so moving the mouse off the Remote Desktop Viewer
/// onto another monitor/desktop window immediately returns keyboard hotkeys (e.g. screenshot)
/// to the local desktop without requiring a mouse click.
pub fn is_cursor_over_client(hwnd: isize) -> bool {
    let Some(pt) = get_cursor_client_pos_if_over(hwnd) else {
        return false;
    };
    let rc = get_client_rect(hwnd);
    pt.x >= 0 && pt.y >= 0 && pt.x < rc.right && pt.y < rc.bottom
}

const SYSTEM_CURSOR_IDS: [u32; 14] = [
    32512, // IDC_ARROW / OCR_NORMAL
    32513, // IDC_IBEAM / OCR_IBEAM
    32514, // IDC_WAIT / OCR_WAIT
    32515, // IDC_CROSS / OCR_CROSS
    32516, // IDC_UPARROW / OCR_UP
    32642, // IDC_SIZENWSE / OCR_SIZENWSE
    32643, // IDC_SIZENESW / OCR_SIZENESW
    32644, // IDC_SIZEWE / OCR_SIZEWE
    32645, // IDC_SIZENS / OCR_SIZENS
    32646, // IDC_SIZEALL / OCR_SIZEALL
    32648, // IDC_NO / OCR_NO
    32649, // IDC_HAND / OCR_HAND
    32650, // IDC_APPSTARTING / OCR_APPSTARTING
    32651, // IDC_HELP / OCR_HELP
];

fn system_cursor_handles() -> &'static [isize; 14] {
    static HANDLES: std::sync::OnceLock<[isize; 14]> = std::sync::OnceLock::new();
    HANDLES.get_or_init(|| {
        let mut out = [0isize; 14];
        for (i, &id) in SYSTEM_CURSOR_IDS.iter().enumerate() {
            out[i] = unsafe { LoadCursorW(0, id as usize as *const u16) };
        }
        out
    })
}

fn cursor_hidden_flag_path() -> std::path::PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(std::path::PathBuf::from)
        .map(|p| p.join("RustKVM"))
        .unwrap_or_else(std::env::temp_dir);
    let _ = std::fs::create_dir_all(&base);
    base.join("cursor_hidden.flag")
}

/// Crash-recovery helper called on client startup: if a previous process crashed or was forcibly
/// killed while remote cursors were blanked, reload the OS cursor scheme cleanly.
pub fn recover_system_cursors_if_dirty() {
    let flag = cursor_hidden_flag_path();
    if flag.exists() {
        const SPI_SETCURSORS: u32 = 0x0057;
        let _ = sync_thread_to_input_desktop();
        unsafe {
            let _ = SystemParametersInfoW(SPI_SETCURSORS, 0, null_mut(), 0);
        }
        let _ = std::fs::remove_file(&flag);
    }
}

/// RAII fail-safe system cursor blanker for the Laptop (Client) during Remote Desktop Viewer control.
///
/// Windows 11 DWM demotes the hardware cursor plane to software compositing (`PointerPosition.Visible=0`)
/// whenever a window is actively dragged, baking the Laptop's 250%-DPI cursor pixels straight into
/// the DXGI Desktop Duplication texture (~25 ms behind Desktop's 0 ms local hardware cursor -> double cursor!).
///
/// Replacing system cursors with a 1x1 transparent cursor while Viewer controls the Laptop makes DWM
/// composite 0 visible pixels during drags while keeping global `HCURSOR` handles identical so
/// `detect_cursor_shape()` continues syncing exact cursor shapes to Desktop's 0 ms local pointer.
/// Original high-DPI cursors are duplicated with `CopyIcon` (zero registry mismatch under SYSTEM) and
/// restored atomically on mouse leave, Edge-Switch, idle/touchpad move, disconnect, or `Drop`.
#[derive(Default)]
pub struct SystemCursorHider {
    saved: Vec<(u32, isize)>,
}

impl SystemCursorHider {
    pub fn new() -> Self {
        Self { saved: Vec::new() }
    }

    #[inline]
    pub fn is_hidden(&self) -> bool {
        !self.saved.is_empty()
    }

    /// Blank all standard system cursors on the active input desktop (no-op if already hidden).
    pub fn hide(&mut self) -> bool {
        if !self.saved.is_empty() {
            return true;
        }
        let _ = sync_thread_to_input_desktop();
        let flag = cursor_hidden_flag_path();
        let _ = std::fs::write(&flag, b"1");

        // 1x1 fully transparent cursor (AND = 1, XOR = 0)
        const AND_MASK: [u8; 4] = [0xFF; 4];
        const XOR_MASK: [u8; 4] = [0x00; 4];

        // Blank all 14 standard system cursors + Windows 10/11 Pin (32671) & Person (32672) cursors
        for id in SYSTEM_CURSOR_IDS.iter().copied().chain([32671, 32672]) {
            unsafe {
                let orig = LoadCursorW(0, id as usize as *const u16);
                if orig == 0 {
                    continue;
                }
                let backup = CopyIcon(orig);
                if backup == 0 {
                    continue;
                }
                let blank = CreateCursor(0, 0, 0, 1, 1, AND_MASK.as_ptr(), XOR_MASK.as_ptr());
                if blank == 0 {
                    let _ = DestroyCursor(backup);
                    continue;
                }
                if SetSystemCursor(blank, id) != 0 {
                    // Windows takes ownership of `blank` on success; keep `backup` for restore.
                    self.saved.push((id, backup));
                } else {
                    let _ = DestroyCursor(blank);
                    let _ = DestroyCursor(backup);
                }
            }
        }

        if self.saved.is_empty() {
            let _ = std::fs::remove_file(&flag);
            false
        } else {
            true
        }
    }

    /// Restore all saved original system cursors immediately.
    pub fn restore(&mut self) {
        if self.saved.is_empty() {
            return;
        }
        let _ = sync_thread_to_input_desktop();
        for (id, backup) in self.saved.drain(..) {
            unsafe {
                if SetSystemCursor(backup, id) == 0 {
                    let _ = DestroyCursor(backup);
                }
            }
        }
        let _ = std::fs::remove_file(cursor_hidden_flag_path());
    }
}

impl Drop for SystemCursorHider {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Detect the active Windows standard cursor shape ID (`CURSOR_SHAPE_*`) on the current input desktop.
pub fn detect_cursor_shape() -> u8 {
    const CURSOR_SHOWING: u32 = 0x0000_0001;
    unsafe {
        let mut ci: CURSORINFO = zeroed();
        ci.cb_size = size_of::<CURSORINFO>() as u32;
        if GetCursorInfo(&mut ci) == 0 || (ci.flags & CURSOR_SHOWING) == 0 || ci.h_cursor == 0 {
            return CURSOR_SHAPE_ARROW;
        }
        let handles = system_cursor_handles();
        for (idx, &h) in handles.iter().enumerate() {
            if h != 0 && h == ci.h_cursor {
                return idx as u8;
            }
        }
        CURSOR_SHAPE_ARROW
    }
}

/// Apply a synced remote cursor shape to the local Desktop pointer (0 ms hardware cursor).
pub fn apply_cursor_shape(shape: u8) {
    let handles = system_cursor_handles();
    let h = handles
        .get(shape as usize)
        .copied()
        .filter(|&v| v != 0)
        .unwrap_or(handles[0]);
    if h != 0 {
        unsafe {
            let _ = SetCursor(h);
        }
    }
}

pub fn invalidate_window(hwnd: isize) {
    if hwnd != 0 {
        unsafe {
            let _ = InvalidateRect(hwnd, null(), 1);
        }
    }
}

pub fn invalidate_window_no_erase(hwnd: isize) {
    if hwnd != 0 {
        unsafe {
            let _ = InvalidateRect(hwnd, null(), 0);
        }
    }
}

pub fn validate_window(hwnd: isize) {
    if hwnd != 0 {
        unsafe {
            let _ = ValidateRect(hwnd, null());
        }
    }
}

pub fn get_foreground_window() -> isize {
    unsafe { GetForegroundWindow() }
}

pub fn get_client_rect(hwnd: isize) -> RECT {
    let mut rc = RECT::default();
    if hwnd != 0 {
        unsafe {
            let _ = GetClientRect(hwnd, &mut rc);
        }
    }
    rc
}

pub fn get_window_rect(hwnd: isize) -> RECT {
    let mut rc = RECT::default();
    if hwnd != 0 {
        unsafe {
            let _ = GetWindowRect(hwnd, &mut rc);
        }
    }
    rc
}

/// Enable Explorer Drag-and-Drop (`WM_DROPFILES`) on `hwnd`, including UIPI allow-list rules
/// so dragging files from normal Explorer still works even if RustKVM is running as Administrator!
pub fn enable_file_drop(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    const MSGFLT_ALLOW: u32 = 1;
    const WM_COPYGLOBALDATA: u32 = 0x0049;
    const WM_COPYDATA: u32 = 0x004A;
    unsafe {
        DragAcceptFiles(hwnd, 1);
        let _ = ChangeWindowMessageFilterEx(hwnd, WM_DROPFILES, MSGFLT_ALLOW, null_mut());
        let _ = ChangeWindowMessageFilterEx(hwnd, WM_COPYDATA, MSGFLT_ALLOW, null_mut());
        let _ = ChangeWindowMessageFilterEx(hwnd, WM_COPYGLOBALDATA, MSGFLT_ALLOW, null_mut());
    }
}

/// Extract all file/folder paths from a `WM_DROPFILES` `HDROP` handle and release it via `DragFinish`.
pub fn take_dropped_files(hdrop: usize) -> Vec<std::path::PathBuf> {
    let h = hdrop as isize;
    if h == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    unsafe {
        let count = DragQueryFileW(h, 0xFFFF_FFFF, null_mut(), 0);
        for i in 0..count.min(4096) {
            let needed = DragQueryFileW(h, i, null_mut(), 0);
            if needed == 0 || needed > 32767 {
                continue;
            }
            let mut buf = vec![0u16; (needed + 1) as usize];
            let copied = DragQueryFileW(h, i, buf.as_mut_ptr(), buf.len() as u32);
            if copied > 0 {
                let s = String::from_utf16_lossy(&buf[..copied as usize]);
                out.push(std::path::PathBuf::from(s));
            }
        }
        DragFinish(h);
    }
    out
}

/// Resolve the active interactive desktop user's Desktop folder (e.g. `C:\Users\User\Desktop`),
/// working both in normal user processes AND inside `NT AUTHORITY\SYSTEM` (`RustKVMService`)!
pub fn active_user_desktop_dir() -> Option<std::path::PathBuf> {
    // FOLDERID_Desktop = {B4BFCC3A-DB2C-424C-B029-7FE99A87C641} (verified against KnownFolders.h)
    const FOLDERID_DESKTOP: [u8; 16] = [
        0x3A, 0xCC, 0xBF, 0xB4, 0x2C, 0xDB, 0x4C, 0x42, 0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6,
        0x41,
    ];
    unsafe {
        // 1. If running as LocalSystem service, impersonate the active console session user's token
        let mut user_token: isize = 0;
        let sid = WTSGetActiveConsoleSessionId();
        if sid != 0xFFFF_FFFF {
            let _ = WTSQueryUserToken(sid, &mut user_token);
        }

        let mut ppsz: *mut u16 = null_mut();
        let hr = SHGetKnownFolderPath(&FOLDERID_DESKTOP, 0, user_token, &mut ppsz);
        if user_token != 0 {
            let _ = CloseHandle(user_token);
        }
        if hr == 0 && !ppsz.is_null() {
            let mut len = 0usize;
            while *ppsz.add(len) != 0 && len < 32768 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(ppsz, len));
            crate::mf::CoTaskMemFree(ppsz.cast::<c_void>());
            if !s.is_empty() {
                return Some(std::path::PathBuf::from(s));
            }
        }
    }
    // Fallback to USERPROFILE\Desktop
    if let Ok(profile) = std::env::var("USERPROFILE")
        && !profile.trim().is_empty()
    {
        return Some(std::path::PathBuf::from(profile).join("Desktop"));
    }
    None
}

/// Notify Windows Shell Explorer to immediately refresh icons in `dir` (e.g. Desktop after file drop).
pub fn notify_shell_dir_updated(dir: &std::path::Path) {
    const SHCNE_UPDATEDIR: i32 = 0x0000_1000;
    const SHCNF_PATHW: u32 = 0x0005;
    let w = to_wide(&dir.to_string_lossy());
    unsafe {
        SHChangeNotify(
            SHCNE_UPDATEDIR,
            SHCNF_PATHW,
            w.as_ptr().cast::<c_void>(),
            null(),
        );
    }
}

pub fn get_monitor_rect_for_window(hwnd: isize) -> RECT {
    unsafe {
        let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if hmon != 0 {
            let mut mi: MONITORINFO = zeroed();
            mi.cb_size = size_of::<MONITORINFO>() as u32;
            if GetMonitorInfoW(hmon, &mut mi) != 0 {
                return mi.rc_monitor;
            }
        }
    }
    let ps = primary_screen();
    RECT {
        left: ps.left,
        top: ps.top,
        right: ps.right(),
        bottom: ps.bottom(),
    }
}

/// `HMONITOR` of the monitor nearest to `hwnd`.
pub fn monitor_handle_for_window(hwnd: isize) -> isize {
    unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) }
}

#[repr(C)]
struct MonitorInfoExW {
    cb_size: u32,
    rc_monitor: RECT,
    rc_work: RECT,
    dw_flags: u32,
    sz_device: [u16; 32],
}

#[link(name = "user32")]
unsafe extern "system" {
    fn EnumDisplaySettingsW(device: *const u16, mode_num: u32, devmode: *mut u32) -> i32;
}

/// Current refresh rate (Hz, as reported by `DEVMODEW.dmDisplayFrequency`) of the monitor that
/// hosts `hwnd` (nearest monitor; `hwnd = 0` -> primary). e.g. `59` for a 59.94 Hz panel.
pub fn monitor_refresh_hz_for_window(hwnd: isize) -> Option<u32> {
    const ENUM_CURRENT_SETTINGS: u32 = 0xFFFF_FFFF;
    unsafe {
        let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if hmon == 0 {
            return None;
        }
        let mut mi: MonitorInfoExW = zeroed();
        mi.cb_size = size_of::<MonitorInfoExW>() as u32;
        // MONITORINFOEXW is a MONITORINFO prefix + szDevice; cbSize tells USER32 which one we pass.
        if GetMonitorInfoW(hmon, (&mut mi as *mut MonitorInfoExW).cast::<MONITORINFO>()) == 0 {
            return None;
        }
        // DEVMODEW (220 bytes): dmSize @68 (u16), dmDisplayFrequency @184 (u32).
        let mut dm = [0u32; 55];
        dm[17] = 220;
        if EnumDisplaySettingsW(mi.sz_device.as_ptr(), ENUM_CURRENT_SETTINGS, dm.as_mut_ptr()) == 0 {
            return None;
        }
        let hz = dm[46];
        (hz > 1).then_some(hz)
    }
}

pub fn set_capture(hwnd: isize) {
    if hwnd != 0 {
        unsafe {
            let _ = SetCapture(hwnd);
        }
    }
}

pub fn release_capture() {
    unsafe {
        let _ = ReleaseCapture();
    }
}

pub fn get_window_style(hwnd: isize) -> u32 {
    const GWL_STYLE: i32 = -16;
    unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) as u32 }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct WindowPlacement {
    pub length: u32,
    pub flags: u32,
    pub show_cmd: u32,
    pub min_pos: POINT,
    pub max_pos: POINT,
    pub normal_position: RECT,
}

pub fn get_window_placement(hwnd: isize) -> Option<WindowPlacement> {
    if hwnd == 0 {
        return None;
    }
    let mut wp = WindowPlacement {
        length: size_of::<WindowPlacement>() as u32,
        ..WindowPlacement::default()
    };
    let ok = unsafe { GetWindowPlacement(hwnd, &mut wp) != 0 };
    ok.then_some(wp)
}

pub fn set_window_placement(hwnd: isize, wp: &WindowPlacement) -> bool {
    if hwnd == 0 {
        return false;
    }
    unsafe { SetWindowPlacement(hwnd, wp) != 0 }
}

pub fn set_window_style_only(hwnd: isize, style: u32) {
    const GWL_STYLE: i32 = -16;
    if hwnd != 0 {
        unsafe {
            let _ = SetWindowLongPtrW(hwnd, GWL_STYLE, style as isize);
        }
    }
}

pub fn set_window_pos_topmost_noactivate(hwnd: isize, rc: RECT) {
    if hwnd != 0 {
        unsafe {
            let _ = SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                rc.left,
                rc.top,
                (rc.right - rc.left).max(1),
                (rc.bottom - rc.top).max(1),
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
        }
    }
}

pub fn set_window_pos_rect(hwnd: isize, rc: RECT, topmost: bool) {
    const HWND_NOTOPMOST: isize = -2;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    const SWP_SHOWWINDOW: u32 = 0x0040;
    let insert_after = if topmost { HWND_TOPMOST } else { HWND_NOTOPMOST };
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            insert_after,
            rc.left,
            rc.top,
            (rc.right - rc.left).max(1),
            (rc.bottom - rc.top).max(1),
            SWP_FRAMECHANGED | SWP_SHOWWINDOW,
        );
    }
}

pub fn create_resizable_window(
    class_name: &str,
    title: &str,
    client_w: i32,
    client_h: i32,
) -> Option<isize> {
    let wclass = to_wide(class_name);
    let wtitle = to_wide(title);
    let hinst = current_module_handle();
    let style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;

    let mut rc = RECT {
        left: 0,
        top: 0,
        right: client_w,
        bottom: client_h,
    };
    unsafe {
        let _ = AdjustWindowRectEx(&mut rc, style, 0, 0);
    }
    let win_w = rc.right - rc.left;
    let win_h = rc.bottom - rc.top;
    let prim = primary_screen();
    let x = ((prim.width - win_w) / 2).max(20);
    let y = ((prim.height - win_h) / 2).max(20);

    let hwnd = unsafe {
        CreateWindowExW(
            0,
            wclass.as_ptr(),
            wtitle.as_ptr(),
            style,
            x,
            y,
            win_w,
            win_h,
            0,
            0,
            hinst,
            null_mut(),
        )
    };
    if hwnd == 0 { None } else { Some(hwnd) }
}

/// Create an input-transparent child video surface (`WS_CHILD | WS_VISIBLE | WS_DISABLED | WS_CLIPSIBLINGS`)
/// filling `parent`'s client area so a DXGI `FLIP_DISCARD` SwapChain can render at full speed on the child
/// and be torn down cleanly via `DestroyWindow` without DWM leaving a frozen Flip-Model frame occluding
/// the parent window's GDI pure-black sleep screen.
pub fn create_video_child_window_at(
    parent: isize,
    class_name: &str,
    wnd_proc: WndProc,
    bg_brush: isize,
    top_offset: i32,
) -> Option<isize> {
    if parent == 0 {
        return None;
    }
    let _ = register_main_window_class(class_name, wnd_proc, bg_brush);
    let rc = get_client_rect(parent);
    let cw = (rc.right - rc.left).max(1);
    let top = top_offset.max(0);
    let ch = ((rc.bottom - rc.top) - top).max(1);
    let wclass = to_wide(class_name);
    let empty = [0u16; 1];
    let hinst = current_module_handle();
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            wclass.as_ptr(),
            empty.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_DISABLED | WS_CLIPSIBLINGS,
            0,
            top,
            cw,
            ch,
            parent,
            0,
            hinst,
            null_mut(),
        )
    };
    if hwnd == 0 { None } else { Some(hwnd) }
}

pub fn set_window_pos_noactivate(hwnd: isize, rc: RECT) {
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    if hwnd != 0 {
        unsafe {
            let _ = SetWindowPos(
                hwnd,
                0,
                rc.left,
                rc.top,
                (rc.right - rc.left).max(1),
                (rc.bottom - rc.top).max(1),
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }
}

pub fn position_child_window(child: isize, x: i32, y: i32, w: i32, h: i32) {
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_NOCOPYBITS: u32 = 0x0100;
    if child != 0 {
        unsafe {
            // SWP_NOCOPYBITS guarantees Windows/DWM never blits stale unmaximized pixels
            // when resizing or moving a Flip-Model child video surface!
            let _ = SetWindowPos(
                child,
                0,
                x,
                y,
                w.max(1),
                h.max(1),
                SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOCOPYBITS,
            );
        }
    }
}

pub fn refresh_window_frame(hwnd: isize) {
    const SWP_FRAMECHANGED: u32 = 0x0020;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOZORDER: u32 = 0x0004;
    if hwnd != 0 {
        unsafe {
            let _ = SetWindowPos(
                hwnd,
                0,
                0,
                0,
                0,
                0,
                SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER,
            );
        }
    }
}

pub fn update_window(hwnd: isize) {
    if hwnd != 0 {
        unsafe {
            let _ = UpdateWindow(hwnd);
        }
    }
}

/// Compute aspect-ratio-preserving letterbox destination rectangle inside `(win_w, win_h)`.
pub fn fit_rect(win_w: i32, win_h: i32, img_w: i32, img_h: i32) -> (i32, i32, i32, i32) {
    if win_w <= 0 || win_h <= 0 || img_w <= 0 || img_h <= 0 {
        return (0, 0, win_w.max(0), win_h.max(0));
    }
    let lhs = win_w as i64 * img_h as i64;
    let rhs = img_w as i64 * win_h as i64;
    if lhs >= rhs {
        let dst_h = win_h;
        let dst_w = ((img_w as i64 * win_h as i64) / img_h as i64).max(1) as i32;
        let dst_x = (win_w - dst_w) / 2;
        (dst_x, 0, dst_w, dst_h)
    } else {
        let dst_w = win_w;
        let dst_h = ((img_h as i64 * win_w as i64) / img_w as i64).max(1) as i32;
        let dst_y = (win_h - dst_h) / 2;
        (0, dst_y, dst_w, dst_h)
    }
}

/// Persistent zero-allocation double-buffered GDI renderer for the Remote Desktop Viewer.
/// Reuses both the source DIB section and window backbuffer across frames (reallocated only
/// when remote resolution or window client size changes) and runs completely lock-free.
/// Full-screen pure-black sleep / display-off prompt drawn with large crisp HiDPI-scaled text.
pub struct ResumeOverlay<'a> {
    pub title: &'a str,
    pub subtitle: &'a str,
    pub waking: bool,
}

/// Overlay-aware GDI double-buffered renderer for the Remote Desktop Viewer window.
pub struct ViewerRenderer {
    src_dc: isize,
    src_dib: isize,
    src_old: isize,
    src_bits: *mut u8,
    src_w: i32,
    src_h: i32,
    bb_dc: isize,
    bb_bmp: isize,
    bb_old: isize,
    bb_w: i32,
    bb_h: i32,
    bg_brush: isize,
    overlay_font: isize,
}

impl ViewerRenderer {
    pub fn new() -> Self {
        Self {
            src_dc: 0,
            src_dib: 0,
            src_old: 0,
            src_bits: null_mut(),
            src_w: 0,
            src_h: 0,
            bb_dc: 0,
            bb_bmp: 0,
            bb_old: 0,
            bb_w: 0,
            bb_h: 0,
            bg_brush: create_solid_brush(rgb(0, 0, 0)),
            overlay_font: create_font("Microsoft YaHei UI", 20, 600),
        }
    }

    fn release_src(&mut self) {
        unsafe {
            if self.src_dc != 0 && self.src_old != 0 {
                let _ = SelectObject(self.src_dc, self.src_old);
                self.src_old = 0;
            }
            if self.src_dib != 0 {
                let _ = DeleteObject(self.src_dib);
                self.src_dib = 0;
            }
            if self.src_dc != 0 {
                let _ = DeleteDC(self.src_dc);
                self.src_dc = 0;
            }
        }
        self.src_bits = null_mut();
        self.src_w = 0;
        self.src_h = 0;
    }

    fn release_bb(&mut self) {
        unsafe {
            if self.bb_dc != 0 && self.bb_old != 0 {
                let _ = SelectObject(self.bb_dc, self.bb_old);
                self.bb_old = 0;
            }
            if self.bb_bmp != 0 {
                let _ = DeleteObject(self.bb_bmp);
                self.bb_bmp = 0;
            }
            if self.bb_dc != 0 {
                let _ = DeleteDC(self.bb_dc);
                self.bb_dc = 0;
            }
        }
        self.bb_w = 0;
        self.bb_h = 0;
    }

    pub fn clear_image(&mut self) {
        self.release_src();
    }

    /// Copy top-down 32-bit BGRA frame pixels into our persistent DIB section (< 0.3 ms for 1080p).
    pub fn upload_bgra(&mut self, bgra: &[u8], img_w: i32, img_h: i32) {
        const DIB_RGB_COLORS: u32 = 0;
        if img_w <= 0 || img_h <= 0 {
            self.release_src();
            return;
        }
        let needed = (img_w as usize).saturating_mul(img_h as usize).saturating_mul(4);
        if bgra.len() < needed {
            return;
        }
        unsafe {
            if self.src_dc == 0 || self.src_dib == 0 || self.src_w != img_w || self.src_h != img_h {
                self.release_src();
                let screen_dc = GetDC(0);
                if screen_dc == 0 {
                    return;
                }
                let dc = CreateCompatibleDC(screen_dc);
                let _ = ReleaseDC(0, screen_dc);
                if dc == 0 {
                    return;
                }
                let mut bmi: BITMAPINFO = zeroed();
                bmi.bmi_header.bi_size = size_of::<BITMAPINFOHEADER>() as u32;
                bmi.bmi_header.bi_width = img_w;
                bmi.bmi_header.bi_height = -img_h; // top-down BGRA
                bmi.bmi_header.bi_planes = 1;
                bmi.bmi_header.bi_bit_count = 32;
                bmi.bmi_header.bi_compression = 0;

                let mut bits: *mut c_void = null_mut();
                let dib = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &mut bits, 0, 0);
                if dib == 0 || bits.is_null() {
                    let _ = DeleteDC(dc);
                    return;
                }
                let old = SelectObject(dc, dib);
                self.src_dc = dc;
                self.src_dib = dib;
                self.src_old = old;
                self.src_bits = bits.cast::<u8>();
                self.src_w = img_w;
                self.src_h = img_h;
            }
            std::ptr::copy_nonoverlapping(bgra.as_ptr(), self.src_bits, needed);
        }
    }

    /// Paint the cached DIB (or pure-black Sleep/Display-Off screen) into `y = top_offset..ch`,
    /// while invoking `paint_top(dc, cw)` to draw the custom title bar into the same double-buffer.
    pub fn paint<F>(
        &mut self,
        hwnd: isize,
        top_offset: i32,
        high_quality: bool,
        status_overlay: Option<&str>,
        resume_card: Option<&ResumeOverlay<'_>>,
        paint_top: F,
    ) where
        F: FnOnce(isize, i32),
    {
        const SRCCOPY: u32 = 0x00CC_0020;
        const COLORONCOLOR: i32 = 3;
        const HALFTONE: i32 = 4;
        const DT_CENTER: u32 = 0x0001;
        const DT_VCENTER: u32 = 0x0004;
        const DT_SINGLELINE: u32 = 0x0020;
        const DT_CALCRECT: u32 = 0x0400;
        const DT_NOPREFIX: u32 = 0x0800;

        unsafe {
            let mut ps: PAINTSTRUCT = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            if hdc == 0 {
                return;
            }
            let client = get_client_rect(hwnd);
            let cw = (client.right - client.left).max(1);
            let ch = (client.bottom - client.top).max(1);
            let top = top_offset.clamp(0, ch.saturating_sub(1));
            let vh = (ch - top).max(1);

            if self.bb_dc == 0 || self.bb_bmp == 0 || self.bb_w != cw || self.bb_h != ch {
                self.release_bb();
                let dc = CreateCompatibleDC(hdc);
                let bmp = if dc != 0 { CreateCompatibleBitmap(hdc, cw, ch) } else { 0 };
                if dc != 0 && bmp != 0 {
                    self.bb_old = SelectObject(dc, bmp);
                    self.bb_dc = dc;
                    self.bb_bmp = bmp;
                    self.bb_w = cw;
                    self.bb_h = ch;
                } else if dc != 0 {
                    let _ = DeleteDC(dc);
                }
            }
            let target_dc = if self.bb_dc != 0 { self.bb_dc } else { hdc };
            let content_rc = RECT { left: 0, top, right: cw, bottom: ch };

            if let Some(card) = resume_card {
                // Pure OLED-black screen matching laptop Display-Off / Sleep,
                // with giant bold centered text guaranteed to fit cleanly at any resolution/DPI.
                let _ = FillRect(target_dc, &content_rc, self.bg_brush);

                let dpi = window_dpi(hwnd).max(96);
                let s = |v: i32| -> i32 { (v * dpi + 48) / 96 };
                let max_text_w = (cw - s(48).max(cw / 16)).max(160);

                // Target dramatic large headline (~96-112px on 4K maximized, ~56px on 1080p, ~40px on 720p)
                let mut title_px = (cw / 26).min(vh / 14).clamp(s(28), s(112).max(cw / 30).min(132));
                let wt = to_wide(card.title);
                let wt_len = (wt.len().saturating_sub(1)) as i32;

                let mut f_title = create_font("Microsoft YaHei UI", title_px, 700);
                let old_f = SelectObject(target_dc, f_title);
                let mut meas = RECT { left: 0, top: 0, right: 0, bottom: 0 };
                let _ = DrawTextW(
                    target_dc,
                    wt.as_ptr(),
                    wt_len,
                    &mut meas,
                    DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX,
                );
                let measured_w = (meas.right - meas.left).max(1);
                if measured_w > max_text_w {
                    title_px = ((title_px as i64 * max_text_w as i64) / measured_w as i64)
                        .max(18) as i32;
                    let resized = create_font("Microsoft YaHei UI", title_px, 700);
                    let _ = SelectObject(target_dc, resized);
                    delete_gdi_object(f_title);
                    f_title = resized;
                    meas = RECT { left: 0, top: 0, right: 0, bottom: 0 };
                    let _ = DrawTextW(
                        target_dc,
                        wt.as_ptr(),
                        wt_len,
                        &mut meas,
                        DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX,
                    );
                }
                let title_h = (meas.bottom - meas.top).max(title_px);

                let sub_px = (title_px * 34 / 100).clamp(s(14), s(28));
                let f_sub = create_font("Microsoft YaHei UI", sub_px, 400);
                let has_sub = !card.subtitle.is_empty();
                let gap = if has_sub { (title_px / 3).max(s(14)) } else { 0 };
                let sub_h = if has_sub { (sub_px * 14 / 10).max(sub_px + 4) } else { 0 };
                let total_h = title_h + gap + sub_h;
                let top_y = top + (vh - total_h) / 2;

                // Giant primary headline
                let title_color = if card.waking {
                    rgb(74, 222, 128) // bright emerald while actively waking laptop
                } else {
                    rgb(241, 245, 249) // crisp high-contrast white on pure #000000 black
                };
                set_dc_colors(target_dc, title_color, rgb(0, 0, 0), true);
                let mut trc = RECT {
                    left: s(20),
                    top: top_y,
                    right: cw - s(20),
                    bottom: top_y + title_h + 4,
                };
                let _ = DrawTextW(
                    target_dc,
                    wt.as_ptr(),
                    wt_len,
                    &mut trc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                );

                // Subtle secondary hint below headline
                if has_sub {
                    let _ = SelectObject(target_dc, f_sub);
                    set_dc_colors(target_dc, rgb(120, 134, 152), rgb(0, 0, 0), true);
                    let ws = to_wide(card.subtitle);
                    let mut src = RECT {
                        left: s(24),
                        top: top_y + title_h + gap,
                        right: cw - s(24),
                        bottom: top_y + title_h + gap + sub_h + 4,
                    };
                    let _ = DrawTextW(
                        target_dc,
                        ws.as_ptr(),
                        (ws.len().saturating_sub(1)) as i32,
                        &mut src,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                    );
                }

                if old_f != 0 {
                    let _ = SelectObject(target_dc, old_f);
                }
                delete_gdi_object(f_title);
                delete_gdi_object(f_sub);
            } else if self.src_dc != 0 && self.src_w > 0 && self.src_h > 0 {
                let (dx, dy_rel, dw, dh) = fit_rect(cw, vh, self.src_w, self.src_h);
                let dy = top + dy_rel;
                // Paint only letterbox strips (avoid overdrawing the full canvas)
                if dx > 0 {
                    let left_bar = RECT { left: 0, top, right: dx, bottom: ch };
                    let right_bar = RECT { left: dx + dw, top, right: cw, bottom: ch };
                    let _ = FillRect(target_dc, &left_bar, self.bg_brush);
                    let _ = FillRect(target_dc, &right_bar, self.bg_brush);
                }
                if dy_rel > 0 {
                    let top_bar = RECT { left: 0, top, right: cw, bottom: dy };
                    let bot_bar = RECT { left: 0, top: dy + dh, right: cw, bottom: ch };
                    let _ = FillRect(target_dc, &top_bar, self.bg_brush);
                    let _ = FillRect(target_dc, &bot_bar, self.bg_brush);
                }

                if dw == self.src_w && dh == self.src_h {
                    let _ = BitBlt(target_dc, dx, dy, dw, dh, self.src_dc, 0, 0, SRCCOPY);
                } else {
                    if high_quality {
                        let _ = SetStretchBltMode(target_dc, HALFTONE);
                        let _ = SetBrushOrgEx(target_dc, 0, 0, null_mut());
                    } else {
                        let _ = SetStretchBltMode(target_dc, COLORONCOLOR);
                    }
                    let _ = StretchBlt(
                        target_dc,
                        dx,
                        dy,
                        dw,
                        dh,
                        self.src_dc,
                        0,
                        0,
                        self.src_w,
                        self.src_h,
                        SRCCOPY,
                    );
                }
            } else {
                let _ = FillRect(target_dc, &content_rc, self.bg_brush);
                if let Some(msg) = status_overlay {
                    let old_font = if self.overlay_font != 0 {
                        SelectObject(target_dc, self.overlay_font)
                    } else {
                        0
                    };
                    set_dc_colors(target_dc, rgb(226, 232, 240), rgb(0, 0, 0), true);
                    let wmsg = to_wide(msg);
                    let mut trc = content_rc;
                    let _ = DrawTextW(
                        target_dc,
                        wmsg.as_ptr(),
                        (wmsg.len().saturating_sub(1)) as i32,
                        &mut trc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                    );
                    if old_font != 0 {
                        let _ = SelectObject(target_dc, old_font);
                    }
                }
            }

            if top > 0 {
                paint_top(target_dc, cw);
            }

            if self.bb_dc != 0 {
                let _ = BitBlt(hdc, 0, 0, cw, ch, self.bb_dc, 0, 0, SRCCOPY);
            }
            let _ = EndPaint(hwnd, &ps);
        }
    }
}

impl Drop for ViewerRenderer {
    fn drop(&mut self) {
        self.release_bb();
        self.release_src();
        delete_gdi_object(self.bg_brush);
        delete_gdi_object(self.overlay_font);
    }
}

/// Reusable Win32 GDI fallback screen capturer (used during UAC Secure Desktop when DXGI returns ACCESS_LOST).
pub struct ScreenCapturer {
    mem_dc: isize,
    dib: isize,
    old_obj: isize,
    bits: *mut u8,
    width: i32,
    height: i32,
}

impl ScreenCapturer {
    pub fn new() -> Self {
        Self {
            mem_dc: 0,
            dib: 0,
            old_obj: 0,
            bits: null_mut(),
            width: 0,
            height: 0,
        }
    }

    fn release_dib(&mut self) {
        unsafe {
            if self.mem_dc != 0 && self.old_obj != 0 {
                let _ = SelectObject(self.mem_dc, self.old_obj);
                self.old_obj = 0;
            }
            if self.dib != 0 {
                let _ = DeleteObject(self.dib);
                self.dib = 0;
            }
            if self.mem_dc != 0 {
                let _ = DeleteDC(self.mem_dc);
                self.mem_dc = 0;
            }
        }
        self.bits = null_mut();
        self.width = 0;
        self.height = 0;
    }

    /// Capture the full native-resolution virtual desktop into a top-down BGRA slice.
    pub fn capture(&mut self) -> Option<(&[u8], usize, usize)> {
        self.capture_bounds(virtual_screen())
    }

    /// Capture only the primary display (matching DXGI adapter 0 / output 0) into a top-down BGRA slice.
    pub fn capture_primary(&mut self) -> Option<(&[u8], usize, usize)> {
        self.capture_bounds(primary_screen())
    }

    /// Capture an arbitrary desktop monitor rectangle into a top-down BGRA slice.
    pub fn capture_rect(&mut self, rect: VirtualScreen) -> Option<(&[u8], usize, usize)> {
        self.capture_bounds(rect)
    }

    fn capture_bounds(&mut self, vs: VirtualScreen) -> Option<(&[u8], usize, usize)> {
        const SRCCOPY: u32 = 0x00CC_0020;
        const DIB_RGB_COLORS: u32 = 0;

        if vs.width <= 0 || vs.height <= 0 {
            return None;
        }

        unsafe {
            let screen_dc = GetDC(0);
            if screen_dc == 0 {
                return None;
            }

            if self.mem_dc == 0 || self.dib == 0 || self.width != vs.width || self.height != vs.height {
                self.release_dib();
                let mem_dc = CreateCompatibleDC(screen_dc);
                if mem_dc == 0 {
                    let _ = ReleaseDC(0, screen_dc);
                    return None;
                }
                let mut bmi: BITMAPINFO = zeroed();
                bmi.bmi_header.bi_size = size_of::<BITMAPINFOHEADER>() as u32;
                bmi.bmi_header.bi_width = vs.width;
                bmi.bmi_header.bi_height = -vs.height; // top-down 32-bit BGRA
                bmi.bmi_header.bi_planes = 1;
                bmi.bmi_header.bi_bit_count = 32;
                bmi.bmi_header.bi_compression = 0;

                let mut bits_ptr: *mut c_void = null_mut();
                let dib = CreateDIBSection(
                    mem_dc,
                    &bmi,
                    DIB_RGB_COLORS,
                    &mut bits_ptr,
                    0,
                    0,
                );
                if dib == 0 || bits_ptr.is_null() {
                    let _ = DeleteDC(mem_dc);
                    let _ = ReleaseDC(0, screen_dc);
                    return None;
                }
                let old_obj = SelectObject(mem_dc, dib);
                self.mem_dc = mem_dc;
                self.dib = dib;
                self.old_obj = old_obj;
                self.bits = bits_ptr.cast::<u8>();
                self.width = vs.width;
                self.height = vs.height;
            }

            let ok = BitBlt(
                self.mem_dc,
                0,
                0,
                vs.width,
                vs.height,
                screen_dc,
                vs.left,
                vs.top,
                SRCCOPY,
            ) != 0;
            let _ = ReleaseDC(0, screen_dc);
            if !ok {
                return None;
            }

            let w = self.width as usize;
            let h = self.height as usize;
            Some((std::slice::from_raw_parts(self.bits, w * h * 4), w, h))
        }
    }
}

impl Drop for ScreenCapturer {
    fn drop(&mut self) {
        self.release_dib();
    }
}

pub fn post_quit(code: i32) {
    unsafe {
        PostQuitMessage(code);
    }
}

pub fn message_box(hwnd: isize, title: &str, text: &str, flags: u32) {
    let wt = to_wide(title);
    let wm = to_wide(text);
    unsafe {
        let _ = MessageBoxW(hwnd, wm.as_ptr(), wt.as_ptr(), flags);
    }
}

pub fn confirm_box(hwnd: isize, title: &str, text: &str) -> bool {
    const MB_YESNO: u32 = 0x0000_0004;
    const MB_ICONQUESTION: u32 = 0x0000_0020;
    const IDYES: i32 = 6;
    let wt = to_wide(title);
    let wm = to_wide(text);
    unsafe { MessageBoxW(hwnd, wm.as_ptr(), wt.as_ptr(), MB_YESNO | MB_ICONQUESTION) == IDYES }
}

pub fn append_log_line(edit_hwnd: isize, line: &str) {
    if edit_hwnd == 0 {
        return;
    }
    let cur_len = unsafe { GetWindowTextLengthW(edit_hwnd) };
    // Keep log buffer trim (~24k chars max)
    if cur_len > 24000 {
        set_window_text(edit_hwnd, "");
    }
    let formatted = format!("{line}\r\n");
    let w = to_wide(&formatted);
    unsafe {
        let end = GetWindowTextLengthW(edit_hwnd) as usize;
        let _ = SendMessageW(edit_hwnd, EM_SETSEL, end, end as isize);
        let _ = SendMessageW(edit_hwnd, EM_REPLACESEL, 0, w.as_ptr() as isize);
        let _ = SendMessageW(edit_hwnd, EM_SCROLLCARET, 0, 0);
    }
}

fn fill_tip(dst: &mut [u16; 128], tip: &str) {
    dst.fill(0);
    for (i, ch) in tip.encode_utf16().take(127).enumerate() {
        dst[i] = ch;
    }
}

pub fn tray_add(hwnd: isize, id: u32, callback_msg: u32, tip: &str) -> bool {
    let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
    nid.cb_size = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hwnd = hwnd;
    nid.u_id = id;
    nid.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.u_callback_message = callback_msg;
    nid.h_icon = load_app_icon(false);
    fill_tip(&mut nid.sz_tip, tip);
    unsafe { Shell_NotifyIconW(NIM_ADD, &nid) != 0 }
}

pub fn tray_update_tip(hwnd: isize, id: u32, tip: &str) -> bool {
    let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
    nid.cb_size = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hwnd = hwnd;
    nid.u_id = id;
    nid.u_flags = NIF_TIP;
    fill_tip(&mut nid.sz_tip, tip);
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) != 0 }
}

pub fn tray_remove(hwnd: isize, id: u32) {
    let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
    nid.cb_size = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hwnd = hwnd;
    nid.u_id = id;
    unsafe {
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    }
}

pub fn show_tray_menu(hwnd: isize, items: &[(usize, Option<&str>)]) -> usize {
    let pt = get_cursor_pos().unwrap_or_default();
    show_popup_menu_at(hwnd, pt.x, pt.y, items)
}

pub fn show_popup_menu_at(
    hwnd: isize,
    screen_x: i32,
    screen_y: i32,
    items: &[(usize, Option<&str>)],
) -> usize {
    unsafe {
        let hmenu = CreatePopupMenu();
        if hmenu == 0 {
            return 0;
        }
        for &(id, label) in items {
            match label {
                Some(text) => {
                    let w = to_wide(text);
                    let _ = AppendMenuW(hmenu, MF_STRING, id, w.as_ptr());
                }
                None => {
                    let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
                }
            }
        }
        let _ = SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            hmenu,
            TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
            screen_x,
            screen_y,
            0,
            hwnd,
            null(),
        );
        let _ = DestroyMenu(hmenu);
        if cmd > 0 { cmd as usize } else { 0 }
    }
}

/// Request UAC elevation to allow the current `rust-kvm.exe` through Windows Firewall (TCP & UDP, all profiles).
pub fn allow_firewall_elevated(hwnd: isize) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe_str = exe.to_string_lossy();
    let params = format!(
        "/c netsh advfirewall firewall delete rule name=\"RustKVM\" >nul 2>&1 & \
         netsh advfirewall firewall add rule name=\"RustKVM\" dir=in action=allow program=\"{exe_str}\" enable=yes profile=any protocol=TCP & \
         netsh advfirewall firewall add rule name=\"RustKVM\" dir=in action=allow program=\"{exe_str}\" enable=yes profile=any protocol=UDP"
    );
    let verb = to_wide("runas");
    let file = to_wide("cmd.exe");
    let wparams = to_wide(&params);
    let ret = unsafe {
        ShellExecuteW(
            hwnd,
            verb.as_ptr(),
            file.as_ptr(),
            wparams.as_ptr(),
            null(),
            0, // SW_HIDE
        )
    };
    ret > 32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pixel_to_abs_roundtrip() {
        for &(origin, width) in &[(0, 1920), (0, 2560), (0, 3840), (-1920, 5120)] {
            for rel in [0, 1, 2, width / 2, width - 2, width - 1] {
                let px = origin + rel;
                let norm = pixel_to_abs(px, origin, width);
                let mapped = ((norm as i64 * width as i64) / 65536) as i32;
                assert_eq!(mapped, rel, "origin={origin}, width={width}, rel={rel}, norm={norm}");
            }
        }
    }

    #[test]
    fn test_sync_thread_to_input_desktop_ok() {
        assert!(sync_thread_to_input_desktop());
    }

    #[test]
    fn test_build_key_input_ctrl_alt_a_and_modifiers() {
        // Ctrl + Alt + A must send explicit wVk + wScan WITHOUT KEYEVENTF_SCANCODE
        let lctrl = build_key_input(VK_LCONTROL, 0x1D, true, false, 0);
        assert_eq!(lctrl.w_vk, VK_LCONTROL);
        assert_eq!(lctrl.w_scan, 0x1D);
        assert_eq!(lctrl.dw_flags, 0);
        assert_eq!(lctrl.dw_extra_info, 0);

        let lalt = build_key_input(VK_LMENU, 0x38, true, false, 0);
        assert_eq!(lalt.w_vk, VK_LMENU);
        assert_eq!(lalt.w_scan, 0x38);
        assert_eq!(lalt.dw_flags, 0);

        let key_a_down = build_key_input(b'A' as u16, 0x1E, true, false, 0);
        assert_eq!(key_a_down.w_vk, b'A' as u16);
        assert_eq!(key_a_down.w_scan, 0x1E);
        assert_eq!(key_a_down.dw_flags, 0);

        let key_a_up = build_key_input(b'A' as u16, 0x1E, false, false, 0);
        assert_eq!(key_a_up.w_vk, b'A' as u16);
        assert_eq!(key_a_up.dw_flags, KEYEVENTF_KEYUP);

        // Extended right modifiers & Win key always get KEYEVENTF_EXTENDEDKEY
        let rctrl = build_key_input(VK_RCONTROL, 0xE01D, true, false, 0);
        assert_eq!(rctrl.w_vk, VK_RCONTROL);
        assert_eq!(rctrl.w_scan, 0x1D);
        assert_eq!(rctrl.dw_flags, KEYEVENTF_EXTENDEDKEY);

        let lwin = build_key_input(VK_LWIN, 0, true, false, 0);
        assert_eq!(lwin.w_vk, VK_LWIN);
        assert_ne!(lwin.w_scan, 0);
        assert_eq!(lwin.dw_flags, KEYEVENTF_EXTENDEDKEY);

        // Left Shift never sets KEYEVENTF_EXTENDEDKEY; Right Shift always sets KEYEVENTF_EXTENDEDKEY
        // (and neither sets KEYEVENTF_SCANCODE, avoiding invalid 0xE036 -> VK 0x00 mapping)
        let lshift = build_key_input(VK_LSHIFT, 0x2A, true, true, 0);
        assert_eq!(lshift.w_vk, VK_LSHIFT);
        assert_eq!(lshift.w_scan, 0x2A);
        assert_eq!(lshift.dw_flags, 0);

        let rshift = build_key_input(VK_RSHIFT, 0x36, true, false, 0);
        assert_eq!(rshift.w_vk, VK_RSHIFT);
        assert_eq!(rshift.w_scan, 0x36);
        assert_eq!(rshift.dw_flags, KEYEVENTF_EXTENDEDKEY);

        let rshift_up = build_key_input(VK_RSHIFT, 0x36, false, true, 0);
        assert_eq!(rshift_up.w_vk, VK_RSHIFT);
        assert_eq!(rshift_up.w_scan, 0x36);
        assert_eq!(rshift_up.dw_flags, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP);

        // AltGr synthetic LCtrl scan 0x021D gets masked cleanly to 0x1D
        let altgr_ctrl = build_key_input(VK_LCONTROL, 0x021D, true, false, 0);
        assert_eq!(altgr_ctrl.w_scan, 0x1D);

        // Fallback when vk == 0 uses KEYEVENTF_SCANCODE
        let scan_only = build_key_input(0, 0x1E, true, false, 0);
        assert_eq!(scan_only.w_vk, 0);
        assert_eq!(scan_only.w_scan, 0x1E);
        assert_eq!(scan_only.dw_flags, KEYEVENTF_SCANCODE);
    }

    #[test]
    fn test_fit_rect_aspect_preserving() {
        // 16:9 image inside wider 21:9 window -> horizontal pillarbox
        assert_eq!(fit_rect(2560, 1080, 1920, 1080), (320, 0, 1920, 1080));
        // 16:9 image inside taller 4:3 window -> vertical letterbox
        assert_eq!(fit_rect(1280, 960, 1920, 1080), (0, 120, 1280, 720));
        // Exact match -> full fill
        assert_eq!(fit_rect(1920, 1080, 1920, 1080), (0, 0, 1920, 1080));
    }

    #[test]
    fn test_system_cursor_handles_and_detection() {
        let handles = system_cursor_handles();
        assert_ne!(handles[CURSOR_SHAPE_ARROW as usize], 0);
        assert_ne!(handles[CURSOR_SHAPE_IBEAM as usize], 0);
        assert_ne!(handles[CURSOR_SHAPE_HAND as usize], 0);
        assert_ne!(handles[CURSOR_SHAPE_SIZEWE as usize], 0);
        let detected = detect_cursor_shape();
        assert!(detected <= CURSOR_SHAPE_HELP);
    }

    #[test]
    fn test_system_cursor_hider_roundtrip_and_handle_stability() {
        let before = system_cursor_handles()[CURSOR_SHAPE_ARROW as usize];
        assert_ne!(before, 0);
        let mut hider = SystemCursorHider::new();
        assert!(!hider.is_hidden());
        if hider.hide() {
            assert!(hider.is_hidden());
            // Global HCURSOR slot stays identical while blanked so detect_cursor_shape keeps working!
            let during = unsafe { LoadCursorW(0, 32512usize as *const u16) };
            assert_eq!(during, before);
            hider.restore();
            assert!(!hider.is_hidden());
            assert!(!cursor_hidden_flag_path().exists());
        }
    }

    #[test]
    fn test_active_user_desktop_dir_resolves() {
        let dir = active_user_desktop_dir().expect("active_user_desktop_dir should resolve");
        assert!(dir.exists(), "resolved desktop dir does not exist: {}", dir.display());
    }

    #[test]
    fn test_local_physical_macs_non_empty() {
        let macs = local_physical_macs();
        assert!(!macs.is_empty(), "expected at least one physical NIC MAC");
        for m in macs {
            assert_ne!(m, [0u8; 6]);
            assert_eq!(m[0] & 1, 0, "expected unicast MAC");
        }
    }

    #[test]
    fn test_resolve_socket_addrs_and_dual_stack_tcp() {
        let v4 = resolve_socket_addrs("192.168.1.100", 24810).unwrap();
        assert_eq!(v4[0].to_string(), "192.168.1.100:24810");

        let v4_port = resolve_socket_addrs("192.168.1.100:25000", 24810).unwrap();
        assert_eq!(v4_port[0].to_string(), "192.168.1.100:25000");

        let v6 = resolve_socket_addrs("240e::1", 24810).unwrap();
        assert_eq!(v6[0].to_string(), "[240e::1]:24810");

        let v6_br = resolve_socket_addrs("[240e::1]:24812", 24810).unwrap();
        assert_eq!(v6_br[0].to_string(), "[240e::1]:24812");

        let dns = resolve_socket_addrs("localhost", 24810).unwrap();
        assert!(!dns.is_empty());
        assert_eq!(dns[0].port(), 24810);

        let listener = bind_dual_stack_tcp(0).expect("dual stack bind(0)");
        let bound_port = listener.local_addr().unwrap().port();
        assert!(bound_port > 0);
        // Verify IPv4 client connects seamlessly to dual-stack listener
        let c = std::net::TcpStream::connect(("127.0.0.1", bound_port))
            .expect("IPv4 connect to dual-stack listener");
        let (_s, _) = listener.accept().expect("accept IPv4 on dual-stack");
        drop(c);

        let s1 = generate_strong_secret();
        let s2 = generate_strong_secret();
        assert_eq!(s1.len(), 23); // 20 chars + 3 dashes
        assert_ne!(s1, s2);
    }

    #[test]
    fn test_startup_task_xml_and_taskbar_message() {
        let user = current_sam_username();
        assert!(!user.is_empty(), "current_sam_username must resolve");
        let xml = build_logon_task_xml(
            "MYPC\\Alice&Bob",
            r"C:\Program Files\RustKVM\rust-kvm.exe",
            r"C:\Program Files\RustKVM",
        );
        assert!(xml.contains("<UserId>MYPC\\Alice&amp;Bob</UserId>"));
        assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
        assert!(xml.contains("<Command>C:\\Program Files\\RustKVM\\rust-kvm.exe</Command>"));
        assert!(xml.contains("<Arguments>--startup</Arguments>"));
        assert!(xml.contains("<WorkingDirectory>C:\\Program Files\\RustKVM</WorkingDirectory>"));

        let msg = register_window_message("TaskbarCreated");
        assert!(msg >= 0xC000, "TaskbarCreated message ID should be >= 0xC000, got {msg}");
    }

    #[test]
    fn test_password_edit_masks_with_asterisk_and_preserves_text() {
        unsafe extern "system" fn noop_wnd_proc(
            hwnd: isize,
            msg: u32,
            wparam: usize,
            lparam: isize,
        ) -> isize {
            default_wnd_proc(hwnd, msg, wparam, lparam)
        }
        let bg = create_solid_brush(rgb(255, 255, 255));
        let cls = "RustKvmSecretMaskTestWin";
        let _ = register_main_window_class(cls, noop_wnd_proc, bg);
        let parent = create_resizable_window(cls, "MaskTest", 240, 120).expect("parent window");
        let edit = create_control(
            parent,
            "EDIT",
            "test-secret-xyz",
            ES_PASSWORD | ES_AUTOHSCROLL,
            0,
            10,
            10,
            180,
            24,
            1001,
            0,
        );
        set_edit_password_char(edit, '*');
        const EM_GETPASSWORDCHAR: u32 = 0x00D2;
        let ch = unsafe { SendMessageW(edit, EM_GETPASSWORDCHAR, 0, 0) } as u32;
        assert_eq!(ch, '*' as u32, "Edit password mask char must be '*'");
        assert_eq!(get_window_text(edit), "test-secret-xyz");
        destroy_window(parent);
        delete_gdi_object(bg);
    }

    #[test]
    fn test_query_current_input_desktop_name_and_fail_closed() {
        // On a normal interactive test session, input desktop should resolve cleanly (typically "Default").
        // Even if running on a locked/headless desktop, neither function may panic.
        let name = query_current_input_desktop_name();
        if let Some(ref n) = name {
            assert!(!n.is_empty(), "resolved desktop name should not be empty");
        }
        let secure_no_fg = is_secure_desktop_fail_closed(false);
        if let Some(ref n) = name {
            assert_eq!(secure_no_fg, !n.eq_ignore_ascii_case("Default"));
        } else {
            assert!(secure_no_fg, "inaccessible input desktop must Fail-Closed as secure");
        }
    }

    #[test]
    fn test_dpapi_local_secret_roundtrip_and_tamper_rejected() {
        // 1. 32-byte reverse-control trust token roundtrip
        let mut token = [0u8; 32];
        assert!(fill_csprng_bytes(&mut token));
        let cipher1 = protect_local_secret(&token).expect("DPAPI protect 32B token");
        let cipher2 = protect_local_secret(&token).expect("DPAPI protect 32B token #2");
        assert!(!cipher1.is_empty());
        assert_ne!(cipher1, token.as_slice(), "ciphertext must not equal plaintext");
        assert_ne!(cipher1, cipher2, "DPAPI must randomize salt/IV per call");
        assert_eq!(
            unprotect_local_secret(&cipher1).expect("DPAPI unprotect #1"),
            token
        );
        assert_eq!(
            unprotect_local_secret(&cipher2).expect("DPAPI unprotect #2"),
            token
        );

        // 2. Arbitrary text & empty plaintext roundtrip
        let msg = b"RustKVM-host-trust-token-payload-2026";
        let c_msg = protect_local_secret(msg).expect("DPAPI protect msg");
        assert_eq!(unprotect_local_secret(&c_msg).expect("DPAPI unprotect msg"), msg);

        let c_empty = protect_local_secret(&[]).expect("DPAPI protect empty");
        assert!(unprotect_local_secret(&c_empty).expect("DPAPI unprotect empty").is_empty());

        // 3. Tampering with start / middle / end bytes MUST be rejected
        for pos in [0, cipher1.len() / 2, cipher1.len() - 1] {
            let mut tampered = cipher1.clone();
            tampered[pos] ^= 0x5A;
            assert!(
                unprotect_local_secret(&tampered).is_err(),
                "DPAPI must reject tampered ciphertext at byte {pos}"
            );
        }

        // 4. Truncated & empty ciphertexts MUST be rejected
        assert!(unprotect_local_secret(&[]).is_err());
        assert!(unprotect_local_secret(&cipher1[..cipher1.len() / 2]).is_err());
    }

    #[test]
    fn test_decode_bounded_utf16_clipboard_rejects_missing_nul() {
        // Missing NUL terminator or empty allocation MUST be rejected (no OOB scan)
        assert_eq!(decode_bounded_utf16_nul_terminated(&[]), None);
        assert_eq!(decode_bounded_utf16_nul_terminated(&[b'A' as u16, b'B' as u16]), None);

        // Empty NUL-terminated string decodes cleanly
        assert_eq!(decode_bounded_utf16_nul_terminated(&[0]), Some(String::new()));

        // Valid NUL-terminated UTF-16 stops at first NUL and ignores trailing garbage
        let mut buf: Vec<u16> = "你好 RustKVM".encode_utf16().collect();
        buf.push(0);
        buf.push(b'X' as u16);
        assert_eq!(
            decode_bounded_utf16_nul_terminated(&buf),
            Some("你好 RustKVM".to_string())
        );
    }

    #[test]
    fn test_wechat_process_name_matching_and_snapshot_cache() {
        // WeChat 3.x (`WeChat.exe`) and WeChat 4.x (`Weixin.exe`), any case or full path
        assert!(is_wechat_process_name("WeChat.exe"));
        assert!(is_wechat_process_name("wechat.exe"));
        assert!(is_wechat_process_name("WECHAT.EXE"));
        assert!(is_wechat_process_name("Weixin.exe"));
        assert!(is_wechat_process_name("weixin.exe"));
        assert!(is_wechat_process_name("WEIXIN.EXE"));
        assert!(is_wechat_process_name(
            r"C:\Program Files (x86)\Tencent\WeChat\WeChat.exe"
        ));
        assert!(is_wechat_process_name(
            r"C:\Program Files\Tencent\Weixin\Weixin.exe"
        ));

        // Auxiliary/unrelated executables must NOT match
        assert!(!is_wechat_process_name("WeChatAppEx.exe"));
        assert!(!is_wechat_process_name("WeChatUpdate.exe"));
        assert!(!is_wechat_process_name("WeixinUpdate.exe"));
        assert!(!is_wechat_process_name("wechat"));
        assert!(!is_wechat_process_name("notepad.exe"));
        assert!(!is_wechat_process_name("rust-kvm.exe"));
        assert!(!is_wechat_process_name(""));

        // Verify PROCESSENTRY32W ABI size & live Toolhelp32 snapshot enumeration finds current process
        #[cfg(target_pointer_width = "64")]
        assert_eq!(size_of::<PROCESSENTRY32W>(), 568);
        let my_pid = std::process::id();
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        assert_ne!(snap, 0);
        assert_ne!(snap, INVALID_HANDLE_VALUE);
        let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
        entry.dw_size = size_of::<PROCESSENTRY32W>() as u32;
        let mut saw_self = false;
        if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
            loop {
                if entry.th32_process_id == my_pid {
                    saw_self = true;
                    break;
                }
                entry.dw_size = size_of::<PROCESSENTRY32W>() as u32;
                if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                    break;
                }
            }
        }
        unsafe {
            let _ = CloseHandle(snap);
        }
        assert!(saw_self, "Toolhelp32 snapshot must enumerate current process PID {my_pid}");

        // Live refresh updates the lock-free cache coherently
        let live = refresh_wechat_running_cache();
        assert_eq!(is_wechat_running_cached(), live);
    }
}
