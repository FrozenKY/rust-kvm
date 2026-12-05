//! Laptop Privacy Blank Screen ("真·息屏笔记本 — 电脑端/手机端继续操作").
//!
//! Truly blacks out the Laptop's physical display (0.00-nit backlight + zero cursor + zero popups)
//! while keeping 60 FPS GPU H.264 streaming and full mouse/keyboard remote control completely
//! unobstructed on Desktop & Mobile:
//!
//! 1. **True Hardware eDP Backlight Zero (`0x0000`) via Intel IGCL (`ControlLib.dll` `ctlAUXAccess`)**:
//!    - Windows `0%` brightness intentionally clamps eDP DPCD brightness (`0x0722..0x0723`) to a
//!      non-zero minimum floor (e.g. `0x00FF` = 255/65535 on Alienware AUO 4K panels), leaving an
//!      obvious dark-grey backlight glow in dim rooms.
//!    - When the panel advertises VESA eDP AUX brightness (`0x0702 bit 1`) and is already operating
//!      in DPCD AUX brightness mode (`0x0721[1:0] == 2`), we save the original DPCD bytes and write
//!      `0x0000` (true 0/65535 PWM = LED backlight off) without touching eDP link/HPD state so
//!      DXGI Desktop Duplication keeps streaming 60 FPS live video!
//!    - Dynamically loaded at runtime (`LoadLibraryW("ControlLib.dll")`) with zero static dependency.
//! 2. **`ZBID_UIACCESS` Capture-Excluded Pure-Black Curtain + Instant `SetWinEventHook`**:
//!    - Uses `CreateWindowInBand(..., ZBID_UIACCESS = 2)` (enabled automatically under our Session-1
//!      `LocalSystem` `TokenUIAccess = 1` agent, with seamless `CreateWindowExW` fallback) +
//!      `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE = 0x11)` + `WS_EX_TOPMOST | WS_EX_LAYERED |
//!      WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`.
//!    - Sits above Windows 11 Taskbar, Start Menu, Notification Toasts, Volume/Brightness OSD,
//!      Tooltips, Context Menus, and Elevated Popups — while completely excluded from DXGI/GDI capture!
//!    - `SetWinEventHook` (`EVENT_SYSTEM_FOREGROUND..EVENT_SYSTEM_SWITCHEND`, `EVENT_OBJECT_SHOW`)
//!      re-asserts topmost in < 1 ms whenever any popup appears, backed by a 120 ms watchdog &
//!      `WM_DISPLAYCHANGE` resize handler.
//! 3. **Hardware eDP Backlight Dimming (`0%`) via `\\.\LCD` (+ WMI query/set fallback)**:
//!    - Queries & saves original AC/DC brightness and dims to `0%`, restoring exact brightness on exit.
//! 4. **Fail-Safe Crash Recovery & Local Escape Hotkey (`Ctrl+Alt+B`)**:
//!    - Persists saved brightness + eDP AUX bytes to `%ProgramData%\RustKVM\privacy_restore.state`
//!      so even a forced crash/kill auto-restores full backlight on next startup.
//!    - `Drop` / TCP disconnect / local `Ctrl+Alt+B` ALWAYS removes the curtain & restores backlight.

#![cfg(windows)]

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use crate::win32;

const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;
const LWA_ALPHA: u32 = 0x0000_0002;
const WS_POPUP: u32 = 0x8000_0000;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TRANSPARENT: u32 = 0x0000_0020;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const WS_EX_LAYERED: u32 = 0x0008_0000;
const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
const HWND_TOPMOST: isize = -1;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_SHOWWINDOW: u32 = 0x0040;
const SW_SHOWNA: i32 = 8;
const GW_HWNDPREV: u32 = 3;

const ZBID_UIACCESS: u32 = 2;

const WM_DISPLAYCHANGE: u32 = 0x007E;
const WM_HOTKEY: u32 = 0x0312;
const HOTKEY_ID_UNBLANK: i32 = 0x4B56;
const MOD_ALT: u32 = 0x0001;
const MOD_CONTROL: u32 = 0x0002;
const MOD_NOREPEAT: u32 = 0x4000;
const TIMER_TOPMOST: usize = 701;
const TIMER_EDP_AUX: usize = 702;

const EVENT_SYSTEM_FOREGROUND: u32 = 0x0003;
const EVENT_SYSTEM_SWITCHEND: u32 = 0x0015;
const EVENT_OBJECT_SHOW: u32 = 0x8002;
const WINEVENT_OUTOFCONTEXT: u32 = 0x0000;
const WINEVENT_SKIPOWNPROCESS: u32 = 0x0002;

const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
const ES_DISPLAY_REQUIRED: u32 = 0x0000_0002;
const ES_CONTINUOUS: u32 = 0x8000_0000;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const OPEN_EXISTING: u32 = 3;
const INVALID_HANDLE_VALUE: isize = -1;

// Verified in Windows SDK shared\devioctl.h:67 & shared\ntddvdeo.h:300-304,1776-1784
const FILE_DEVICE_VIDEO: u32 = 0x0000_0023;
const IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS: u32 = (FILE_DEVICE_VIDEO << 16) | (0x126 << 2);
const IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS: u32 = (FILE_DEVICE_VIDEO << 16) | (0x127 << 2);
const DISPLAYPOLICY_BOTH: u8 = 0x03;

const PRIVACY_CLASS: &str = "RustKvmPrivacyCurtain";

// Verified against official Intel IGCL include/igcl_api.h (v1.1)
const CTL_IMPL_VERSION: u32 = (1 << 16) | 1;
const CTL_OPERATION_TYPE_READ: u32 = 1;
const CTL_OPERATION_TYPE_WRITE: u32 = 2;
const CTL_AUX_FLAG_NATIVE_AUX: u32 = 1;
const CTL_AUX_MAX_DATA_SIZE: usize = 132;

const DPCD_EDP_CAPS_ADDR: u32 = 0x0700;
const DPCD_EDP_BACKLIGHT_MODE_ADDR: u32 = 0x0721;
const DPCD_EDP_BACKLIGHT_BRIGHTNESS_ADDR: u32 = 0x0722;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayBrightness {
    pub policy: u8,
    pub ac_brightness: u8,
    pub dc_brightness: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CtlApplicationId {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CtlInitArgs {
    size: u32,
    version: u8,
    app_version: u32,
    flags: u32,
    supported_version: u32,
    application_uid: CtlApplicationId,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CtlAuxAccessArgs {
    size: u32,
    version: u8,
    op_type: u32,
    flags: u32,
    address: u32,
    rad: u64,
    port_id: u32,
    data_size: u32,
    data: [u8; CTL_AUX_MAX_DATA_SIZE],
}

const _: () = {
    assert!(size_of::<DisplayBrightness>() == 3);
    assert!(IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS == 0x0023_0498);
    assert!(IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS == 0x0023_049C);
    assert!(size_of::<CtlApplicationId>() == 16);
    assert!(size_of::<CtlInitArgs>() == 36);
    assert!(size_of::<CtlAuxAccessArgs>() == 176);
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SavedEdpAux {
    pub byte_len: u8, // 1 or 2
    pub orig: [u8; 2],
}

#[repr(C)]
struct PaintStruct {
    hdc: isize,
    f_erase: i32,
    rc_paint: win32::RECT,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

type WinEventProc = unsafe extern "system" fn(
    h_win_event_hook: isize,
    event: u32,
    hwnd: isize,
    id_object: i32,
    id_child: i32,
    id_event_thread: u32,
    dwms_event_time: u32,
);

type CreateWindowInBandFn = unsafe extern "system" fn(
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
    band: u32,
) -> isize;

type GetWindowBandFn = unsafe extern "system" fn(hwnd: isize, pdw_band: *mut u32) -> i32;

type CtlInitFn = unsafe extern "C" fn(args: *mut CtlInitArgs, api: *mut *mut c_void) -> u32;
type CtlCloseFn = unsafe extern "C" fn(api: *mut c_void) -> u32;
type CtlEnumDevicesFn =
    unsafe extern "C" fn(api: *mut c_void, count: *mut u32, devs: *mut *mut c_void) -> u32;
type CtlEnumOutputsFn =
    unsafe extern "C" fn(dev: *mut c_void, count: *mut u32, outs: *mut *mut c_void) -> u32;
type CtlAuxAccessFn =
    unsafe extern "C" fn(disp: *mut c_void, aux: *mut CtlAuxAccessArgs) -> u32;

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
    fn DestroyWindow(hwnd: isize) -> i32;
    fn ShowWindow(hwnd: isize, cmd_show: i32) -> i32;
    fn SetWindowPos(
        hwnd: isize,
        insert_after: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> i32;
    fn GetWindow(hwnd: isize, cmd: u32) -> isize;
    fn GetWindowRect(hwnd: isize, rect: *mut win32::RECT) -> i32;
    fn SetLayeredWindowAttributes(hwnd: isize, cr_key: u32, b_alpha: u8, dw_flags: u32) -> i32;
    fn SetWindowDisplayAffinity(hwnd: isize, dw_affinity: u32) -> i32;
    fn RegisterHotKey(hwnd: isize, id: i32, fs_modifiers: u32, vk: u32) -> i32;
    fn UnregisterHotKey(hwnd: isize, id: i32) -> i32;
    fn BeginPaint(hwnd: isize, lp_paint: *mut PaintStruct) -> isize;
    fn EndPaint(hwnd: isize, lp_paint: *const PaintStruct) -> i32;
    fn FillRect(hdc: isize, lprc: *const win32::RECT, hbr: isize) -> i32;
    fn GetMessageW(msg: *mut win32::MSG, hwnd: isize, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const win32::MSG) -> i32;
    fn DispatchMessageW(msg: *const win32::MSG) -> isize;
    fn PostThreadMessageW(id_thread: u32, msg: u32, wparam: usize, lparam: isize) -> i32;
    fn SetWinEventHook(
        event_min: u32,
        event_max: u32,
        hmod_win_event_proc: isize,
        pfn_win_event_proc: WinEventProc,
        id_process: u32,
        id_thread: u32,
        dw_flags: u32,
    ) -> isize;
    fn UnhookWinEvent(h_win_event_hook: isize) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileW(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attrs: *const c_void,
        creation_disposition: u32,
        flags_and_attrs: u32,
        template_file: isize,
    ) -> isize;
    fn DeviceIoControl(
        device: isize,
        io_control_code: u32,
        in_buf: *const c_void,
        in_buf_size: u32,
        out_buf: *mut c_void,
        out_buf_size: u32,
        bytes_returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn CloseHandle(handle: isize) -> i32;
    fn SetThreadExecutionState(es_flags: u32) -> u32;
    fn LoadLibraryW(lib_file_name: *const u16) -> isize;
    fn GetModuleHandleW(module_name: *const u16) -> isize;
    fn GetProcAddress(module: isize, proc_name: *const u8) -> *const c_void;
    fn FreeLibrary(module: isize) -> i32;
}

// ======================= Intel IGCL eDP AUX True Backlight Zero =======================

struct IgclLib {
    hmod: isize,
    api: *mut c_void,
    close: CtlCloseFn,
    enum_devices: CtlEnumDevicesFn,
    enum_outputs: CtlEnumOutputsFn,
    aux_access: CtlAuxAccessFn,
}

impl IgclLib {
    fn open() -> Option<Self> {
        let dll = win32::to_wide("ControlLib.dll");
        unsafe {
            let hmod = LoadLibraryW(dll.as_ptr());
            if hmod == 0 {
                return None;
            }
            let p_init = GetProcAddress(hmod, b"ctlInit\0".as_ptr());
            let p_close = GetProcAddress(hmod, b"ctlClose\0".as_ptr());
            let p_devs = GetProcAddress(hmod, b"ctlEnumerateDevices\0".as_ptr());
            let p_outs = GetProcAddress(hmod, b"ctlEnumerateDisplayOutputs\0".as_ptr());
            let p_aux = GetProcAddress(hmod, b"ctlAUXAccess\0".as_ptr());
            if p_init.is_null()
                || p_close.is_null()
                || p_devs.is_null()
                || p_outs.is_null()
                || p_aux.is_null()
            {
                let _ = FreeLibrary(hmod);
                return None;
            }
            let init_fn: CtlInitFn = std::mem::transmute(p_init);
            let close: CtlCloseFn = std::mem::transmute(p_close);
            let enum_devices: CtlEnumDevicesFn = std::mem::transmute(p_devs);
            let enum_outputs: CtlEnumOutputsFn = std::mem::transmute(p_outs);
            let aux_access: CtlAuxAccessFn = std::mem::transmute(p_aux);

            let mut args: CtlInitArgs = zeroed();
            args.size = size_of::<CtlInitArgs>() as u32;
            args.version = 0;
            args.app_version = CTL_IMPL_VERSION;
            args.flags = 0;
            let mut api: *mut c_void = null_mut();
            if init_fn(&mut args, &mut api) != 0 || api.is_null() {
                let _ = FreeLibrary(hmod);
                return None;
            }
            Some(Self {
                hmod,
                api,
                close,
                enum_devices,
                enum_outputs,
                aux_access,
            })
        }
    }

    fn all_display_outputs(&self) -> Vec<*mut c_void> {
        let mut results = Vec::new();
        unsafe {
            let mut dcnt: u32 = 0;
            if (self.enum_devices)(self.api, &mut dcnt, null_mut()) != 0 || dcnt == 0 {
                return results;
            }
            let mut devs = vec![null_mut(); dcnt as usize];
            if (self.enum_devices)(self.api, &mut dcnt, devs.as_mut_ptr()) != 0 {
                return results;
            }
            for dev in devs.into_iter().take(dcnt as usize) {
                if dev.is_null() {
                    continue;
                }
                let mut ocnt: u32 = 0;
                if (self.enum_outputs)(dev, &mut ocnt, null_mut()) != 0 || ocnt == 0 {
                    continue;
                }
                let mut outs = vec![null_mut(); ocnt as usize];
                if (self.enum_outputs)(dev, &mut ocnt, outs.as_mut_ptr()) == 0 {
                    results.extend(outs.into_iter().take(ocnt as usize).filter(|p| !p.is_null()));
                }
            }
        }
        results
    }

    fn aux_read(&self, disp: *mut c_void, addr: u32, len: usize) -> Option<Vec<u8>> {
        if len == 0 || len > CTL_AUX_MAX_DATA_SIZE {
            return None;
        }
        unsafe {
            let mut args: CtlAuxAccessArgs = zeroed();
            args.size = size_of::<CtlAuxAccessArgs>() as u32;
            args.version = 0;
            args.op_type = CTL_OPERATION_TYPE_READ;
            args.flags = CTL_AUX_FLAG_NATIVE_AUX;
            args.address = addr;
            args.data_size = len as u32;
            if (self.aux_access)(disp, &mut args) == 0 {
                Some(args.data[..len].to_vec())
            } else {
                None
            }
        }
    }

    fn aux_write(&self, disp: *mut c_void, addr: u32, data: &[u8]) -> bool {
        if data.is_empty() || data.len() > CTL_AUX_MAX_DATA_SIZE {
            return false;
        }
        unsafe {
            let mut args: CtlAuxAccessArgs = zeroed();
            args.size = size_of::<CtlAuxAccessArgs>() as u32;
            args.version = 0;
            args.op_type = CTL_OPERATION_TYPE_WRITE;
            args.flags = CTL_AUX_FLAG_NATIVE_AUX;
            args.address = addr;
            args.data_size = data.len() as u32;
            args.data[..data.len()].copy_from_slice(data);
            (self.aux_access)(disp, &mut args) == 0
        }
    }

    /// Find the internal eDP output that supports VESA DPCD AUX brightness and is currently in AUX mode.
    fn find_edp_aux_output(&self) -> Option<(*mut c_void, u8)> {
        for disp in self.all_display_outputs() {
            let Some(caps) = self.aux_read(disp, DPCD_EDP_CAPS_ADDR, 4) else {
                continue;
            };
            let rev = caps[0];
            let cap1 = caps[1];
            let cap2 = caps[2];
            // VESA eDP 1.2+: TCON backlight capable + AUX brightness set capable
            if rev == 0 || (cap1 & 0x01) == 0 || (cap2 & 0x02) == 0 {
                continue;
            }
            let Some(mode) = self.aux_read(disp, DPCD_EDP_BACKLIGHT_MODE_ADDR, 1) else {
                continue;
            };
            // Only touch panels ALREADY controlled via DPCD AUX brightness (bits [1:0] == 2)
            if (mode[0] & 0x03) != 0x02 {
                continue;
            }
            let byte_len = if (cap2 & 0x04) != 0 { 2 } else { 1 };
            return Some((disp, byte_len));
        }
        None
    }
}

impl Drop for IgclLib {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.close)(self.api);
            let _ = FreeLibrary(self.hmod);
        }
    }
}

/// Query the panel's current eDP DPCD backlight register BEFORE dimming (read-only).
fn query_edp_aux_backlight() -> Option<SavedEdpAux> {
    let igcl = IgclLib::open()?;
    let (disp, byte_len) = igcl.find_edp_aux_output()?;
    let cur = igcl.aux_read(disp, DPCD_EDP_BACKLIGHT_BRIGHTNESS_ADDR, byte_len as usize)?;
    let mut orig = [0u8; 2];
    orig[..cur.len()].copy_from_slice(&cur);
    Some(SavedEdpAux { byte_len, orig })
}

/// Write true `0x0000` (0/65535 PWM = LED backlight hardware off) to eDP DPCD `0x0722..0x0723`.
fn edp_aux_force_zero(byte_len: u8) -> bool {
    let Some(igcl) = IgclLib::open() else {
        return false;
    };
    let Some((disp, detected_len)) = igcl.find_edp_aux_output() else {
        return false;
    };
    let len = (if byte_len == 1 || byte_len == 2 {
        byte_len
    } else {
        detected_len
    }) as usize;
    let zeros = [0u8; 2];
    if !igcl.aux_write(disp, DPCD_EDP_BACKLIGHT_BRIGHTNESS_ADDR, &zeros[..len]) {
        return false;
    }
    igcl.aux_read(disp, DPCD_EDP_BACKLIGHT_BRIGHTNESS_ADDR, len)
        .map(|rb| rb.iter().all(|&b| b == 0))
        .unwrap_or(false)
}

/// Re-assert `0x0000` ONLY if Windows smooth brightness fade / DPST nudged DPCD non-zero.
fn edp_aux_keep_zero_if_drifted(byte_len: u8) {
    if byte_len == 0 {
        return;
    }
    let Some(igcl) = IgclLib::open() else {
        return;
    };
    let Some((disp, detected_len)) = igcl.find_edp_aux_output() else {
        return;
    };
    let len = (if byte_len == 1 || byte_len == 2 {
        byte_len
    } else {
        detected_len
    }) as usize;
    if let Some(cur) = igcl.aux_read(disp, DPCD_EDP_BACKLIGHT_BRIGHTNESS_ADDR, len)
        && cur.iter().any(|&b| b != 0)
    {
        let zeros = [0u8; 2];
        let _ = igcl.aux_write(disp, DPCD_EDP_BACKLIGHT_BRIGHTNESS_ADDR, &zeros[..len]);
    }
}

/// Restore saved non-zero eDP DPCD brightness bytes immediately on unblank / exit.
fn edp_aux_restore(saved: SavedEdpAux) -> bool {
    let Some(igcl) = IgclLib::open() else {
        return false;
    };
    let Some((disp, detected_len)) = igcl.find_edp_aux_output() else {
        return false;
    };
    let len = (if saved.byte_len == 1 || saved.byte_len == 2 {
        saved.byte_len
    } else {
        detected_len
    }) as usize;
    let mut bytes = saved.orig;
    // Never restore all-zeros if state was captured while already blanked; use safe visible floor!
    if bytes[..len].iter().all(|&b| b == 0) {
        if len == 2 {
            bytes = [0x40, 0x00];
        } else {
            bytes = [0x40, 0x00];
        }
    }
    igcl.aux_write(disp, DPCD_EDP_BACKLIGHT_BRIGHTNESS_ADDR, &bytes[..len])
}

// ======================= Crash-Recovery Persistence =======================

fn privacy_restore_state_path() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .map(|p| p.join("RustKVM"))
        .unwrap_or_else(std::env::temp_dir);
    let _ = std::fs::create_dir_all(&base);
    base.join("privacy_restore.state")
}

fn save_restore_state(lcd: Option<DisplayBrightness>, aux: Option<SavedEdpAux>) {
    let (ac, dc) = lcd
        .map(|b| (b.ac_brightness, b.dc_brightness))
        .unwrap_or((75, 75));
    let (alen, a0, a1) = aux
        .map(|a| (a.byte_len, a.orig[0], a.orig[1]))
        .unwrap_or((0, 0, 0));
    let text = format!("{ac} {dc} {alen} {a0} {a1}\n");
    let _ = std::fs::write(privacy_restore_state_path(), text);
}

fn clear_restore_state() {
    let _ = std::fs::remove_file(privacy_restore_state_path());
}

/// Startup crash-recovery: if a previous client process died while the eDP backlight was forced
/// to `0x0000` / `0%`, immediately restore the saved brightness & DPCD register cleanly.
pub fn recover_backlight_if_dirty() {
    let path = privacy_restore_state_path();
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return;
    };
    let nums: Vec<u8> = raw
        .split_whitespace()
        .filter_map(|t| t.parse::<u8>().ok())
        .collect();
    if nums.len() >= 5 {
        let mut ac = nums[0];
        let mut dc = nums[1];
        if ac == 0 && dc == 0 {
            ac = 60;
            dc = 60;
        }
        let alen = nums[2];
        if alen == 1 || alen == 2 {
            let _ = edp_aux_restore(SavedEdpAux {
                byte_len: alen,
                orig: [nums[3], nums[4]],
            });
        }
        let _ = set_lcd_brightness(DisplayBrightness {
            policy: DISPLAYPOLICY_BOTH,
            ac_brightness: ac,
            dc_brightness: dc,
        });
    } else {
        let _ = set_lcd_brightness(DisplayBrightness {
            policy: DISPLAYPOLICY_BOTH,
            ac_brightness: 60,
            dc_brightness: 60,
        });
    }
    let _ = std::fs::remove_file(&path);
}

// ======================= Hardware \\.\LCD + WMI Brightness =======================

/// Query current hardware AC/DC panel brightness from `\\.\LCD` (< 0.2 ms, zero WMI/COM),
/// falling back to WMI `WmiMonitorBrightness` in non-admin sessions.
pub fn query_lcd_brightness() -> Option<DisplayBrightness> {
    let path = win32::to_wide(r"\\.\LCD");
    let ioctl_res = unsafe {
        let h = CreateFileW(
            path.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            0,
        );
        if h == 0 || h == INVALID_HANDLE_VALUE {
            None
        } else {
            let mut out = DisplayBrightness {
                policy: 0,
                ac_brightness: 0,
                dc_brightness: 0,
            };
            let mut returned: u32 = 0;
            let ok = DeviceIoControl(
                h,
                IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS,
                null(),
                0,
                (&mut out as *mut DisplayBrightness).cast::<c_void>(),
                size_of::<DisplayBrightness>() as u32,
                &mut returned,
                null_mut(),
            );
            let _ = CloseHandle(h);
            if ok != 0 && returned >= size_of::<DisplayBrightness>() as u32 {
                Some(out)
            } else {
                None
            }
        }
    };
    if ioctl_res.is_some() {
        return ioctl_res;
    }

    // Fallback for non-elevated sessions where \\.\LCD is restricted
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "(Get-CimInstance -Namespace root/WMI -ClassName WmiMonitorBrightness -ErrorAction SilentlyContinue | Select-Object -First 1).CurrentBrightness",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let val = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u8>()
        .ok()?
        .min(100);
    Some(DisplayBrightness {
        policy: DISPLAYPOLICY_BOTH,
        ac_brightness: val,
        dc_brightness: val,
    })
}

/// Set hardware AC/DC panel brightness via `\\.\LCD` (with hidden WMI fallback for non-admin sessions).
pub fn set_lcd_brightness(b: DisplayBrightness) -> bool {
    let path = win32::to_wide(r"\\.\LCD");
    let ioctl_ok = unsafe {
        let h = CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            0,
        );
        if h == 0 || h == INVALID_HANDLE_VALUE {
            false
        } else {
            let mut returned: u32 = 0;
            let ok = DeviceIoControl(
                h,
                IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS,
                (&b as *const DisplayBrightness).cast::<c_void>(),
                size_of::<DisplayBrightness>() as u32,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            );
            let _ = CloseHandle(h);
            ok != 0
        }
    };
    if ioctl_ok {
        return true;
    }

    // Fallback for non-elevated sessions where \\.\LCD requires SYSTEM/Admin privileges
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let level = b.ac_brightness.min(100);
    let cmd = format!(
        "(Get-CimInstance -Namespace root/WMI -ClassName WmiMonitorBrightnessMethods -ErrorAction SilentlyContinue) | Invoke-CimMethod -MethodName WmiSetBrightness -Arguments @{{Timeout=0;Brightness={level}}} | Out-Null"
    );
    std::process::Command::new("powershell")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &cmd])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

// ======================= ZBID_UIACCESS Capture-Excluded Curtain =======================

static LOCAL_ESCAPED: AtomicBool = AtomicBool::new(false);
static CURTAIN_BLACK_BRUSH: AtomicIsize = AtomicIsize::new(0);
static CURTAIN_HWND: AtomicIsize = AtomicIsize::new(0);
static CURTAIN_EDP_AUX_LEN: AtomicU8 = AtomicU8::new(0);

fn query_window_band(hwnd: isize) -> u32 {
    if hwnd == 0 {
        return 0;
    }
    let u32_mod = win32::to_wide("user32.dll");
    unsafe {
        let hmod = GetModuleHandleW(u32_mod.as_ptr());
        if hmod == 0 {
            return 0;
        }
        let p = GetProcAddress(hmod, b"GetWindowBand\0".as_ptr());
        if p.is_null() {
            return 0;
        }
        let f: GetWindowBandFn = std::mem::transmute(p);
        let mut band: u32 = 0;
        if f(hwnd, &mut band) != 0 { band } else { 0 }
    }
}

fn create_curtain_window(vs: win32::VirtualScreen) -> isize {
    let wclass = win32::to_wide(PRIVACY_CLASS);
    let empty = [0u16; 1];
    let hinst = win32::current_module_handle();
    let ex_style = WS_EX_TOPMOST
        | WS_EX_LAYERED
        | WS_EX_TRANSPARENT
        | WS_EX_TOOLWINDOW
        | WS_EX_NOACTIVATE;

    // First try ZBID_UIACCESS (Band 2 — above Taskbar, Notification Toasts, Start Menu, Volume OSD, Admin Popups!)
    let u32_mod = win32::to_wide("user32.dll");
    let banded = unsafe {
        let hmod = GetModuleHandleW(u32_mod.as_ptr());
        let p = if hmod != 0 {
            GetProcAddress(hmod, b"CreateWindowInBand\0".as_ptr())
        } else {
            null()
        };
        if !p.is_null() {
            let f: CreateWindowInBandFn = std::mem::transmute(p);
            f(
                ex_style,
                wclass.as_ptr(),
                empty.as_ptr(),
                WS_POPUP,
                vs.left,
                vs.top,
                vs.width.max(1),
                vs.height.max(1),
                0,
                0,
                hinst,
                null_mut(),
                ZBID_UIACCESS,
            )
        } else {
            0
        }
    };
    if banded != 0 {
        return banded;
    }

    // Fallback for non-UIAccess sessions (standard topmost window; still upgraded if token has UIAccess)
    unsafe {
        CreateWindowExW(
            ex_style,
            wclass.as_ptr(),
            empty.as_ptr(),
            WS_POPUP,
            vs.left,
            vs.top,
            vs.width.max(1),
            vs.height.max(1),
            0,
            0,
            hinst,
            null_mut(),
        )
    }
}

fn ensure_curtain_on_top(hwnd: isize, force: bool) {
    if hwnd == 0 {
        return;
    }
    let vs = win32::virtual_screen();
    unsafe {
        let mut need = force || GetWindow(hwnd, GW_HWNDPREV) != 0;
        if !need {
            let mut rc: win32::RECT = zeroed();
            if GetWindowRect(hwnd, &mut rc) != 0 {
                if rc.left != vs.left
                    || rc.top != vs.top
                    || (rc.right - rc.left) != vs.width.max(1)
                    || (rc.bottom - rc.top) != vs.height.max(1)
                {
                    need = true;
                }
            }
        }
        if need {
            let _ = SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                vs.left,
                vs.top,
                vs.width.max(1),
                vs.height.max(1),
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
        }
    }
}

unsafe extern "system" fn privacy_win_event_proc(
    _hook: isize,
    _event: u32,
    event_hwnd: isize,
    id_object: i32,
    _id_child: i32,
    _id_thread: u32,
    _time: u32,
) {
    // Only react to top-level window objects (OBJID_WINDOW == 0)
    if id_object != 0 {
        return;
    }
    let curtain = CURTAIN_HWND.load(Ordering::Acquire);
    if curtain != 0 && event_hwnd != curtain {
        ensure_curtain_on_top(curtain, false);
    }
}

unsafe extern "system" fn privacy_curtain_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    match msg {
        win32::WM_NCHITTEST => win32::HTTRANSPARENT,
        win32::WM_ERASEBKGND => 1,
        win32::WM_PAINT => unsafe {
            let mut ps: PaintStruct = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            if hdc != 0 {
                let br = CURTAIN_BLACK_BRUSH.load(Ordering::Acquire);
                if br != 0 {
                    let _ = FillRect(hdc, &ps.rc_paint, br);
                }
                let _ = EndPaint(hwnd, &ps);
            }
            0
        },
        WM_DISPLAYCHANGE => {
            ensure_curtain_on_top(hwnd, true);
            0
        }
        win32::WM_TIMER => {
            if wparam == TIMER_TOPMOST {
                ensure_curtain_on_top(hwnd, false);
            } else if wparam == TIMER_EDP_AUX {
                let len = CURTAIN_EDP_AUX_LEN.load(Ordering::Acquire);
                if len > 0 {
                    edp_aux_keep_zero_if_drifted(len);
                }
            }
            0
        }
        WM_HOTKEY => {
            if wparam as i32 == HOTKEY_ID_UNBLANK {
                LOCAL_ESCAPED.store(true, Ordering::Release);
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
            0
        }
        win32::WM_DESTROY => {
            CURTAIN_HWND.store(0, Ordering::Release);
            win32::kill_timer(hwnd, TIMER_TOPMOST);
            win32::kill_timer(hwnd, TIMER_EDP_AUX);
            unsafe {
                let _ = UnregisterHotKey(hwnd, HOTKEY_ID_UNBLANK);
            }
            win32::post_quit(0);
            0
        }
        _ => win32::default_wnd_proc(hwnd, msg, wparam, lparam),
    }
}

/// Summary returned when toggling Laptop Privacy Blank Screen.
#[derive(Debug, Clone)]
pub struct BlankReport {
    pub active: bool,
    pub curtain_ok: bool,
    pub curtain_band: u32,
    pub edp_aux_off: bool,
    pub brightness_dimmed: bool,
    pub prev_brightness: Option<u8>,
}

struct ActiveCurtain {
    tid: Arc<AtomicU32>,
    handle: Option<thread::JoinHandle<()>>,
    curtain_band: u32,
    saved_brightness: Option<DisplayBrightness>,
    saved_edp_aux: Option<SavedEdpAux>,
}

/// Per-session RAII controller managing the Laptop's Privacy Blank Screen.
/// Automatically removes the black curtain and restores original backlight + eDP DPCD on `Drop`.
#[derive(Default)]
pub struct PrivacyController {
    active: Option<ActiveCurtain>,
}

impl PrivacyController {
    pub fn new() -> Self {
        Self { active: None }
    }

    #[cfg(test)]
    pub fn is_active(&self) -> bool {
        self.active.is_some()
    }

    /// Check if the user exited Privacy Blank Screen locally on the Laptop via `Ctrl+Alt+B`.
    /// If so, cleans up state & restores brightness and returns `true`.
    pub fn poll_local_escape(&mut self) -> bool {
        if self.active.is_some() && LOCAL_ESCAPED.swap(false, Ordering::AcqRel) {
            let _ = self.set_enabled(false);
            return true;
        }
        false
    }

    /// Turn Laptop Privacy Blank Screen ON (`true`) or OFF (`false`).
    pub fn set_enabled(&mut self, enable: bool) -> BlankReport {
        if !enable {
            LOCAL_ESCAPED.store(false, Ordering::Release);
            CURTAIN_EDP_AUX_LEN.store(0, Ordering::Release);
            let prev_b = if let Some(mut cur) = self.active.take() {
                let tid = cur.tid.load(Ordering::Acquire);
                if tid != 0 {
                    unsafe {
                        let _ = PostThreadMessageW(tid, win32::WM_QUIT, 0, 0);
                    }
                }
                if let Some(h) = cur.handle.take() {
                    let _ = h.join();
                }
                if let Some(orig_aux) = cur.saved_edp_aux {
                    let _ = edp_aux_restore(orig_aux);
                }
                if let Some(orig) = cur.saved_brightness {
                    let mut restore = orig;
                    restore.policy = DISPLAYPOLICY_BOTH;
                    let _ = set_lcd_brightness(restore);
                    Some(orig.ac_brightness)
                } else {
                    None
                }
            } else {
                None
            };
            clear_restore_state();
            return BlankReport {
                active: false,
                curtain_ok: false,
                curtain_band: 0,
                edp_aux_off: false,
                brightness_dimmed: false,
                prev_brightness: prev_b,
            };
        }

        if let Some(ref cur) = self.active {
            return BlankReport {
                active: true,
                curtain_ok: true,
                curtain_band: cur.curtain_band,
                edp_aux_off: cur.saved_edp_aux.is_some(),
                brightness_dimmed: cur.saved_brightness.is_some(),
                prev_brightness: cur.saved_brightness.map(|b| b.ac_brightness),
            };
        }

        LOCAL_ESCAPED.store(false, Ordering::Release);
        let saved_brightness = query_lcd_brightness();
        let saved_edp_aux = query_edp_aux_backlight();

        // Persist restore state BEFORE dimming so even a forced crash recovers cleanly on restart!
        if saved_brightness.is_some() || saved_edp_aux.is_some() {
            save_restore_state(saved_brightness, saved_edp_aux);
        }

        let tid = Arc::new(AtomicU32::new(0));
        let t_tid = Arc::clone(&tid);
        let (tx, rx) = mpsc::sync_channel::<(bool, u32)>(1);

        let handle = thread::Builder::new()
            .name("privacy-screen".into())
            .spawn(move || {
                t_tid.store(unsafe { win32::GetCurrentThreadId() }, Ordering::Release);
                let _ = win32::sync_thread_to_input_desktop();

                let black_brush = win32::create_solid_brush(win32::rgb(0, 0, 0));
                CURTAIN_BLACK_BRUSH.store(black_brush, Ordering::Release);
                let _ = win32::register_main_window_class(
                    PRIVACY_CLASS,
                    privacy_curtain_wnd_proc,
                    black_brush,
                );

                let vs = win32::virtual_screen();
                let hwnd = create_curtain_window(vs);

                if hwnd == 0 {
                    CURTAIN_BLACK_BRUSH.store(0, Ordering::Release);
                    win32::delete_gdi_object(black_brush);
                    let _ = tx.try_send((false, 0));
                    return;
                }

                // Make 100% opaque solid black FIRST, then exclude from ALL screen capture BEFORE showing!
                let affinity_ok = unsafe {
                    let _ = SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);
                    SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) != 0
                };

                if !affinity_ok {
                    // Never show an un-excluded black window (it would black out Desktop's view too!)
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                    CURTAIN_BLACK_BRUSH.store(0, Ordering::Release);
                    win32::delete_gdi_object(black_brush);
                    let _ = tx.try_send((false, 0));
                    return;
                }

                let band = query_window_band(hwnd);
                CURTAIN_HWND.store(hwnd, Ordering::Release);

                let (hook_sys, hook_show) = unsafe {
                    let _ = SetThreadExecutionState(
                        ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED,
                    );
                    let _ = RegisterHotKey(
                        hwnd,
                        HOTKEY_ID_UNBLANK,
                        MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                        b'B' as u32,
                    );
                    let _ = ShowWindow(hwnd, SW_SHOWNA);
                    ensure_curtain_on_top(hwnd, true);
                    let h1 = SetWinEventHook(
                        EVENT_SYSTEM_FOREGROUND,
                        EVENT_SYSTEM_SWITCHEND,
                        0,
                        privacy_win_event_proc,
                        0,
                        0,
                        WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
                    );
                    let h2 = SetWinEventHook(
                        EVENT_OBJECT_SHOW,
                        EVENT_OBJECT_SHOW,
                        0,
                        privacy_win_event_proc,
                        0,
                        0,
                        WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
                    );
                    (h1, h2)
                };
                win32::set_timer(hwnd, TIMER_TOPMOST, 120);
                win32::set_timer(hwnd, TIMER_EDP_AUX, 450);
                let _ = tx.try_send((true, band));

                let mut msg: win32::MSG = unsafe { zeroed() };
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
                    if hook_sys != 0 {
                        let _ = UnhookWinEvent(hook_sys);
                    }
                    if hook_show != 0 {
                        let _ = UnhookWinEvent(hook_show);
                    }
                    CURTAIN_HWND.store(0, Ordering::Release);
                    let _ = DestroyWindow(hwnd);
                    let _ = SetThreadExecutionState(ES_CONTINUOUS);
                }
                CURTAIN_BLACK_BRUSH.store(0, Ordering::Release);
                win32::delete_gdi_object(black_brush);
            })
            .ok();

        let (curtain_ok, curtain_band) = rx
            .recv_timeout(Duration::from_millis(800))
            .unwrap_or((false, 0));

        // Step 1: Drop Windows backlight to 0% first
        let brightness_dimmed = if saved_brightness.is_some() {
            set_lcd_brightness(DisplayBrightness {
                policy: DISPLAYPOLICY_BOTH,
                ac_brightness: 0,
                dc_brightness: 0,
            })
        } else {
            false
        };

        // Step 2: Override Windows' non-zero 0% floor (e.g. 0x00FF) with TRUE 0x0000 via Intel IGCL eDP AUX!
        let edp_aux_off = if let Some(aux) = saved_edp_aux {
            if brightness_dimmed {
                // Brief settle so OS 0% brightness write lands before we write true 0x0000
                thread::sleep(Duration::from_millis(40));
            }
            if edp_aux_force_zero(aux.byte_len) {
                CURTAIN_EDP_AUX_LEN.store(aux.byte_len, Ordering::Release);
                true
            } else {
                false
            }
        } else {
            false
        };

        if curtain_ok || brightness_dimmed || edp_aux_off {
            self.active = Some(ActiveCurtain {
                tid,
                handle,
                curtain_band,
                saved_brightness: if brightness_dimmed {
                    saved_brightness
                } else {
                    None
                },
                saved_edp_aux: if edp_aux_off { saved_edp_aux } else { None },
            });
            BlankReport {
                active: true,
                curtain_ok,
                curtain_band,
                edp_aux_off,
                brightness_dimmed,
                prev_brightness: saved_brightness.map(|b| b.ac_brightness),
            }
        } else {
            clear_restore_state();
            if let Some(h) = handle {
                let _ = h.join();
            }
            BlankReport {
                active: false,
                curtain_ok: false,
                curtain_band: 0,
                edp_aux_off: false,
                brightness_dimmed: false,
                prev_brightness: None,
            }
        }
    }
}

impl Drop for PrivacyController {
    fn drop(&mut self) {
        let _ = self.set_enabled(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_display_brightness_ioctl_and_igcl_abi_constants() {
        assert_eq!(size_of::<DisplayBrightness>(), 3);
        assert_eq!(IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS, 0x0023_0498);
        assert_eq!(IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS, 0x0023_049C);
        assert_eq!(WDA_EXCLUDEFROMCAPTURE, 0x0000_0011);
        assert_eq!(size_of::<CtlInitArgs>(), 36);
        assert_eq!(size_of::<CtlAuxAccessArgs>(), 176);
    }

    #[test]
    fn test_privacy_curtain_enable_and_clean_teardown() {
        let mut ctrl = PrivacyController::new();
        assert!(!ctrl.is_active());
        let rep = ctrl.set_enabled(true);
        assert!(
            rep.curtain_ok,
            "WDA_EXCLUDEFROMCAPTURE privacy curtain should init on Windows 10/11"
        );
        assert!(rep.active);
        assert!(ctrl.is_active());
        let off = ctrl.set_enabled(false);
        assert!(!off.active);
        assert!(!ctrl.is_active());
    }
}
