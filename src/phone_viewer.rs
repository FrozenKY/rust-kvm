//! Independent Portrait/Landscape Android Phone Control Window (`RustKvmPhoneViewerWindow`).
//! Runs on its own dedicated UI thread + GPU H.264 hardware decode thread (`HwH264Presenter`),
//! completely decoupled from the Laptop Remote Desktop Viewer (`viewer.rs`) so both windows
//! can stay open side-by-side simultaneously.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::hw_dec::HwH264Presenter;
use crate::i18n::{is_zh, tr};
use crate::phone::{
    self, ANDROID_KEY_BACK, ANDROID_KEY_DEL, ANDROID_KEY_ENTER, ANDROID_KEY_HOME,
    ANDROID_KEY_POWER, ANDROID_KEY_RECENTS,
};
use crate::win32;

const PHONE_VIEWER_CLASS: &str = "RustKvmPhoneViewerWindow";
const PHONE_VIDEO_CHILD_CLASS: &str = "RustKvmPhoneVideoSurface";
const PHONE_TOOLTIP_CLASS: &str = "RustKvmPhoneTooltip";
const PHONE_LOCK_OVERLAY_CLASS: &str = "RustKvmPhoneLockOverlay";
const WIFI_ADB_DLG_CLASS: &str = "RustKvmWifiAdbDialog";

const WM_APP_PHONE_VIDEO_READY: u32 = win32::WM_APP + 61;
const WM_APP_PHONE_STATE_CHANGED: u32 = win32::WM_APP + 62;
const WM_APP_PHONE_DEVICE_SWITCHED: u32 = win32::WM_APP + 63;
const WM_APP_PHONE_NOTICE: u32 = win32::WM_APP + 64;

const WM_MOVE: u32 = 0x0003;
const WM_ACTIVATE: u32 = 0x0006;
const WM_CHAR: u32 = 0x0102;
const WM_IME_COMPOSITION: u32 = 0x010F;
const GCS_RESULTSTR: u32 = 0x0800;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MBUTTONUP: u32 = 0x0208;
const WM_CAPTURECHANGED: u32 = 0x0215;

const TIMER_PHONE_STATS: usize = 201;
const TIMER_TOOLTIP_DELAY: usize = 202;
const TIMER_UNLOCK_TIP_HIDE: usize = 203;
const MAX_VIDEO_QUEUE: usize = 8;

const MENU_CMD_SCAN_WIFI: usize = 5101;
const MENU_CMD_CONNECT_WIFI_ADB: usize = 5102;
const MENU_CMD_PAIR_WIFI_ADB: usize = 5103;
const MENU_CMD_DEV_BASE: usize = 5200;
const MENU_CMD_SCAN_CONNECT_BASE: usize = 5400;

static PHONE_HWND: AtomicIsize = AtomicIsize::new(0);
static LAUNCHING: AtomicBool = AtomicBool::new(false);
static VIDEO_POSTED: AtomicBool = AtomicBool::new(false);
static WORKER_RUNNING: AtomicBool = AtomicBool::new(false);
static LAST_VID_W: AtomicU16 = AtomicU16::new(0);
static LAST_VID_H: AtomicU16 = AtomicU16::new(0);
static DECODED_FPS: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PhoneBarBtn {
    Device,
    Quality,
    Back,
    Home,
    Recents,
    Unlock,
    Power,
    Pin,
}

#[derive(Clone, Copy, Debug)]
struct BtnRect {
    btn: PhoneBarBtn,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

impl BtnRect {
    fn contains(&self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }
}

struct BarLayout {
    height: i32,
    buttons: Vec<BtnRect>,
}

impl BarLayout {
    fn compute(client_w: i32, dpi: i32) -> Self {
        let s = |px: i32| ((px * dpi) + 48) / 96;
        let height = s(38);
        let pad_y = s(5);
        let top = pad_y;
        let bottom = height - pad_y;
        let gap = s(4);
        let margin = s(6);

        let mut right_cursor = client_w - margin;
        let mut right_btns = Vec::with_capacity(7);
        let specs = [
            (PhoneBarBtn::Pin, s(28)),
            (PhoneBarBtn::Power, s(28)),
            (PhoneBarBtn::Unlock, s(28)),
            (PhoneBarBtn::Recents, s(28)),
            (PhoneBarBtn::Home, s(28)),
            (PhoneBarBtn::Back, s(28)),
            (PhoneBarBtn::Quality, s(46)),
        ];
        for (btn, w) in specs {
            let r = right_cursor;
            let l = (r - w).max(margin);
            right_btns.push(BtnRect {
                btn,
                left: l,
                top,
                right: r,
                bottom,
            });
            right_cursor = l - gap;
        }
        right_btns.reverse();

        let dev_right = (right_cursor).max(margin + s(70));
        let mut buttons = Vec::with_capacity(8);
        buttons.push(BtnRect {
            btn: PhoneBarBtn::Device,
            left: margin,
            top,
            right: dev_right,
            bottom,
        });
        buttons.extend(right_btns);
        Self { height, buttons }
    }

    fn hit_test(&self, x: i32, y: i32) -> Option<PhoneBarBtn> {
        self.buttons.iter().find(|b| b.contains(x, y)).map(|b| b.btn)
    }

    fn rect_of(&self, btn: PhoneBarBtn) -> Option<BtnRect> {
        self.buttons.iter().find(|b| b.btn == btn).copied()
    }
}

struct PhoneVideoPacket {
    width: u16,
    height: u16,
    keyframe: bool,
    data: Vec<u8>,
}

struct PhoneWorkerState {
    target_hwnd: isize,
    resize_req: Option<(u32, u32)>,
    repaint_req: bool,
    frames: VecDeque<PhoneVideoPacket>,
    awaiting_keyframe: bool,
    last_idr_req: Option<Instant>,
    detach_ack: Option<mpsc::Sender<()>>,
    stop: bool,
}

impl PhoneWorkerState {
    fn new() -> Self {
        Self {
            target_hwnd: 0,
            resize_req: None,
            repaint_req: false,
            frames: VecDeque::with_capacity(MAX_VIDEO_QUEUE + 1),
            awaiting_keyframe: true,
            last_idr_req: None,
            detach_ack: None,
            stop: false,
        }
    }
}

static VIDEO_WORKER: OnceLock<Arc<(Mutex<PhoneWorkerState>, Condvar)>> = OnceLock::new();
static NOTICE_TEXT: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn worker() -> &'static Arc<(Mutex<PhoneWorkerState>, Condvar)> {
    VIDEO_WORKER.get_or_init(|| Arc::new((Mutex::new(PhoneWorkerState::new()), Condvar::new())))
}

fn notice_store() -> &'static Mutex<Option<String>> {
    NOTICE_TEXT.get_or_init(|| Mutex::new(None))
}

#[derive(Default)]
struct PhoneUiLocal {
    video_hwnd: isize,
    tooltip_hwnd: isize,
    tooltip_visible: bool,
    tooltip_btn: Option<PhoneBarBtn>,
    tooltip_text: String,
    lock_overlay_hwnd: isize,
    lock_prompt_active: bool,
    lock_pin_count: usize,
    lock_pin_submitting: bool,
    bg_brush: isize,
    font_ui: isize,
    font_bold: isize,
    hovered_btn: Option<PhoneBarBtn>,
    pressed_btn: Option<PhoneBarBtn>,
    tracking_leave: bool,
    touch_down: bool,
    last_touch_norm: Option<(u16, u16)>,
    pinned: bool,
    high_surrogate: u16,
}

thread_local! {
    static PHONE_UI: RefCell<PhoneUiLocal> = RefCell::new(PhoneUiLocal::default());
}

pub fn current_hwnd() -> isize {
    PHONE_HWND.load(Ordering::Acquire)
}

pub fn open_or_focus() {
    let existing = current_hwnd();
    if existing != 0 {
        win32::bring_to_front(existing);
        phone::set_viewer_open(true);
        phone::request_keyframe();
        return;
    }
    if LAUNCHING.swap(true, Ordering::AcqRel) {
        return;
    }
    let _ = thread::Builder::new()
        .name("phone-viewer-ui".into())
        .spawn(run_phone_viewer_thread);
}

pub fn close_if_open() {
    let hwnd = current_hwnd();
    if hwnd != 0 {
        unsafe {
            let _ = win32::PostMessageW(hwnd, win32::WM_CLOSE, 0, 0);
        }
    }
}

pub fn notify_state_changed() {
    let hwnd = current_hwnd();
    if hwnd != 0 {
        unsafe {
            let _ = win32::PostMessageW(hwnd, WM_APP_PHONE_STATE_CHANGED, 0, 0);
        }
    }
}

pub fn notify_device_switched() {
    LAST_VID_W.store(0, Ordering::Release);
    LAST_VID_H.store(0, Ordering::Release);
    DECODED_FPS.store(0, Ordering::Release);
    VIDEO_POSTED.store(false, Ordering::Release);
    if let Ok(mut n) = notice_store().lock() {
        *n = None;
    }
    if let Ok(mut st) = worker().0.lock() {
        st.frames.clear();
        st.awaiting_keyframe = true;
        st.last_idr_req = None;
    }
    let hwnd = current_hwnd();
    if hwnd != 0 {
        unsafe {
            let _ = win32::PostMessageW(hwnd, WM_APP_PHONE_DEVICE_SWITCHED, 0, 0);
        }
    }
}

pub fn set_notice(msg: String) {
    if let Ok(mut n) = notice_store().lock() {
        *n = if msg.trim().is_empty() { None } else { Some(msg) };
    }
    let hwnd = current_hwnd();
    if hwnd != 0 {
        unsafe {
            let _ = win32::PostMessageW(hwnd, WM_APP_PHONE_NOTICE, 0, 0);
        }
    }
}

pub fn push_h264_frame(width: u16, height: u16, _seq: u32, keyframe: bool, data: &[u8]) {
    if data.is_empty() || width < 64 || height < 64 {
        return;
    }
    let hwnd = current_hwnd();
    if hwnd == 0 {
        return;
    }

    let need_attach = {
        let Ok(mut st) = worker().0.lock() else {
            return;
        };
        if keyframe {
            st.awaiting_keyframe = false;
            st.frames.clear();
        } else if st.awaiting_keyframe {
            let should_req = st
                .last_idr_req
                .map(|t| t.elapsed() >= Duration::from_millis(400))
                .unwrap_or(true);
            if should_req {
                st.last_idr_req = Some(Instant::now());
                drop(st);
                phone::request_keyframe();
            }
            return;
        }
        if st.frames.len() >= MAX_VIDEO_QUEUE {
            // Trim stale non-keyframes to keep phone latency ultra-low
            st.frames.clear();
            st.awaiting_keyframe = true;
            st.last_idr_req = Some(Instant::now());
            drop(st);
            phone::request_keyframe();
            return;
        }
        st.frames.push_back(PhoneVideoPacket {
            width,
            height,
            keyframe,
            data: data.to_vec(),
        });
        let attach = st.target_hwnd == 0;
        worker().1.notify_one();
        attach
    };

    LAST_VID_W.store(width, Ordering::Release);
    LAST_VID_H.store(height, Ordering::Release);

    if need_attach && !VIDEO_POSTED.swap(true, Ordering::AcqRel) {
        unsafe {
            let _ = win32::PostMessageW(hwnd, WM_APP_PHONE_VIDEO_READY, 0, 0);
        }
    }
}

fn run_phone_decode_worker() {
    WORKER_RUNNING.store(true, Ordering::Release);
    let mut hw_dec: Option<HwH264Presenter> = None;
    let mut cur_hwnd: isize = 0;
    let mut cur_w: u32 = 0;
    let mut cur_h: u32 = 0;
    let mut consecutive_zero_out: u32 = 0;
    let mut fps_count: u32 = 0;
    let mut fps_window = Instant::now();

    loop {
        let (target_hwnd, resize_req, repaint_req, pkt, detach_ack, stop) = {
            let Ok(mut st) = worker().0.lock() else {
                break;
            };
            while !st.stop
                && st.detach_ack.is_none()
                && st.resize_req.is_none()
                && !st.repaint_req
                && (st.target_hwnd == 0 || st.frames.is_empty())
            {
                let res = worker().1.wait_timeout(st, Duration::from_millis(200));
                st = match res {
                    Ok((g, _)) => g,
                    Err(_) => return,
                };
            }
            let pkt = if st.target_hwnd != 0 {
                st.frames.pop_front()
            } else {
                None
            };
            (
                st.target_hwnd,
                st.resize_req.take(),
                std::mem::replace(&mut st.repaint_req, false),
                pkt,
                st.detach_ack.take(),
                st.stop,
            )
        };

        if stop {
            drop(hw_dec);
            if let Some(ack) = detach_ack {
                let _ = ack.send(());
            }
            break;
        }
        if target_hwnd == 0 || target_hwnd != cur_hwnd {
            drop(hw_dec.take());
            cur_hwnd = target_hwnd;
            cur_w = 0;
            cur_h = 0;
            consecutive_zero_out = 0;
        }
        if let Some(ack) = detach_ack {
            let _ = ack.send(());
            continue;
        }
        if let Some((rw, rh)) = resize_req
            && let Some(ref mut dec) = hw_dec
        {
            if !dec.resize(rw, rh) {
                drop(hw_dec.take());
                cur_w = 0;
                cur_h = 0;
            }
        }
        if repaint_req
            && let Some(ref mut dec) = hw_dec
        {
            let _ = dec.present_cached();
        }
        if let Some(pkt) = pkt
            && target_hwnd != 0
        {
            let w = pkt.width as u32;
            let h = pkt.height as u32;
            if hw_dec.is_none() || cur_w != w || cur_h != h {
                // CRITICAL: Always drop the old Flip-Model SwapChain BEFORE creating a new one
                // on the same HWND, otherwise DXGI CreateSwapChainForHwnd fails with INVALID_CALL!
                drop(hw_dec.take());
                cur_w = 0;
                cur_h = 0;
                consecutive_zero_out = 0;
                if !pkt.keyframe {
                    if let Ok(mut st) = worker().0.lock() {
                        st.awaiting_keyframe = true;
                        st.last_idr_req = Some(Instant::now());
                    }
                    phone::request_keyframe();
                    continue;
                }
                hw_dec = HwH264Presenter::new(target_hwnd, w, h);
                if let Some(ref mut dec) = hw_dec {
                    cur_w = w;
                    cur_h = h;
                    let rc = win32::get_client_rect(target_hwnd);
                    let cw = (rc.right - rc.left).max(1) as u32;
                    let ch = (rc.bottom - rc.top).max(1) as u32;
                    let _ = dec.resize(cw, ch);
                } else {
                    if let Ok(mut st) = worker().0.lock() {
                        st.awaiting_keyframe = true;
                        st.last_idr_req = Some(Instant::now());
                    }
                    phone::request_keyframe();
                    continue;
                }
            }
            if let Some(ref mut dec) = hw_dec {
                match dec.decode_packet(w, h, pkt.keyframe, &pkt.data, true) {
                    Ok(n) => {
                        if n > 0 {
                            consecutive_zero_out = 0;
                            fps_count = fps_count.saturating_add(n);
                            if fps_window.elapsed() >= Duration::from_secs(1) {
                                DECODED_FPS.store(fps_count, Ordering::Release);
                                fps_count = 0;
                                fps_window = Instant::now();
                            }
                        } else {
                            consecutive_zero_out = consecutive_zero_out.saturating_add(1);
                            if consecutive_zero_out >= 3 {
                                consecutive_zero_out = 0;
                                if let Ok(mut st) = worker().0.lock() {
                                    st.awaiting_keyframe = true;
                                    st.last_idr_req = Some(Instant::now());
                                }
                                phone::request_keyframe();
                            }
                        }
                    }
                    Err(_) => {
                        consecutive_zero_out = 0;
                        if let Ok(mut st) = worker().0.lock() {
                            st.awaiting_keyframe = true;
                            st.last_idr_req = Some(Instant::now());
                        }
                        phone::request_keyframe();
                    }
                }
            }
        }
    }
    WORKER_RUNNING.store(false, Ordering::Release);
}

fn detach_worker_on_ui(clear_queue: bool) {
    let rx = if WORKER_RUNNING.load(Ordering::Acquire) {
        if let Ok(mut st) = worker().0.lock() {
            let (tx, rx) = mpsc::channel::<()>();
            st.target_hwnd = 0;
            st.resize_req = None;
            st.repaint_req = false;
            if clear_queue {
                st.frames.clear();
                st.awaiting_keyframe = true;
                st.last_idr_req = None;
            }
            st.detach_ack = Some(tx);
            worker().1.notify_one();
            Some(rx)
        } else {
            None
        }
    } else {
        if let Ok(mut st) = worker().0.lock() {
            st.target_hwnd = 0;
            if clear_queue {
                st.frames.clear();
                st.awaiting_keyframe = true;
            }
        }
        None
    };
    if let Some(rx) = rx {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if rx.try_recv().is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(8));
        }
    }
}

fn bar_height(hwnd: isize) -> i32 {
    let dpi = win32::window_dpi(hwnd);
    ((38 * dpi as i32) + 48) / 96
}

fn ensure_video_child_on_ui(parent: isize) -> isize {
    let (existing, bg) = PHONE_UI.with(|c| {
        let ui = c.borrow();
        (ui.video_hwnd, ui.bg_brush)
    });
    if existing != 0 {
        return existing;
    }
    let top = bar_height(parent);
    let created = win32::create_video_child_window_at(
        parent,
        PHONE_VIDEO_CHILD_CLASS,
        phone_video_child_wnd_proc,
        bg,
        top,
    )
    .unwrap_or(0);
    if created != 0 {
        PHONE_UI.with(|c| c.borrow_mut().video_hwnd = created);
    }
    created
}

fn destroy_video_child_on_ui(clear_queue: bool) {
    detach_worker_on_ui(clear_queue);
    let old = PHONE_UI.with(|c| std::mem::replace(&mut c.borrow_mut().video_hwnd, 0));
    if old != 0 {
        win32::destroy_window(old);
    }
}

fn attach_video_child_on_ui(parent: isize) {
    let child = ensure_video_child_on_ui(parent);
    if child == 0 {
        return;
    }
    let rc = win32::get_client_rect(parent);
    let top = bar_height(parent);
    let cw = (rc.right - rc.left).max(1);
    let ch = ((rc.bottom - rc.top) - top).max(1);
    win32::set_window_pos_noactivate(
        child,
        win32::RECT {
            left: 0,
            top,
            right: cw,
            bottom: top + ch,
        },
    );
    if let Ok(mut st) = worker().0.lock() {
        st.target_hwnd = child;
        st.resize_req = Some((cw as u32, ch as u32));
        worker().1.notify_one();
    }
}

fn map_client_point_to_phone_norm(
    client_w: i32,
    client_h: i32,
    top_bar: i32,
    vid_w: i32,
    vid_h: i32,
    mx: i32,
    my: i32,
) -> Option<(u16, u16)> {
    let area_h = client_h - top_bar;
    if client_w <= 0 || area_h <= 0 || my < top_bar || vid_w <= 0 || vid_h <= 0 {
        return None;
    }
    let (ox, oy, rw, rh) = win32::fit_rect(client_w, area_h, vid_w, vid_h);
    if rw <= 0 || rh <= 0 {
        return None;
    }
    let rx = mx - ox;
    let ry = (my - top_bar) - oy;
    if rx < 0 || ry < 0 || rx >= rw || ry >= rh {
        return None;
    }
    let nx = ((rx as f64 / rw as f64).clamp(0.0, 1.0) * 65535.0).round() as u16;
    let ny = ((ry as f64 / rh as f64).clamp(0.0, 1.0) * 65535.0).round() as u16;
    Some((nx, ny))
}

fn map_lparam_to_phone_norm(hwnd: isize, lparam: isize) -> Option<(u16, u16)> {
    let mx = (lparam & 0xFFFF) as i16 as i32;
    let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
    let rc = win32::get_client_rect(hwnd);
    let cw = rc.right - rc.left;
    let ch = rc.bottom - rc.top;
    let vw = LAST_VID_W.load(Ordering::Acquire) as i32;
    let vh = LAST_VID_H.load(Ordering::Acquire) as i32;
    map_client_point_to_phone_norm(cw, ch, bar_height(hwnd), vw, vh, mx, my)
}

fn update_window_title(hwnd: isize) {
    let zh = is_zh();
    let fps = DECODED_FPS.load(Ordering::Acquire);
    let title = if let Some(dev) = phone::active_device() {
        let tag = dev.transport.tag(zh);
        if fps > 0 {
            format!("RustKVM Phone — {} [{tag}] · {fps} FPS", dev.name)
        } else {
            format!("RustKVM Phone — {} [{tag}]", dev.name)
        }
    } else if zh {
        "RustKVM 手机远控 — 等待连接".to_string()
    } else {
        "RustKVM Phone Control — Waiting for phone".to_string()
    };
    win32::set_window_text(hwnd, &title);
}

fn paint_toolbar_and_placeholder(hwnd: isize) {
    let rc = win32::get_client_rect(hwnd);
    let cw = (rc.right - rc.left).max(1);
    let ch = (rc.bottom - rc.top).max(1);
    let dpi = win32::window_dpi(hwnd);
    let layout = BarLayout::compute(cw, dpi);
    let (hov, prs, pinned, font_ui, font_bold, has_video) = PHONE_UI.with(|c| {
        let ui = c.borrow();
        (
            ui.hovered_btn,
            ui.pressed_btn,
            ui.pinned,
            ui.font_ui,
            ui.font_bold,
            ui.video_hwnd != 0,
        )
    });
    let zh = is_zh();
    let active_dev = phone::active_device();
    let dev_label = match active_dev {
        Some(ref d) => {
            let icon = match d.transport {
                phone::PhoneTransport::AdbWifiDirect | phone::PhoneTransport::AdbWifi => "📶 ",
                phone::PhoneTransport::AdbUsb => "🔌 ",
                phone::PhoneTransport::AppLan => "📱 ",
                phone::PhoneTransport::AppWan => "🌐 ",
            };
            let short = if d.name.chars().count() > 14 {
                let s: String = d.name.chars().take(14).collect();
                format!("{s}…")
            } else {
                d.name.clone()
            };
            format!("{icon}{short} [{}] ▾", d.transport.tag(zh))
        }
        None => tr("📱 No Phone ▾", "📱 未连手机 ▾").to_string(),
    };
    let q_dim = phone::current_max_dim();
    let q_label = if q_dim == 0 || q_dim >= 2600 {
        "Orig"
    } else if q_dim <= 1350 {
        "720p"
    } else {
        "1080p"
    };
    let notice = notice_store().lock().ok().and_then(|g| g.clone());

    unsafe {
        let mut ps: PAINTSTRUCT = std::mem::zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc == 0 {
            return;
        }

        // 1. Paint top toolbar bar
        let bar_rc = win32::RECT {
            left: 0,
            top: 0,
            right: cw,
            bottom: layout.height,
        };
        let bg_bar = win32::create_solid_brush(win32::rgb(15, 23, 42));
        FillRect(hdc, &bar_rc, bg_bar);
        win32::delete_gdi_object(bg_bar);

        let sep_rc = win32::RECT {
            left: 0,
            top: layout.height - 1,
            right: cw,
            bottom: layout.height,
        };
        let sep_b = win32::create_solid_brush(win32::rgb(30, 41, 59));
        FillRect(hdc, &sep_rc, sep_b);
        win32::delete_gdi_object(sep_b);

        SetBkMode(hdc, 1); // TRANSPARENT
        for br in &layout.buttons {
            let is_hov = hov == Some(br.btn);
            let is_prs = prs == Some(br.btn);
            let is_active = br.btn == PhoneBarBtn::Pin && pinned;
            let fill_col = if is_prs {
                win32::rgb(29, 78, 216)
            } else if is_active {
                win32::rgb(37, 99, 235)
            } else if is_hov {
                win32::rgb(51, 65, 85)
            } else {
                win32::rgb(30, 41, 59)
            };
            let brush = win32::create_solid_brush(fill_col);
            let r = win32::RECT {
                left: br.left,
                top: br.top,
                right: br.right,
                bottom: br.bottom,
            };
            FillRect(hdc, &r, brush);
            win32::delete_gdi_object(brush);

            let label: &str = match br.btn {
                PhoneBarBtn::Device => &dev_label,
                PhoneBarBtn::Quality => q_label,
                PhoneBarBtn::Back => "◀",
                PhoneBarBtn::Home => "●",
                PhoneBarBtn::Recents => "▢",
                PhoneBarBtn::Unlock => "🔓",
                PhoneBarBtn::Power => "☀",
                PhoneBarBtn::Pin => "📌",
            };
            let font = if br.btn == PhoneBarBtn::Device {
                font_bold
            } else {
                font_ui
            };
            let old_f = SelectObject(hdc, font);
            SetTextColor(hdc, win32::rgb(241, 245, 249));
            let wtxt = win32::to_wide(label);
            let mut trc = r;
            let align = if br.btn == PhoneBarBtn::Device {
                trc.left += 6;
                trc.right -= 4;
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX
            } else {
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX
            };
            DrawTextW(hdc, wtxt.as_ptr(), -1, &mut trc, align);
            SelectObject(hdc, old_f);
        }

        // 2. If no video surface attached yet, draw clean dark placeholder / guide
        if !has_video {
            let body_rc = win32::RECT {
                left: 0,
                top: layout.height,
                right: cw,
                bottom: ch,
            };
            let black_b = win32::create_solid_brush(win32::rgb(9, 13, 22));
            FillRect(hdc, &body_rc, black_b);
            win32::delete_gdi_object(black_b);

            let msg = if let Some(ref dev) = active_dev {
                if zh {
                    format!(
                        "正在连接手机：{} [{}]\n\n请稍候，画面建立后即可用鼠标点击/滑动、右键返回、滚轮滚动及键盘直接输入。",
                        dev.name,
                        dev.transport.tag(true)
                    )
                } else {
                    format!(
                        "Connecting to {} [{}]\n\nClick & drag to touch/swipe, right-click for Back, middle-click for Home, scroll & type directly.",
                        dev.name,
                        dev.transport.tag(false)
                    )
                }
            } else if zh {
                "尚未连接 Wi-Fi 手机\n\n免装手机 App · 免开无障碍辅助：\n1. 手机开启「开发者选项 → 无线调试」（与电脑同一 Wi-Fi）\n2. 在主界面「手机无线控」或点左上角菜单「扫描可用 Wi-Fi 手机」\n3. 点击扫描到的手机即可直接通过 Wi-Fi 投屏与操控输出".to_string()
            } else {
                "No Wi-Fi Phone Connected\n\nNo Phone App · No Accessibility Needed:\n1. Enable 'Wireless Debugging' on phone (same Wi-Fi)\n2. Click 'Scan Wi-Fi Phones' in main console or top-left menu\n3. Pick your phone to mirror & control directly over Wi-Fi".to_string()
            };

            let old_f = SelectObject(hdc, font_ui);
            SetTextColor(hdc, win32::rgb(148, 163, 184));
            let mut trc = win32::RECT {
                left: 24,
                top: layout.height + (ch - layout.height) / 3,
                right: cw - 24,
                bottom: ch - 24,
            };
            let wmsg = win32::to_wide(&msg);
            DrawTextW(hdc, wmsg.as_ptr(), -1, &mut trc, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX);
            SelectObject(hdc, old_f);
        }

        // 3. Optional permission notice banner when ADB input needs Xiaomi Security setting
        if let Some(ref raw_notice) = notice
            && !has_video
        {
            let banner = win32::RECT {
                left: 12,
                top: layout.height + 10,
                right: cw - 12,
                bottom: layout.height + 54,
            };
            let bb = win32::create_solid_brush(win32::rgb(120, 53, 15));
            FillRect(hdc, &banner, bb);
            win32::delete_gdi_object(bb);
            let old_f = SelectObject(hdc, font_ui);
            SetTextColor(hdc, win32::rgb(254, 243, 199));
            let mut trc = banner;
            trc.left += 8;
            trc.right -= 8;
            let wtxt = win32::to_wide(raw_notice);
            DrawTextW(
                hdc,
                wtxt.as_ptr(),
                -1,
                &mut trc,
                DT_LEFT | DT_VCENTER | DT_WORDBREAK | DT_NOPREFIX,
            );
            SelectObject(hdc, old_f);
        }

        EndPaint(hwnd, &ps);
    }
}

fn phone_btn_tooltip(btn: PhoneBarBtn, pinned: bool, q_dim: u16, zh: bool) -> &'static str {
    match (btn, zh) {
        (PhoneBarBtn::Device, false) => "Switch Phone / Connect Wi-Fi ADB",
        (PhoneBarBtn::Device, true) => "切换手机设备 / 连接局域网无线 ADB",
        (PhoneBarBtn::Quality, false) => {
            if q_dim == 0 || q_dim >= 2600 {
                "Resolution: Native (Orig) — Click to switch"
            } else if q_dim <= 1350 {
                "Resolution: 720p — Click to switch"
            } else {
                "Resolution: 1080p — Click to switch"
            }
        }
        (PhoneBarBtn::Quality, true) => {
            if q_dim == 0 || q_dim >= 2600 {
                "清晰度：原生原画 — 点击切换"
            } else if q_dim <= 1350 {
                "清晰度：720p — 点击切换"
            } else {
                "清晰度：1080p — 点击切换"
            }
        }
        (PhoneBarBtn::Back, false) => "Back (Right-Click Screen)",
        (PhoneBarBtn::Back, true) => "返回上一级（也可在画面右键）",
        (PhoneBarBtn::Home, false) => "Home Screen (Middle-Click)",
        (PhoneBarBtn::Home, true) => "回到手机桌面（也可中键点击）",
        (PhoneBarBtn::Recents, false) => "Recent Apps",
        (PhoneBarBtn::Recents, true) => "最近任务切换",
        (PhoneBarBtn::Unlock, false) => "Wake & Swipe Up to Unlock (Type PIN on PC Keyboard)",
        (PhoneBarBtn::Unlock, true) => "唤醒并上滑解锁（可直接用电脑键盘输入锁屏密码）",
        (PhoneBarBtn::Power, false) => "Power Button (Lock / Toggle Screen)",
        (PhoneBarBtn::Power, true) => "电源键（息屏锁屏 / 亮屏切换）",
        (PhoneBarBtn::Pin, false) => {
            if pinned {
                "Pinned on Top — Click to unpin"
            } else {
                "Pin Window Always on Top"
            }
        }
        (PhoneBarBtn::Pin, true) => {
            if pinned {
                "已窗口置顶 — 点击取消置顶"
            } else {
                "窗口置顶（始终保持在最前）"
            }
        }
    }
}

unsafe extern "system" fn phone_tooltip_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    match msg {
        win32::WM_NCHITTEST => win32::HTTRANSPARENT,
        win32::WM_ERASEBKGND => 1,
        win32::WM_PAINT => {
            let (text, font) = PHONE_UI.with(|c| {
                let ui = c.borrow();
                (ui.tooltip_text.clone(), ui.font_ui)
            });
            let rc = win32::get_client_rect(hwnd);
            unsafe {
                let mut ps: PAINTSTRUCT = std::mem::zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                if hdc != 0 {
                    // Crisp dark border + deep slate card fill matching toolbar aesthetic
                    let border_b = win32::create_solid_brush(win32::rgb(59, 130, 246));
                    FillRect(hdc, &rc, border_b);
                    win32::delete_gdi_object(border_b);

                    let inner = win32::RECT {
                        left: rc.left + 1,
                        top: rc.top + 1,
                        right: (rc.right - 1).max(rc.left + 1),
                        bottom: (rc.bottom - 1).max(rc.top + 1),
                    };
                    let fill_b = win32::create_solid_brush(win32::rgb(15, 23, 42));
                    FillRect(hdc, &inner, fill_b);
                    win32::delete_gdi_object(fill_b);

                    SetBkMode(hdc, 1);
                    SetTextColor(hdc, win32::rgb(248, 250, 252));
                    let old_f = SelectObject(hdc, font);
                    let wtxt = win32::to_wide(&text);
                    let mut trc = inner;
                    DrawTextW(
                        hdc,
                        wtxt.as_ptr(),
                        -1,
                        &mut trc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                    );
                    SelectObject(hdc, old_f);
                    EndPaint(hwnd, &ps);
                }
            }
            0
        }
        _ => win32::default_wnd_proc(hwnd, msg, wparam, lparam),
    }
}

fn ensure_tooltip_window_on_ui(owner: isize) -> isize {
    let existing = PHONE_UI.with(|c| c.borrow().tooltip_hwnd);
    if existing != 0 {
        return existing;
    }
    let bg = PHONE_UI.with(|c| c.borrow().bg_brush);
    let _ = win32::register_main_window_class(PHONE_TOOLTIP_CLASS, phone_tooltip_wnd_proc, bg);
    let wclass = win32::to_wide(PHONE_TOOLTIP_CLASS);
    let empty = [0u16; 1];
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT,
            wclass.as_ptr(),
            empty.as_ptr(),
            WS_POPUP,
            0,
            0,
            10,
            10,
            owner,
            0,
            0,
            null_mut(),
        )
    };
    if hwnd != 0 {
        PHONE_UI.with(|c| c.borrow_mut().tooltip_hwnd = hwnd);
    }
    hwnd
}

fn show_tooltip_for_btn(owner: isize, btn: PhoneBarBtn) {
    let pinned = PHONE_UI.with(|c| c.borrow().pinned);
    let text = phone_btn_tooltip(btn, pinned, phone::current_max_dim(), is_zh());
    show_tooltip_text_for_btn(owner, btn, text);
}

fn show_tooltip_text_for_btn(owner: isize, btn: PhoneBarBtn, text: &str) {
    let tip_hwnd = ensure_tooltip_window_on_ui(owner);
    if tip_hwnd == 0 {
        return;
    }
    let rc = win32::get_client_rect(owner);
    let dpi = win32::window_dpi(owner);
    let layout = BarLayout::compute((rc.right - rc.left).max(1), dpi);
    let Some(br) = layout.rect_of(btn) else {
        return;
    };
    let font = PHONE_UI.with(|c| c.borrow().font_ui);

    let (tip_w, tip_h) = unsafe {
        let hdc = GetDC(tip_hwnd);
        let mut calc = win32::RECT::default();
        if hdc != 0 {
            let old = SelectObject(hdc, font);
            let wtxt = win32::to_wide(text);
            DrawTextW(
                hdc,
                wtxt.as_ptr(),
                -1,
                &mut calc,
                DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX,
            );
            SelectObject(hdc, old);
            ReleaseDC(tip_hwnd, hdc);
        }
        let s = |px: i32| ((px * dpi) + 48) / 96;
        (
            (calc.right - calc.left).max(s(40)) + s(18),
            (calc.bottom - calc.top).max(s(16)) + s(10),
        )
    };

    let mut anchor = win32::POINT {
        x: (br.left + br.right) / 2,
        y: br.bottom + ((5 * dpi) + 48) / 96,
    };
    let mut win_left_pt = win32::POINT { x: 4, y: 0 };
    let mut win_right_pt = win32::POINT {
        x: (rc.right - rc.left) - 4,
        y: 0,
    };
    unsafe {
        let _ = ClientToScreen(owner, &mut anchor);
        let _ = ClientToScreen(owner, &mut win_left_pt);
        let _ = ClientToScreen(owner, &mut win_right_pt);
    }

    let mut left = anchor.x - tip_w / 2;
    if left + tip_w > win_right_pt.x {
        left = win_right_pt.x - tip_w;
    }
    if left < win_left_pt.x {
        left = win_left_pt.x;
    }

    PHONE_UI.with(|c| {
        let mut ui = c.borrow_mut();
        ui.tooltip_text = text.to_string();
        ui.tooltip_btn = Some(btn);
        ui.tooltip_visible = true;
    });

    unsafe {
        let _ = SetWindowPos(
            tip_hwnd,
            HWND_TOPMOST,
            left,
            anchor.y,
            tip_w,
            tip_h,
            SWP_NOACTIVATE | SWP_SHOWWINDOW,
        );
    }
    win32::invalidate_window_no_erase(tip_hwnd);
}

fn hide_tooltip(owner: isize) {
    win32::kill_timer(owner, TIMER_TOOLTIP_DELAY);
    win32::kill_timer(owner, TIMER_UNLOCK_TIP_HIDE);
    let tip_hwnd = PHONE_UI.with(|c| {
        let mut ui = c.borrow_mut();
        ui.tooltip_visible = false;
        ui.tooltip_btn = None;
        ui.tooltip_hwnd
    });
    if tip_hwnd != 0 {
        win32::show_window(tip_hwnd, 0);
    }
}

fn sync_tooltip_on_hover(owner: isize, next_hov: Option<PhoneBarBtn>) {
    match next_hov {
        None => hide_tooltip(owner),
        Some(btn) => {
            let (visible, cur_btn) = PHONE_UI.with(|c| {
                let ui = c.borrow();
                (ui.tooltip_visible, ui.tooltip_btn)
            });
            if visible {
                if cur_btn != Some(btn) {
                    win32::kill_timer(owner, TIMER_TOOLTIP_DELAY);
                    show_tooltip_for_btn(owner, btn);
                }
            } else {
                win32::set_timer(owner, TIMER_TOOLTIP_DELAY, 160);
            }
        }
    }
}

unsafe extern "system" fn phone_lock_overlay_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    match msg {
        win32::WM_NCHITTEST => win32::HTTRANSPARENT,
        win32::WM_ERASEBKGND => 1,
        win32::WM_PAINT => {
            let (font_ui, font_bold, pin_count, submitting) = PHONE_UI.with(|c| {
                let ui = c.borrow();
                (
                    ui.font_ui,
                    ui.font_bold,
                    ui.lock_pin_count,
                    ui.lock_pin_submitting,
                )
            });
            let rc = win32::get_client_rect(hwnd);
            let dpi = win32::window_dpi(hwnd);
            let s = |px: i32| ((px * dpi) + 48) / 96;
            let zh = is_zh();
            unsafe {
                let mut ps: PAINTSTRUCT = std::mem::zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                if hdc != 0 {
                    // Crisp sky-blue accent border + deep slate card
                    let border_b = win32::create_solid_brush(win32::rgb(56, 189, 248));
                    FillRect(hdc, &rc, border_b);
                    win32::delete_gdi_object(border_b);

                    let pad = s(2).max(1);
                    let inner = win32::RECT {
                        left: rc.left + pad,
                        top: rc.top + pad,
                        right: (rc.right - pad).max(rc.left + pad),
                        bottom: (rc.bottom - pad).max(rc.top + pad),
                    };
                    let fill_b = win32::create_solid_brush(win32::rgb(15, 23, 42));
                    FillRect(hdc, &inner, fill_b);
                    win32::delete_gdi_object(fill_b);

                    SetBkMode(hdc, 1);

                    let pad_x = s(14);
                    let mut y = inner.top + s(14);
                    let title = if zh {
                        "🔒 请输入手机锁屏密码"
                    } else {
                        "🔒 Enter Phone Lock Password"
                    };
                    let sub = if zh {
                        "请直接用电脑键盘输入锁屏 PIN / 密码并按回车"
                    } else {
                        "Type lock PIN / password on PC keyboard & press Enter"
                    };
                    let hint = if zh {
                        "（系统防截屏呈黑屏属正常，盲打输入有效）"
                    } else {
                        "(Black screen is normal due to Android FLAG_SECURE)"
                    };
                    let status_owned: String = if submitting {
                        if zh {
                            "正在验证解锁...".to_string()
                        } else {
                            "Unlocking...".to_string()
                        }
                    } else if pin_count > 0 {
                        let dots = "● ".repeat(pin_count.min(16));
                        if pin_count > 16 {
                            format!("{dots}({pin_count})")
                        } else {
                            dots.trim_end().to_string()
                        }
                    } else if zh {
                        "等待键盘输入...（按 Esc 返回）".to_string()
                    } else {
                        "Ready for keyboard input... (Esc to cancel)".to_string()
                    };

                    // Line 1: Title
                    let old_f = SelectObject(hdc, font_bold);
                    SetTextColor(hdc, win32::rgb(248, 250, 252));
                    let mut r1 = win32::RECT {
                        left: inner.left + pad_x,
                        top: y,
                        right: inner.right - pad_x,
                        bottom: y + s(24),
                    };
                    let w1 = win32::to_wide(title);
                    DrawTextW(
                        hdc,
                        w1.as_ptr(),
                        -1,
                        &mut r1,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                    );
                    y += s(28);

                    // Line 2: Instruction
                    SelectObject(hdc, font_ui);
                    SetTextColor(hdc, win32::rgb(226, 232, 240));
                    let mut r2 = win32::RECT {
                        left: inner.left + pad_x,
                        top: y,
                        right: inner.right - pad_x,
                        bottom: y + s(24),
                    };
                    let w2 = win32::to_wide(sub);
                    DrawTextW(
                        hdc,
                        w2.as_ptr(),
                        -1,
                        &mut r2,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
                    );
                    y += s(24);

                    // Line 3: FLAG_SECURE explanation
                    SetTextColor(hdc, win32::rgb(148, 163, 184));
                    let mut r3 = win32::RECT {
                        left: inner.left + pad_x,
                        top: y,
                        right: inner.right - pad_x,
                        bottom: y + s(22),
                    };
                    let w3 = win32::to_wide(hint);
                    DrawTextW(
                        hdc,
                        w3.as_ptr(),
                        -1,
                        &mut r3,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
                    );
                    y += s(28);

                    // Line 4: Masked PIN dots / input status pill
                    let pill = win32::RECT {
                        left: inner.left + s(22),
                        top: y,
                        right: inner.right - s(22),
                        bottom: (inner.bottom - s(12)).max(y + s(26)),
                    };
                    let pill_b = win32::create_solid_brush(win32::rgb(30, 41, 59));
                    FillRect(hdc, &pill, pill_b);
                    win32::delete_gdi_object(pill_b);

                    SelectObject(hdc, font_bold);
                    SetTextColor(hdc, win32::rgb(56, 189, 248));
                    let mut r4 = pill;
                    let w4 = win32::to_wide(&status_owned);
                    DrawTextW(
                        hdc,
                        w4.as_ptr(),
                        -1,
                        &mut r4,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                    );

                    SelectObject(hdc, old_f);
                    EndPaint(hwnd, &ps);
                }
            }
            0
        }
        _ => win32::default_wnd_proc(hwnd, msg, wparam, lparam),
    }
}

fn ensure_lock_overlay_window_on_ui(owner: isize) -> isize {
    let existing = PHONE_UI.with(|c| c.borrow().lock_overlay_hwnd);
    if existing != 0 {
        return existing;
    }
    let bg = PHONE_UI.with(|c| c.borrow().bg_brush);
    let _ = win32::register_main_window_class(
        PHONE_LOCK_OVERLAY_CLASS,
        phone_lock_overlay_wnd_proc,
        bg,
    );
    let wclass = win32::to_wide(PHONE_LOCK_OVERLAY_CLASS);
    let empty = [0u16; 1];
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT,
            wclass.as_ptr(),
            empty.as_ptr(),
            WS_POPUP,
            0,
            0,
            10,
            10,
            owner,
            0,
            0,
            null_mut(),
        )
    };
    if hwnd != 0 {
        PHONE_UI.with(|c| c.borrow_mut().lock_overlay_hwnd = hwnd);
    }
    hwnd
}

fn position_and_show_lock_overlay(owner: isize) {
    let ov_hwnd = ensure_lock_overlay_window_on_ui(owner);
    if ov_hwnd == 0 {
        return;
    }
    let rc = win32::get_client_rect(owner);
    let cw = rc.right - rc.left;
    let ch = rc.bottom - rc.top;
    let top_bar = bar_height(owner);
    let vid_h = ch - top_bar;
    if cw < 120 || vid_h < 100 {
        win32::show_window(ov_hwnd, 0);
        return;
    }
    let dpi = win32::window_dpi(owner);
    let s = |px: i32| ((px * dpi) + 48) / 96;
    let card_w = (cw - s(28)).min(s(350)).max(s(220).min(cw - s(12)));
    let card_h = s(134);
    let mut pt = win32::POINT {
        x: (cw - card_w) / 2,
        y: top_bar + ((vid_h - card_h) / 2).max(s(12)),
    };
    unsafe {
        let _ = ClientToScreen(owner, &mut pt);
        let _ = SetWindowPos(
            ov_hwnd,
            HWND_TOPMOST,
            pt.x,
            pt.y,
            card_w,
            card_h,
            SWP_NOACTIVATE | SWP_SHOWWINDOW,
        );
    }
    win32::invalidate_window_no_erase(ov_hwnd);
}

fn show_lock_overlay(owner: isize) {
    PHONE_UI.with(|c| {
        let mut ui = c.borrow_mut();
        ui.lock_prompt_active = true;
        ui.lock_pin_count = 0;
        ui.lock_pin_submitting = false;
    });
    position_and_show_lock_overlay(owner);
}

fn hide_lock_overlay(clear_active: bool) {
    let ov = PHONE_UI.with(|c| {
        let mut ui = c.borrow_mut();
        if clear_active {
            ui.lock_prompt_active = false;
            ui.lock_pin_count = 0;
            ui.lock_pin_submitting = false;
        }
        ui.lock_overlay_hwnd
    });
    if ov != 0 {
        win32::show_window(ov, 0);
    }
}

fn repaint_lock_overlay_if_active() {
    let ov = PHONE_UI.with(|c| {
        let ui = c.borrow();
        if ui.lock_prompt_active {
            ui.lock_overlay_hwnd
        } else {
            0
        }
    });
    if ov != 0 {
        win32::invalidate_window_no_erase(ov);
    }
}

fn show_device_menu(hwnd: isize, br: BtnRect) {
    let devices = phone::list_devices();
    let scanned = phone::get_wifi_scan_snapshot();
    let discovered: Vec<phone::ScannedWifiPhone> = scanned
        .phones
        .into_iter()
        .filter(|p| !p.connected && p.kind != phone::WifiPhoneKind::DiscoveredMdnsPairing)
        .collect();
    let zh = is_zh();
    let mut owned_labels: Vec<(usize, String)> = Vec::new();
    for (i, d) in devices.iter().enumerate() {
        let prefix = if d.active { "✓ " } else { "   " };
        let icon = match d.transport {
            phone::PhoneTransport::AdbWifiDirect | phone::PhoneTransport::AdbWifi => "📶",
            phone::PhoneTransport::AdbUsb => "🔌",
            phone::PhoneTransport::AppLan => "📱",
            phone::PhoneTransport::AppWan => "🌐",
        };
        owned_labels.push((
            MENU_CMD_DEV_BASE + i,
            format!("{prefix}{icon} {}  [{}]", d.name, d.transport.tag(zh)),
        ));
    }
    let mut disc_labels: Vec<(usize, String)> = Vec::new();
    for (i, p) in discovered.iter().enumerate() {
        let tag = match (p.kind, zh) {
            (phone::WifiPhoneKind::DiscoveredMdnsConnect, true) => "无线调试可连",
            (phone::WifiPhoneKind::DiscoveredMdnsConnect, false) => "Wireless Debug",
            (phone::WifiPhoneKind::DiscoveredTcp5555, true) => "Wi-Fi 5555",
            (phone::WifiPhoneKind::DiscoveredTcp5555, false) => "Wi-Fi 5555",
            (_, true) => "历史 Wi-Fi 在线",
            (_, false) => "Saved Wi-Fi",
        };
        disc_labels.push((
            MENU_CMD_SCAN_CONNECT_BASE + i,
            format!("📡 {} ({})  [{tag}]", p.name, p.endpoint),
        ));
    }

    let mut items: Vec<(usize, Option<&str>)> = Vec::new();
    for (id, lbl) in &owned_labels {
        items.push((*id, Some(lbl.as_str())));
    }
    if !disc_labels.is_empty() {
        if !items.is_empty() {
            items.push((0, None));
        }
        for (id, lbl) in &disc_labels {
            items.push((*id, Some(lbl.as_str())));
        }
    }
    if !items.is_empty() {
        items.push((0, None));
    }
    items.push((
        MENU_CMD_SCAN_WIFI,
        Some(tr("🔍 Scan Available Wi-Fi Phones", "🔍 扫描可用 Wi-Fi 手机")),
    ));
    items.push((
        MENU_CMD_CONNECT_WIFI_ADB,
        Some(tr(
            "📡 Connect Wi-Fi Phone (IP / IP:Port)...",
            "📡 手动连接 Wi-Fi 手机 (IP / IP:端口)...",
        )),
    ));
    items.push((
        MENU_CMD_PAIR_WIFI_ADB,
        Some(tr(
            "🔑 Pair Wireless Debugging (6-digit Code)...",
            "🔑 无线调试首次配对 (6位配对码)...",
        )),
    ));

    let mut pt = win32::POINT {
        x: br.left,
        y: br.bottom,
    };
    unsafe {
        let _ = ClientToScreen(hwnd, &mut pt);
    }
    let cmd = win32::show_popup_menu_at(hwnd, pt.x, pt.y, &items);
    if cmd == MENU_CMD_SCAN_WIFI {
        set_notice(tr("Scanning LAN Wi-Fi phones...", "正在扫描局域网可用 Wi-Fi 手机…").to_string());
        thread::spawn(|| {
            let snap = phone::scan_wifi_phones_blocking();
            if current_hwnd() == 0 {
                return;
            }
            phone::refresh_active_if_viewer_open();
            let n = snap.phones.len();
            if n == 0 {
                set_notice(
                    tr(
                        "No Wi-Fi phones found yet — enable Wireless Debugging on phone",
                        "暂未扫到可用 Wi-Fi 手机，请确认手机已开启「无线调试」且在同一 Wi-Fi",
                    )
                    .to_string(),
                );
            } else {
                set_notice(String::new());
            }
        });
    } else if cmd == MENU_CMD_CONNECT_WIFI_ADB {
        if let Some(ep) = prompt_wifi_adb_address(hwnd) {
            set_notice(tr("Connecting Wi-Fi phone...", "正在无线连接手机…").to_string());
            thread::spawn(move || match phone::connect_wifi_adb(&ep) {
                Ok(_) => set_notice(String::new()),
                Err(e) => set_notice(e),
            });
        }
    } else if cmd == MENU_CMD_PAIR_WIFI_ADB {
        if let Some((ep, code)) = prompt_wifi_adb_pair(hwnd) {
            set_notice(tr("Pairing wireless phone...", "正在无线配对手机…").to_string());
            thread::spawn(move || match phone::pair_wifi_adb(&ep, &code) {
                Ok(msg) => set_notice(msg),
                Err(e) => set_notice(e),
            });
        }
    } else if cmd >= MENU_CMD_SCAN_CONNECT_BASE {
        let idx = cmd - MENU_CMD_SCAN_CONNECT_BASE;
        if let Some(p) = discovered.get(idx) {
            let ep = p.endpoint.clone();
            set_notice(format!(
                "{} {ep}...",
                tr("Connecting", "正在 Wi-Fi 连接")
            ));
            thread::spawn(move || match phone::connect_wifi_adb(&ep) {
                Ok(_) => set_notice(String::new()),
                Err(e) => set_notice(e),
            });
        }
    } else if cmd >= MENU_CMD_DEV_BASE {
        let idx = cmd - MENU_CMD_DEV_BASE;
        if let Some(dev) = devices.get(idx) {
            let _ = phone::select_device(&dev.id);
        }
    }
}

fn execute_bar_action(hwnd: isize, btn: PhoneBarBtn, layout: &BarLayout) {
    match btn {
        PhoneBarBtn::Device => {
            if let Some(br) = layout.rect_of(PhoneBarBtn::Device) {
                show_device_menu(hwnd, br);
            }
        }
        PhoneBarBtn::Quality => {
            let cur = phone::current_max_dim();
            let next = if cur == 0 || cur >= 2600 {
                1280
            } else if cur <= 1350 {
                1920
            } else {
                0
            };
            if let Ok(mut st) = worker().0.lock() {
                st.frames.clear();
                st.awaiting_keyframe = true;
                st.last_idr_req = Some(Instant::now());
            }
            DECODED_FPS.store(0, Ordering::Release);
            phone::set_max_dim(next);
            win32::invalidate_window_no_erase(hwnd);
        }
        PhoneBarBtn::Back => phone::send_nav_key(ANDROID_KEY_BACK),
        PhoneBarBtn::Home => phone::send_nav_key(ANDROID_KEY_HOME),
        PhoneBarBtn::Recents => phone::send_nav_key(ANDROID_KEY_RECENTS),
        PhoneBarBtn::Unlock => {
            phone::request_unlock_prompt();
            win32::focus_window(hwnd);
        }
        PhoneBarBtn::Power => phone::send_nav_key(ANDROID_KEY_POWER),
        PhoneBarBtn::Pin => {
            let next = PHONE_UI.with(|c| {
                let mut ui = c.borrow_mut();
                ui.pinned = !ui.pinned;
                ui.pinned
            });
            let wrc = win32::get_window_rect(hwnd);
            win32::set_window_pos_rect(hwnd, wrc, next);
            win32::invalidate_window_no_erase(hwnd);
        }
    }
}

static MODAL_DLG_OPEN: AtomicBool = AtomicBool::new(false);

struct ModalOwnerGuard(isize);
impl Drop for ModalOwnerGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            win32::enable_window(self.0, true);
            win32::bring_to_front(self.0);
        }
        MODAL_DLG_OPEN.store(false, Ordering::Release);
    }
}

fn prompt_wifi_adb_address(owner: isize) -> Option<String> {
    if MODAL_DLG_OPEN.swap(true, Ordering::AcqRel) {
        return None;
    }
    if owner != 0 {
        win32::enable_window(owner, false);
    }
    let _owner_guard = ModalOwnerGuard(owner);

    struct DlgState {
        edit_hwnd: isize,
        ok: bool,
        done: bool,
        result: String,
    }
    thread_local! {
        static DLG: RefCell<Option<DlgState>> = const { RefCell::new(None) };
    }

    unsafe extern "system" fn dlg_proc(
        hwnd: isize,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        match msg {
            win32::WM_COMMAND => {
                let id = (wparam & 0xFFFF) as u16;
                if id == 1 {
                    let txt = DLG.with(|c| {
                        c.borrow()
                            .as_ref()
                            .map(|s| win32::get_window_text(s.edit_hwnd))
                            .unwrap_or_default()
                    });
                    DLG.with(|c| {
                        if let Some(ref mut s) = *c.borrow_mut() {
                            s.ok = true;
                            s.result = txt.trim().to_string();
                        }
                    });
                    win32::destroy_window(hwnd);
                    return 0;
                } else if id == 2 {
                    win32::destroy_window(hwnd);
                    return 0;
                }
                0
            }
            win32::WM_CLOSE => {
                win32::destroy_window(hwnd);
                0
            }
            win32::WM_DESTROY => {
                DLG.with(|c| {
                    if let Some(ref mut s) = *c.borrow_mut() {
                        s.done = true;
                    }
                });
                0
            }
            _ => win32::default_wnd_proc(hwnd, msg, wparam, lparam),
        }
    }

    let bg = win32::create_solid_brush(win32::rgb(245, 247, 250));
    let _ = win32::register_main_window_class(WIFI_ADB_DLG_CLASS, dlg_proc, bg);
    let title = tr("Connect Wi-Fi ADB", "连接局域网无线 ADB");
    let Some(hwnd) = win32::create_resizable_window(WIFI_ADB_DLG_CLASS, title, 340, 128) else {
        win32::delete_gdi_object(bg);
        return None;
    };
    let font = win32::create_font("Segoe UI", 16, 400);
    let _lbl = win32::create_control(
        hwnd,
        "STATIC",
        tr(
            "Enter Phone IP or IP:Port (from Wireless Debugging):",
            "输入手机 IP 或无线调试 IP:端口（如 192.168.1.100）：",
        ),
        win32::SS_LEFT,
        0,
        14,
        14,
        312,
        22,
        0,
        font,
    );
    let edit = win32::create_control(
        hwnd,
        "EDIT",
        "",
        win32::ES_AUTOHSCROLL | win32::WS_TABSTOP,
        win32::WS_EX_CLIENTEDGE,
        14,
        42,
        312,
        26,
        10,
        font,
    );
    let _btn_ok = win32::create_control(
        hwnd,
        "BUTTON",
        tr("Connect", "连接"),
        win32::BS_DEFPUSHBUTTON | win32::WS_TABSTOP,
        0,
        164,
        82,
        76,
        30,
        1,
        font,
    );
    let _btn_cancel = win32::create_control(
        hwnd,
        "BUTTON",
        tr("Cancel", "取消"),
        win32::BS_PUSHBUTTON | win32::WS_TABSTOP,
        0,
        250,
        82,
        76,
        30,
        2,
        font,
    );

    DLG.with(|c| {
        *c.borrow_mut() = Some(DlgState {
            edit_hwnd: edit,
            ok: false,
            done: false,
            result: String::new(),
        });
    });

    win32::show_window(hwnd, win32::SW_SHOW);
    win32::bring_to_front(hwnd);
    win32::focus_window(edit);

    let mut msg: win32::MSG = unsafe { std::mem::zeroed() };
    while !DLG.with(|c| c.borrow().as_ref().is_none_or(|s| s.done)) {
        let ret = unsafe { win32::GetMessageW(&mut msg, 0, 0, 0) };
        if ret == 0 {
            win32::destroy_window(hwnd);
            // Re-post outer WM_QUIT so the parent message loop never loses thread exit!
            win32::post_quit(msg.wparam as i32);
            break;
        }
        if ret < 0 {
            break;
        }
        unsafe {
            let _ = win32::TranslateMessage(&msg);
            let _ = win32::DispatchMessageW(&msg);
        }
    }

    win32::delete_gdi_object(font);
    win32::delete_gdi_object(bg);
    DLG.with(|c| {
        c.borrow_mut()
            .take()
            .filter(|s| s.ok && !s.result.is_empty())
            .map(|s| s.result)
    })
}

fn prompt_wifi_adb_pair(owner: isize) -> Option<(String, String)> {
    if MODAL_DLG_OPEN.swap(true, Ordering::AcqRel) {
        return None;
    }
    if owner != 0 {
        win32::enable_window(owner, false);
    }
    let _owner_guard = ModalOwnerGuard(owner);

    const PAIR_DLG_CLASS: &str = "RustKvmWifiPairDialog";
    struct PairState {
        edit_ep: isize,
        edit_code: isize,
        ok: bool,
        done: bool,
        ep: String,
        code: String,
    }
    thread_local! {
        static PAIR_DLG: RefCell<Option<PairState>> = const { RefCell::new(None) };
    }

    unsafe extern "system" fn dlg_proc(
        hwnd: isize,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        match msg {
            win32::WM_COMMAND => {
                let id = (wparam & 0xFFFF) as u16;
                if id == 1 {
                    let (ep, code) = PAIR_DLG.with(|c| {
                        c.borrow()
                            .as_ref()
                            .map(|s| {
                                (
                                    win32::get_window_text(s.edit_ep),
                                    win32::get_window_text(s.edit_code),
                                )
                            })
                            .unwrap_or_default()
                    });
                    PAIR_DLG.with(|c| {
                        if let Some(ref mut s) = *c.borrow_mut() {
                            s.ok = true;
                            s.ep = ep.trim().to_string();
                            s.code = code.trim().to_string();
                        }
                    });
                    win32::destroy_window(hwnd);
                    return 0;
                } else if id == 2 {
                    win32::destroy_window(hwnd);
                    return 0;
                }
                0
            }
            win32::WM_CLOSE => {
                win32::destroy_window(hwnd);
                0
            }
            win32::WM_DESTROY => {
                PAIR_DLG.with(|c| {
                    if let Some(ref mut s) = *c.borrow_mut() {
                        s.done = true;
                    }
                });
                0
            }
            _ => win32::default_wnd_proc(hwnd, msg, wparam, lparam),
        }
    }

    let bg = win32::create_solid_brush(win32::rgb(245, 247, 250));
    let _ = win32::register_main_window_class(PAIR_DLG_CLASS, dlg_proc, bg);
    let title = tr("Pair Wireless Debugging", "无线调试配对（免数据线）");
    let Some(hwnd) = win32::create_resizable_window(PAIR_DLG_CLASS, title, 356, 178) else {
        win32::delete_gdi_object(bg);
        return None;
    };
    let font = win32::create_font("Segoe UI", 16, 400);
    let _l1 = win32::create_control(
        hwnd,
        "STATIC",
        tr("Pairing IP:Port:", "配对 IP:端口（手机「使用配对码配对」）："),
        win32::SS_LEFT,
        0,
        14,
        12,
        326,
        20,
        0,
        font,
    );
    let edit_ep = win32::create_control(
        hwnd,
        "EDIT",
        "",
        win32::ES_AUTOHSCROLL | win32::WS_TABSTOP,
        win32::WS_EX_CLIENTEDGE,
        14,
        36,
        326,
        25,
        10,
        font,
    );
    let _l2 = win32::create_control(
        hwnd,
        "STATIC",
        tr("6-digit Pairing Code:", "6 位配对码："),
        win32::SS_LEFT,
        0,
        14,
        68,
        326,
        20,
        0,
        font,
    );
    let edit_code = win32::create_control(
        hwnd,
        "EDIT",
        "",
        win32::ES_AUTOHSCROLL | win32::WS_TABSTOP,
        win32::WS_EX_CLIENTEDGE,
        14,
        92,
        326,
        25,
        11,
        font,
    );
    let _btn_ok = win32::create_control(
        hwnd,
        "BUTTON",
        tr("Pair", "配对"),
        win32::BS_DEFPUSHBUTTON | win32::WS_TABSTOP,
        0,
        180,
        130,
        76,
        30,
        1,
        font,
    );
    let _btn_cancel = win32::create_control(
        hwnd,
        "BUTTON",
        tr("Cancel", "取消"),
        win32::BS_PUSHBUTTON | win32::WS_TABSTOP,
        0,
        264,
        130,
        76,
        30,
        2,
        font,
    );

    PAIR_DLG.with(|c| {
        *c.borrow_mut() = Some(PairState {
            edit_ep,
            edit_code,
            ok: false,
            done: false,
            ep: String::new(),
            code: String::new(),
        });
    });

    win32::show_window(hwnd, win32::SW_SHOW);
    win32::bring_to_front(hwnd);
    win32::focus_window(edit_ep);

    let mut msg: win32::MSG = unsafe { std::mem::zeroed() };
    while !PAIR_DLG.with(|c| c.borrow().as_ref().is_none_or(|s| s.done)) {
        let ret = unsafe { win32::GetMessageW(&mut msg, 0, 0, 0) };
        if ret == 0 {
            win32::destroy_window(hwnd);
            win32::post_quit(msg.wparam as i32);
            break;
        }
        if ret < 0 {
            break;
        }
        unsafe {
            let _ = win32::TranslateMessage(&msg);
            let _ = win32::DispatchMessageW(&msg);
        }
    }

    win32::delete_gdi_object(font);
    win32::delete_gdi_object(bg);
    PAIR_DLG.with(|c| {
        c.borrow_mut()
            .take()
            .filter(|s| s.ok && !s.ep.is_empty() && !s.code.is_empty())
            .map(|s| (s.ep, s.code))
    })
}

unsafe extern "system" fn phone_video_child_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    match msg {
        win32::WM_NCHITTEST => win32::HTTRANSPARENT,
        win32::WM_ERASEBKGND => 1,
        win32::WM_PAINT => {
            win32::validate_window(hwnd);
            0
        }
        _ => win32::default_wnd_proc(hwnd, msg, wparam, lparam),
    }
}

unsafe extern "system" fn phone_viewer_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    match msg {
        win32::WM_ERASEBKGND => 1,
        win32::WM_PAINT => {
            paint_toolbar_and_placeholder(hwnd);
            let child = PHONE_UI.with(|c| c.borrow().video_hwnd);
            if child != 0
                && let Ok(mut st) = worker().0.lock()
                && st.target_hwnd == child
            {
                st.repaint_req = true;
                worker().1.notify_one();
            }
            0
        }
        WM_MOVE => {
            hide_tooltip(hwnd);
            if PHONE_UI.with(|c| c.borrow().lock_prompt_active) {
                position_and_show_lock_overlay(hwnd);
            }
            win32::default_wnd_proc(hwnd, msg, wparam, lparam)
        }
        win32::WM_SIZE => {
            hide_tooltip(hwnd);
            let minimized = wparam == 1;
            let rc = win32::get_client_rect(hwnd);
            let top = bar_height(hwnd);
            let cw = (rc.right - rc.left).max(1);
            let ch = ((rc.bottom - rc.top) - top).max(1);
            let child = PHONE_UI.with(|c| c.borrow().video_hwnd);
            if child != 0 {
                win32::set_window_pos_noactivate(
                    child,
                    win32::RECT {
                        left: 0,
                        top,
                        right: cw,
                        bottom: top + ch,
                    },
                );
                if let Ok(mut st) = worker().0.lock()
                    && st.target_hwnd == child
                {
                    st.resize_req = Some((cw as u32, ch as u32));
                    worker().1.notify_one();
                }
            }
            if minimized {
                hide_lock_overlay(false);
            } else if PHONE_UI.with(|c| c.borrow().lock_prompt_active) {
                position_and_show_lock_overlay(hwnd);
            }
            win32::invalidate_window_no_erase(hwnd);
            0
        }
        WM_APP_PHONE_VIDEO_READY => {
            VIDEO_POSTED.store(false, Ordering::Release);
            if let Ok(mut n) = notice_store().lock()
                && n.as_deref()
                    .map(|s| !s.starts_with("PERMISSION_NEEDED:"))
                    .unwrap_or(false)
            {
                *n = None;
            }
            attach_video_child_on_ui(hwnd);
            update_window_title(hwnd);
            win32::invalidate_window_no_erase(hwnd);
            0
        }
        WM_APP_PHONE_DEVICE_SWITCHED => {
            hide_lock_overlay(true);
            destroy_video_child_on_ui(false);
            update_window_title(hwnd);
            win32::invalidate_window_no_erase(hwnd);
            0
        }
        WM_APP_PHONE_STATE_CHANGED => {
            update_window_title(hwnd);
            win32::invalidate_window_no_erase(hwnd);
            0
        }
        WM_APP_PHONE_NOTICE => {
            let notice = notice_store().lock().ok().and_then(|g| g.clone());
            if let Some(ref text) = notice {
                if let Some(detail) = text.strip_prefix("PERMISSION_NEEDED:") {
                    let msg_text = if is_zh() {
                        "小米等机型需在「开发者选项」开启「USB 调试（安全设置）」，或在手机 RustKVM 中开启「无障碍输入服务」以允许电脑点击操控。"
                    } else {
                        detail
                    };
                    win32::message_box(
                        hwnd,
                        tr("Phone Touch Permission Needed", "需要开启手机触控授权"),
                        msg_text,
                        0x40,
                    );
                } else if text == "A11Y_NEEDED" {
                    if let Ok(mut n) = notice_store().lock() {
                        *n = None;
                    }
                    let msg_text = tr(
                        "Screen sharing is active, but touch control without ADB requires Android Accessibility.\n\nOn your phone, open RustKVM -> tap '♿ Input' -> enable 'RustKVM Remote Input' (on Android 13+, tap App Info -> '...' -> Allow restricted settings first if greyed out).",
                        "手机画面已连通，但脱离 ADB 通过 Wi-Fi/5G 点击操控需要开启无障碍权限：\n\n请在手机 RustKVM 中点「♿ 无障碍」→ 开启「RustKVM Remote Input」（若开关呈灰色，请先在应用信息右上角点击「允许受限设置」）。",
                    );
                    win32::message_box(
                        hwnd,
                        tr("Enable Accessibility for Wi-Fi Touch", "请开启手机无障碍服务以支持免 ADB 操控"),
                        msg_text,
                        0x40,
                    );
                } else if text.starts_with("LOCK_PROMPT:1") || text.starts_with("UNLOCK_PIN_READY:")
                {
                    if let Ok(mut n) = notice_store().lock() {
                        *n = None;
                    }
                    win32::focus_window(hwnd);
                    show_lock_overlay(hwnd);
                } else if text.starts_with("LOCK_PROMPT:0") {
                    if let Ok(mut n) = notice_store().lock() {
                        *n = None;
                    }
                    hide_lock_overlay(true);
                } else if text == "PROJ_PREEMPTED" {
                    if let Ok(mut n) = notice_store().lock() {
                        *n = None;
                    }
                    let tip = tr(
                        "Android ended Wi-Fi capture after ADB mirror ran; tap 'Share to PC' on phone to use Wi-Fi again",
                        "安卓系统因先前的 ADB 镜像收回了录屏流；如需用纯 Wi-Fi 请在手机重点一次「允许电脑控制」",
                    );
                    show_tooltip_text_for_btn(hwnd, PhoneBarBtn::Device, tip);
                    win32::set_timer(hwnd, TIMER_UNLOCK_TIP_HIDE, 4200);
                } else if text.starts_with("UNLOCK_ALREADY_OPEN:") {
                    if let Ok(mut n) = notice_store().lock() {
                        *n = None;
                    }
                    hide_lock_overlay(true);
                    let tip = tr(
                        "Phone is already unlocked (screen kept awake while window is open)",
                        "手机已处于解锁状态（远控窗口打开期间自动保持不锁屏）",
                    );
                    show_tooltip_text_for_btn(hwnd, PhoneBarBtn::Unlock, tip);
                    win32::set_timer(hwnd, TIMER_UNLOCK_TIP_HIDE, 2600);
                }
            }
            win32::invalidate_window_no_erase(hwnd);
            0
        }
        win32::WM_TIMER if wparam == TIMER_PHONE_STATS => {
            update_window_title(hwnd);
            0
        }
        win32::WM_TIMER if wparam == TIMER_UNLOCK_TIP_HIDE => {
            hide_tooltip(hwnd);
            0
        }
        win32::WM_TIMER if wparam == TIMER_TOOLTIP_DELAY => {
            win32::kill_timer(hwnd, TIMER_TOOLTIP_DELAY);
            let hov = PHONE_UI.with(|c| {
                let ui = c.borrow();
                if ui.pressed_btn.is_none() && !ui.touch_down {
                    ui.hovered_btn
                } else {
                    None
                }
            });
            if let Some(btn) = hov {
                show_tooltip_for_btn(hwnd, btn);
            }
            0
        }
        WM_ACTIVATE => {
            if (wparam & 0xFFFF) == 0 {
                hide_tooltip(hwnd);
                hide_lock_overlay(false);
            } else if PHONE_UI.with(|c| c.borrow().lock_prompt_active) {
                position_and_show_lock_overlay(hwnd);
            }
            win32::default_wnd_proc(hwnd, msg, wparam, lparam)
        }
        0x0200 => {
            // WM_MOUSEMOVE
            let mx = (lparam & 0xFFFF) as i16 as i32;
            let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let top = bar_height(hwnd);
            let touching = PHONE_UI.with(|c| c.borrow().touch_down);
            if touching {
                if let Some((nx, ny)) = map_lparam_to_phone_norm(hwnd, lparam) {
                    let should_send = PHONE_UI.with(|c| {
                        let mut ui = c.borrow_mut();
                        if ui.last_touch_norm == Some((nx, ny)) {
                            false
                        } else {
                            ui.last_touch_norm = Some((nx, ny));
                            true
                        }
                    });
                    if should_send {
                        phone::send_touch(1, nx, ny);
                    }
                }
                return 0;
            }
            let rc = win32::get_client_rect(hwnd);
            let layout = BarLayout::compute((rc.right - rc.left).max(1), win32::window_dpi(hwnd));
            let next_hov = if my < top {
                layout.hit_test(mx, my)
            } else {
                None
            };
            let changed = PHONE_UI.with(|c| {
                let mut ui = c.borrow_mut();
                if !ui.tracking_leave {
                    ui.tracking_leave = true;
                    win32::track_mouse_leave(hwnd);
                }
                if ui.hovered_btn != next_hov {
                    ui.hovered_btn = next_hov;
                    true
                } else {
                    false
                }
            });
            if changed {
                sync_tooltip_on_hover(hwnd, next_hov);
                win32::invalidate_window_no_erase(hwnd);
            }
            0
        }
        win32::WM_MOUSELEAVE => {
            hide_tooltip(hwnd);
            let had = PHONE_UI.with(|c| {
                let mut ui = c.borrow_mut();
                ui.tracking_leave = false;
                ui.hovered_btn.take().is_some()
            });
            if had {
                win32::invalidate_window_no_erase(hwnd);
            }
            0
        }
        0x0201 | 0x0203 => {
            // WM_LBUTTONDOWN / WM_LBUTTONDBLCLK
            hide_tooltip(hwnd);
            win32::focus_window(hwnd);
            let mx = (lparam & 0xFFFF) as i16 as i32;
            let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let top = bar_height(hwnd);
            if my < top {
                let rc = win32::get_client_rect(hwnd);
                let layout =
                    BarLayout::compute((rc.right - rc.left).max(1), win32::window_dpi(hwnd));
                if let Some(btn) = layout.hit_test(mx, my) {
                    PHONE_UI.with(|c| c.borrow_mut().pressed_btn = Some(btn));
                    win32::set_capture(hwnd);
                    win32::invalidate_window_no_erase(hwnd);
                }
                return 0;
            }
            if let Some((nx, ny)) = map_lparam_to_phone_norm(hwnd, lparam) {
                PHONE_UI.with(|c| {
                    let mut ui = c.borrow_mut();
                    ui.touch_down = true;
                    ui.last_touch_norm = Some((nx, ny));
                });
                win32::set_capture(hwnd);
                phone::send_touch(0, nx, ny);
            }
            0
        }
        WM_LBUTTONUP => {
            let pressed = PHONE_UI.with(|c| c.borrow_mut().pressed_btn.take());
            if let Some(btn) = pressed {
                win32::release_capture();
                let mx = (lparam & 0xFFFF) as i16 as i32;
                let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let rc = win32::get_client_rect(hwnd);
                let layout =
                    BarLayout::compute((rc.right - rc.left).max(1), win32::window_dpi(hwnd));
                win32::invalidate_window_no_erase(hwnd);
                if layout.hit_test(mx, my) == Some(btn) {
                    execute_bar_action(hwnd, btn, &layout);
                }
                return 0;
            }
            let was_touch = PHONE_UI.with(|c| {
                let mut ui = c.borrow_mut();
                let t = ui.touch_down;
                ui.touch_down = false;
                t
            });
            if was_touch {
                win32::release_capture();
                let norm = map_lparam_to_phone_norm(hwnd, lparam)
                    .or_else(|| PHONE_UI.with(|c| c.borrow().last_touch_norm));
                if let Some((nx, ny)) = norm {
                    phone::send_touch(2, nx, ny);
                }
            }
            0
        }
        WM_CAPTURECHANGED => {
            let was_touch = PHONE_UI.with(|c| {
                let mut ui = c.borrow_mut();
                ui.pressed_btn = None;
                let t = ui.touch_down;
                ui.touch_down = false;
                t
            });
            if was_touch && let Some((nx, ny)) = PHONE_UI.with(|c| c.borrow().last_touch_norm) {
                phone::send_touch(2, nx, ny);
            }
            0
        }
        WM_RBUTTONUP => {
            hide_tooltip(hwnd);
            let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            if my >= bar_height(hwnd) {
                phone::send_nav_key(ANDROID_KEY_BACK);
            }
            0
        }
        WM_MBUTTONUP => {
            hide_tooltip(hwnd);
            let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            if my >= bar_height(hwnd) {
                phone::send_nav_key(ANDROID_KEY_HOME);
            }
            0
        }
        0x020A => {
            // WM_MOUSEWHEEL (lparam is screen coordinates!)
            let delta = ((wparam >> 16) & 0xFFFF) as i16;
            let mut pt = win32::POINT {
                x: (lparam & 0xFFFF) as i16 as i32,
                y: ((lparam >> 16) & 0xFFFF) as i16 as i32,
            };
            unsafe {
                let _ = ScreenToClient(hwnd, &mut pt);
            }
            let rc = win32::get_client_rect(hwnd);
            let vw = LAST_VID_W.load(Ordering::Acquire) as i32;
            let vh = LAST_VID_H.load(Ordering::Acquire) as i32;
            let (nx, ny) = map_client_point_to_phone_norm(
                rc.right - rc.left,
                rc.bottom - rc.top,
                bar_height(hwnd),
                vw,
                vh,
                pt.x,
                pt.y,
            )
            .unwrap_or((32768, 32768));
            phone::send_scroll(nx, ny, delta);
            0
        }
        0x0100 => {
            // WM_KEYDOWN
            let vk = wparam as u16;
            let ctrl_down = unsafe { (GetKeyState(0x11) as u16 & 0x8000) != 0 };
            if ctrl_down && vk == b'V' as u16 {
                if let Some(txt) = win32::get_clipboard_text() {
                    phone::send_text(txt);
                }
                return 0;
            }
            match vk {
                0x1B => {
                    phone::send_nav_key(ANDROID_KEY_BACK);
                    hide_lock_overlay(true);
                    0
                }
                0x08 => {
                    phone::send_nav_key(ANDROID_KEY_DEL);
                    PHONE_UI.with(|c| {
                        let mut ui = c.borrow_mut();
                        if ui.lock_prompt_active {
                            ui.lock_pin_count = ui.lock_pin_count.saturating_sub(1);
                            ui.lock_pin_submitting = false;
                        }
                    });
                    repaint_lock_overlay_if_active();
                    0
                }
                0x0D => {
                    phone::send_nav_key(ANDROID_KEY_ENTER);
                    PHONE_UI.with(|c| {
                        let mut ui = c.borrow_mut();
                        if ui.lock_prompt_active {
                            ui.lock_pin_submitting = true;
                            ui.lock_pin_count = 0;
                        }
                    });
                    repaint_lock_overlay_if_active();
                    0
                }
                _ => win32::default_wnd_proc(hwnd, msg, wparam, lparam),
            }
        }
        WM_IME_COMPOSITION => {
            if ((lparam as u32) & GCS_RESULTSTR) != 0 {
                if let Some(res) = read_ime_result_string(hwnd)
                    && !res.is_empty()
                {
                    phone::send_text(res);
                }
                let rem = lparam & !(GCS_RESULTSTR as isize);
                if rem == 0 {
                    return 0;
                }
                return win32::default_wnd_proc(hwnd, msg, wparam, rem);
            }
            win32::default_wnd_proc(hwnd, msg, wparam, lparam)
        }
        WM_CHAR => {
            let code = (wparam & 0xFFFF) as u16;
            if (0xD800..=0xDBFF).contains(&code) {
                PHONE_UI.with(|c| c.borrow_mut().high_surrogate = code);
                return 0;
            }
            if (0xDC00..=0xDFFF).contains(&code) {
                let hi = PHONE_UI.with(|c| std::mem::replace(&mut c.borrow_mut().high_surrogate, 0));
                if hi != 0 {
                    let units = [hi, code];
                    if let Ok(s) = String::from_utf16(&units) {
                        phone::send_text(s);
                    }
                }
                return 0;
            }
            PHONE_UI.with(|c| c.borrow_mut().high_surrogate = 0);
            if code >= 0x20
                && code != 0x7F
                && let Some(ch) = char::from_u32(code as u32)
            {
                phone::send_text(ch.to_string());
                PHONE_UI.with(|c| {
                    let mut ui = c.borrow_mut();
                    if ui.lock_prompt_active {
                        ui.lock_pin_count = (ui.lock_pin_count + 1).min(32);
                        ui.lock_pin_submitting = false;
                    }
                });
                repaint_lock_overlay_if_active();
            }
            0
        }
        win32::WM_CLOSE => {
            save_phone_window_size_if_normal(hwnd);
            hide_tooltip(hwnd);
            hide_lock_overlay(true);
            let tip = PHONE_UI.with(|c| std::mem::replace(&mut c.borrow_mut().tooltip_hwnd, 0));
            if tip != 0 {
                win32::destroy_window(tip);
            }
            let ov = PHONE_UI.with(|c| std::mem::replace(&mut c.borrow_mut().lock_overlay_hwnd, 0));
            if ov != 0 {
                win32::destroy_window(ov);
            }
            destroy_video_child_on_ui(true);
            win32::destroy_window(hwnd);
            0
        }
        win32::WM_DESTROY => {
            win32::kill_timer(hwnd, TIMER_PHONE_STATS);
            win32::kill_timer(hwnd, TIMER_TOOLTIP_DELAY);
            win32::kill_timer(hwnd, TIMER_UNLOCK_TIP_HIDE);
            PHONE_HWND.store(0, Ordering::Release);
            VIDEO_POSTED.store(false, Ordering::Release);
            LAST_VID_W.store(0, Ordering::Release);
            LAST_VID_H.store(0, Ordering::Release);
            DECODED_FPS.store(0, Ordering::Release);
            phone::set_viewer_open(false);
            win32::post_quit(0);
            0
        }
        _ => win32::default_wnd_proc(hwnd, msg, wparam, lparam),
    }
}

fn compute_initial_phone_window_size(
    screen_w: i32,
    screen_h: i32,
    saved_w: i32,
    saved_h: i32,
) -> (i32, i32) {
    let sw = screen_w.max(800);
    let sh = screen_h.max(600);
    let max_w = ((sw * 92) / 100).max(460);
    let max_h = ((sh * 92) / 100).max(640);
    if saved_w >= 360 && saved_h >= 520 {
        return (saved_w.clamp(360, max_w), saved_h.clamp(520, max_h));
    }
    // Scale generously with display resolution (e.g. 4K 2160p -> ~820x1770, 2K 1440p -> ~550x1180, 1080p -> ~440x885)
    let init_h = ((sh * 82) / 100).clamp(680, max_h);
    let init_w = (((init_h - 40) * 47) / 100).clamp(420, max_w);
    (init_w, init_h)
}

fn save_phone_window_size_if_normal(hwnd: isize) {
    let wrc = win32::get_window_rect(hwnd);
    let w = wrc.right - wrc.left;
    let h = wrc.bottom - wrc.top;
    // Skip minimized (-32000) or abnormally tiny rects
    if wrc.left > -10000 && wrc.top > -10000 && w >= 360 && h >= 520 {
        let mut cfg = crate::config::AppSettings::load();
        if cfg.phone_win_w != w || cfg.phone_win_h != h {
            cfg.phone_win_w = w;
            cfg.phone_win_h = h;
            let _ = cfg.save();
        }
    }
}

fn run_phone_viewer_thread() {
    let bg_brush = win32::create_solid_brush(win32::rgb(9, 13, 22));
    let _ = win32::register_main_window_class(PHONE_VIEWER_CLASS, phone_viewer_wnd_proc, bg_brush);

    let prim = win32::primary_screen();
    let cfg = crate::config::AppSettings::load();
    let (init_w, init_h) = compute_initial_phone_window_size(
        prim.width,
        prim.height,
        cfg.phone_win_w,
        cfg.phone_win_h,
    );

    let Some(hwnd) = win32::create_resizable_window(
        PHONE_VIEWER_CLASS,
        tr("RustKVM Phone Control", "RustKVM 手机远控"),
        init_w,
        init_h,
    ) else {
        win32::delete_gdi_object(bg_brush);
        LAUNCHING.store(false, Ordering::Release);
        return;
    };

    let dpi = win32::window_dpi(hwnd);
    let font_h = ((15 * dpi as i32) + 48) / 96;
    let font_ui = win32::create_font("Segoe UI", font_h, 500);
    let font_bold = win32::create_font("Segoe UI", font_h, 700);
    PHONE_UI.with(|c| {
        let mut ui = PhoneUiLocal::default();
        ui.bg_brush = bg_brush;
        ui.font_ui = font_ui;
        ui.font_bold = font_bold;
        *c.borrow_mut() = ui;
    });

    PHONE_HWND.store(hwnd, Ordering::Release);
    LAUNCHING.store(false, Ordering::Release);
    VIDEO_POSTED.store(false, Ordering::Release);
    if let Ok(mut st) = worker().0.lock() {
        st.target_hwnd = 0;
        st.resize_req = None;
        st.repaint_req = false;
        st.detach_ack = None;
        st.stop = false;
        st.frames.clear();
        st.awaiting_keyframe = true;
    }

    let decode_handle = thread::Builder::new()
        .name("phone-hw-decode".into())
        .spawn(run_phone_decode_worker)
        .ok();

    update_window_title(hwnd);
    win32::set_timer(hwnd, TIMER_PHONE_STATS, 1000);
    win32::show_window(hwnd, win32::SW_SHOW);
    win32::bring_to_front(hwnd);
    phone::set_viewer_open(true);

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

    if let Ok(mut st) = worker().0.lock() {
        st.stop = true;
        st.target_hwnd = 0;
        st.frames.clear();
        worker().1.notify_all();
    }
    if let Some(h) = decode_handle {
        let _ = h.join();
    }
    PHONE_HWND.store(0, Ordering::Release);
    win32::delete_gdi_object(font_ui);
    win32::delete_gdi_object(font_bold);
    win32::delete_gdi_object(bg_brush);
}

fn read_ime_result_string(hwnd: isize) -> Option<String> {
    unsafe {
        let himc = ImmGetContext(hwnd);
        if himc == 0 {
            return None;
        }
        let byte_len = ImmGetCompositionStringW(himc, GCS_RESULTSTR, null_mut(), 0);
        let out = if byte_len > 0 {
            let mut units = vec![0u16; (byte_len as usize + 1) / 2];
            let copied = ImmGetCompositionStringW(
                himc,
                GCS_RESULTSTR,
                units.as_mut_ptr() as *mut c_void,
                byte_len as u32,
            );
            if copied > 0 {
                let u16_len = (copied as usize / 2).min(units.len());
                Some(String::from_utf16_lossy(&units[..u16_len]))
            } else {
                None
            }
        } else {
            None
        };
        let _ = ImmReleaseContext(hwnd, himc);
        out
    }
}

// ---- Minimal Win32 GDI FFI for crisp toolbar & placeholder painting ----

const DT_LEFT: u32 = 0x0000;
const DT_CENTER: u32 = 0x0001;
const DT_VCENTER: u32 = 0x0004;
const DT_WORDBREAK: u32 = 0x0010;
const DT_SINGLELINE: u32 = 0x0020;
const DT_CALCRECT: u32 = 0x0400;
const DT_NOPREFIX: u32 = 0x0800;
const DT_END_ELLIPSIS: u32 = 0x8000;

const WS_POPUP: u32 = 0x8000_0000;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const WS_EX_TRANSPARENT: u32 = 0x0000_0020;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
const HWND_TOPMOST: isize = -1;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_SHOWWINDOW: u32 = 0x0040;

#[repr(C)]
struct PAINTSTRUCT {
    hdc: isize,
    f_erase: i32,
    rc_paint: win32::RECT,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

#[link(name = "user32")]
unsafe extern "system" {
    fn BeginPaint(hwnd: isize, ps: *mut PAINTSTRUCT) -> isize;
    fn EndPaint(hwnd: isize, ps: *const PAINTSTRUCT) -> i32;
    fn FillRect(hdc: isize, lprc: *const win32::RECT, hbr: isize) -> i32;
    fn DrawTextW(
        hdc: isize,
        lpch_text: *const u16,
        cch_text: i32,
        lprc: *mut win32::RECT,
        format: u32,
    ) -> i32;
    fn ClientToScreen(hwnd: isize, lp_point: *mut win32::POINT) -> i32;
    fn ScreenToClient(hwnd: isize, lp_point: *mut win32::POINT) -> i32;
    fn GetKeyState(n_virt_key: i32) -> i16;
    fn GetDC(hwnd: isize) -> isize;
    fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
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

#[link(name = "gdi32")]
unsafe extern "system" {
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn SelectObject(hdc: isize, h: isize) -> isize;
}

#[link(name = "imm32")]
unsafe extern "system" {
    fn ImmGetContext(hwnd: isize) -> isize;
    fn ImmGetCompositionStringW(
        himc: isize,
        index: u32,
        lp_buf: *mut c_void,
        dw_buf_len: u32,
    ) -> i32;
    fn ImmReleaseContext(hwnd: isize, himc: isize) -> i32;
}

#[allow(dead_code)]
fn _keep_c_void(_: *const c_void) {
    let _ = null::<u16>();
    let _ = null_mut::<u16>();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_phone_toolbar_layout_no_overlap_and_hit_test() {
        let layout = BarLayout::compute(400, 96);
        assert_eq!(layout.height, 38);
        assert_eq!(layout.buttons.len(), 8);
        for pair in layout.buttons.windows(2) {
            assert!(
                pair[0].right <= pair[1].left,
                "toolbar buttons overlap: {:?} vs {:?}",
                pair[0],
                pair[1]
            );
        }
        let dev = layout.rect_of(PhoneBarBtn::Device).unwrap();
        assert_eq!(
            layout.hit_test((dev.left + dev.right) / 2, (dev.top + dev.bottom) / 2),
            Some(PhoneBarBtn::Device)
        );
        let unlock = layout.rect_of(PhoneBarBtn::Unlock).unwrap();
        assert_eq!(
            layout.hit_test((unlock.left + unlock.right) / 2, (unlock.top + unlock.bottom) / 2),
            Some(PhoneBarBtn::Unlock)
        );
        let pin = layout.rect_of(PhoneBarBtn::Pin).unwrap();
        assert_eq!(
            layout.hit_test((pin.left + pin.right) / 2, (pin.top + pin.bottom) / 2),
            Some(PhoneBarBtn::Pin)
        );
    }

    #[test]
    fn test_phone_norm_coord_mapping_portrait_and_landscape() {
        // Portrait 1080x2400 inside 420x840 (top bar 38 -> area 420x802, fitted 360x802, ox=30)
        assert_eq!(
            map_client_point_to_phone_norm(420, 840, 38, 1080, 2400, 210, 10),
            None
        );
        // Center point maps accurately to ~32768, 32768
        let (cx, cy) =
            map_client_point_to_phone_norm(420, 840, 38, 1080, 2400, 210, 38 + 401).unwrap();
        assert!((cx as i32 - 32768).abs() < 250);
        assert!((cy as i32 - 32768).abs() < 250);

        // Letterbox margin outside fitted phone frame returns None
        assert_eq!(
            map_client_point_to_phone_norm(420, 840, 38, 1080, 2400, 5, 400),
            None
        );

        // Landscape 2400x1080 inside 420x840 (fitted width=420, height=189, centered vertically)
        let (lx, ly) =
            map_client_point_to_phone_norm(420, 840, 38, 2400, 1080, 210, 38 + 401).unwrap();
        assert!((lx as i32 - 32768).abs() < 250);
        assert!((ly as i32 - 32768).abs() < 400);
    }

    #[test]
    fn test_phone_hw_presenter_resolution_switch_requires_dropping_old_swapchain() {
        unsafe extern "system" fn test_noop_wnd_proc(
            hwnd: isize,
            msg: u32,
            wparam: usize,
            lparam: isize,
        ) -> isize {
            win32::default_wnd_proc(hwnd, msg, wparam, lparam)
        }
        let bg = win32::create_solid_brush(win32::rgb(0, 0, 0));
        let _ = win32::register_main_window_class(
            "RustKvmPhoneSwitchTestWin",
            test_noop_wnd_proc,
            bg,
        );
        let parent = win32::create_resizable_window(
            "RustKvmPhoneSwitchTestWin",
            "PhoneSwitchTest",
            400,
            800,
        )
        .expect("create test parent");
        let child = win32::create_video_child_window_at(
            parent,
            "RustKvmPhoneSwitchTestChild",
            phone_video_child_wnd_proc,
            bg,
            38,
        )
        .expect("create test child");

        // Sequentially switch across portrait native (1200x2670), 1080p (864x1920), 720p (576x1280)
        let mut hw_dec: Option<HwH264Presenter> = None;
        for &(w, h) in &[(1200u32, 2670u32), (864, 1920), (576, 1280), (864, 1920)] {
            drop(hw_dec.take());
            hw_dec = HwH264Presenter::new(child, w, h);
            assert!(
                hw_dec.is_some(),
                "HwH264Presenter::new must succeed after dropping old SwapChain for {w}x{h}"
            );
            assert_eq!(hw_dec.as_ref().unwrap().video_dims(), (w, h));
        }
        drop(hw_dec.take());
        win32::destroy_window(child);
        win32::destroy_window(parent);
        win32::delete_gdi_object(bg);
    }

    #[test]
    fn test_phone_toolbar_tooltips_cover_all_buttons_en_and_zh() {
        let all = [
            PhoneBarBtn::Device,
            PhoneBarBtn::Quality,
            PhoneBarBtn::Back,
            PhoneBarBtn::Home,
            PhoneBarBtn::Recents,
            PhoneBarBtn::Unlock,
            PhoneBarBtn::Power,
            PhoneBarBtn::Pin,
        ];
        for btn in all {
            assert!(!phone_btn_tooltip(btn, false, 0, false).is_empty());
            assert!(!phone_btn_tooltip(btn, true, 1280, true).is_empty());
        }
        assert!(phone_btn_tooltip(PhoneBarBtn::Unlock, false, 0, true).contains("唤醒并上滑"));
        assert!(phone_btn_tooltip(PhoneBarBtn::Quality, false, 0, false).contains("Native"));
        assert!(phone_btn_tooltip(PhoneBarBtn::Quality, false, 1920, true).contains("1080p"));
        assert!(phone_btn_tooltip(PhoneBarBtn::Pin, true, 0, true).contains("已窗口置顶"));
        assert!(phone_btn_tooltip(PhoneBarBtn::Pin, false, 0, true).contains("窗口置顶"));
    }

    #[test]
    fn test_phone_tooltip_popup_lifecycle_creates_shows_and_hides() {
        unsafe extern "system" fn test_noop_wnd_proc(
            hwnd: isize,
            msg: u32,
            wparam: usize,
            lparam: isize,
        ) -> isize {
            win32::default_wnd_proc(hwnd, msg, wparam, lparam)
        }
        let bg = win32::create_solid_brush(win32::rgb(9, 13, 22));
        let font = win32::create_font("Segoe UI", 15, 500);
        let _ = win32::register_main_window_class(
            "RustKvmPhoneTipTestOwner",
            test_noop_wnd_proc,
            bg,
        );
        let owner = win32::create_resizable_window(
            "RustKvmPhoneTipTestOwner",
            "PhoneTipTest",
            420,
            760,
        )
        .expect("create tooltip test owner");

        PHONE_UI.with(|c| {
            let mut ui = PhoneUiLocal::default();
            ui.bg_brush = bg;
            ui.font_ui = font;
            *c.borrow_mut() = ui;
        });

        show_tooltip_for_btn(owner, PhoneBarBtn::Power);
        let (tip_hwnd, visible, btn, text) = PHONE_UI.with(|c| {
            let ui = c.borrow();
            (
                ui.tooltip_hwnd,
                ui.tooltip_visible,
                ui.tooltip_btn,
                ui.tooltip_text.clone(),
            )
        });
        assert_ne!(tip_hwnd, 0, "tooltip popup HWND must be created");
        assert!(visible);
        assert_eq!(btn, Some(PhoneBarBtn::Power));
        assert!(!text.is_empty());

        sync_tooltip_on_hover(owner, Some(PhoneBarBtn::Pin));
        PHONE_UI.with(|c| {
            let ui = c.borrow();
            assert!(ui.tooltip_visible);
            assert_eq!(ui.tooltip_btn, Some(PhoneBarBtn::Pin));
        });

        hide_tooltip(owner);
        PHONE_UI.with(|c| {
            let ui = c.borrow();
            assert!(!ui.tooltip_visible);
            assert_eq!(ui.tooltip_btn, None);
        });

        let tip = PHONE_UI.with(|c| std::mem::replace(&mut c.borrow_mut().tooltip_hwnd, 0));
        if tip != 0 {
            win32::destroy_window(tip);
        }
        win32::destroy_window(owner);
        win32::delete_gdi_object(font);
        win32::delete_gdi_object(bg);
    }

    #[test]
    fn test_phone_lock_overlay_lifecycle_independent_of_tooltip() {
        unsafe extern "system" fn test_noop_wnd_proc(
            hwnd: isize,
            msg: u32,
            wparam: usize,
            lparam: isize,
        ) -> isize {
            win32::default_wnd_proc(hwnd, msg, wparam, lparam)
        }
        let bg = win32::create_solid_brush(win32::rgb(9, 13, 22));
        let font = win32::create_font("Segoe UI", 15, 500);
        let font_b = win32::create_font("Segoe UI", 15, 700);
        let _ = win32::register_main_window_class(
            "RustKvmPhoneLockTestOwner",
            test_noop_wnd_proc,
            bg,
        );
        let owner = win32::create_resizable_window(
            "RustKvmPhoneLockTestOwner",
            "PhoneLockTest",
            420,
            760,
        )
        .expect("create lock overlay test owner");

        PHONE_UI.with(|c| {
            let mut ui = PhoneUiLocal::default();
            ui.bg_brush = bg;
            ui.font_ui = font;
            ui.font_bold = font_b;
            *c.borrow_mut() = ui;
        });

        show_lock_overlay(owner);
        let ov_hwnd = PHONE_UI.with(|c| c.borrow().lock_overlay_hwnd);
        assert_ne!(ov_hwnd, 0, "lock overlay HWND must be created");
        assert!(PHONE_UI.with(|c| c.borrow().lock_prompt_active));

        // Hiding toolbar tooltip on mouse leave must NOT hide the centered lock password card
        hide_tooltip(owner);
        assert!(PHONE_UI.with(|c| c.borrow().lock_prompt_active));

        hide_lock_overlay(true);
        assert!(!PHONE_UI.with(|c| c.borrow().lock_prompt_active));

        let ov = PHONE_UI.with(|c| std::mem::replace(&mut c.borrow_mut().lock_overlay_hwnd, 0));
        if ov != 0 {
            win32::destroy_window(ov);
        }
        win32::destroy_window(owner);
        win32::delete_gdi_object(font_b);
        win32::delete_gdi_object(font);
        win32::delete_gdi_object(bg);
    }

    #[test]
    fn test_phone_window_initial_size_scales_for_4k_and_restores_saved_dims() {
        // 4K display (3840x2160) without saved size -> large readable portrait window (~813x1771)
        let (w4k, h4k) = compute_initial_phone_window_size(3840, 2160, 0, 0);
        assert!(h4k >= 1700 && h4k <= 1987, "unexpected 4K height: {h4k}");
        assert!(w4k >= 780 && w4k <= 950, "unexpected 4K width: {w4k}");

        // 1080p display without saved size -> comfortable size
        let (w1k, h1k) = compute_initial_phone_window_size(1920, 1080, 0, 0);
        assert!(h1k >= 850 && h1k <= 993);
        assert!(w1k >= 420 && w1k <= 500);

        // Restores user-resized dims accurately & clamps if screen shrinks
        assert_eq!(
            compute_initial_phone_window_size(3840, 2160, 1020, 1860),
            (1020, 1860)
        );
        let (clamped_w, clamped_h) = compute_initial_phone_window_size(1280, 720, 1600, 1800);
        assert!(clamped_w <= (1280 * 92) / 100);
        assert!(clamped_h <= (720 * 92) / 100);
    }
}
