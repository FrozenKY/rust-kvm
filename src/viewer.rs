//! ToDesk-style live Remote Desktop Viewer window running on the Host (Desktop PC).
//!
//! - Dedicated UI thread so 30 FPS GDI painting never blocks Settings GUI or low-level hooks.
//! - Zero-flicker double-buffered aspect-ratio-preserving (`HALFTONE`) rendering.
//! - Exact normalized virtual-desktop mouse mapping (`0..=65535`) with drag capture (`SetCapture`).
//! - Full keyboard forwarding (including `Ctrl+Alt+A`, `Win+Shift+S`, `Alt+Tab`, Left/Right `Shift`)
//!   via Host's `WH_KEYBOARD_LL` whenever this window is the foreground window.
//! - `F11` borderless fullscreen toggle, `Ctrl+Alt+Q` safe exit, and live resolution/FPS title bar.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Once, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::client::{self, ReverseClientPhase, ReverseMediaEvent};
use crate::config::{self, RemoteQuality};
use crate::d2d::D2dViewerRenderer;
use crate::hw_dec::HwH264Presenter;
use crate::i18n::is_zh;
use crate::protocol::{
    HOST_META_SECURE_DESK, HOST_META_UIPI_WARN, MouseButton, POWER_STATE_AWAKE,
    POWER_STATE_DISPLAY_OFF, POWER_STATE_SLEEPING, SCREEN_QUALITY_ORIGINAL, VIDEO_CODEC_H264,
    VIDEO_CODEC_LOSSLESS_TILES,
};
use crate::screen::{DirtyBounds, TileDecoder};
use crate::server;
use crate::titlebar::{
    self, DevicePopupSelection, QuickDeviceChip, ReverseBarSpec, TitleBarAction, TitleBarLayoutV2,
};
use crate::win32;

const VIEWER_CLASS: &str = "RustKvmRemoteViewer";
const VIDEO_CHILD_CLASS: &str = "RustKvmVideoSurface";
const WM_APP_FRAME_READY: u32 = win32::WM_APP + 40;
const WM_APP_TOGGLE_FS: u32 = win32::WM_APP + 41;
const WM_APP_EXIT_FS: u32 = win32::WM_APP + 42;
const WM_APP_CONN_CHANGED: u32 = win32::WM_APP + 43;
const WM_APP_CURSOR_CHANGED: u32 = win32::WM_APP + 44;
const WM_APP_VIDEO_READY: u32 = win32::WM_APP + 45;
const WM_APP_POWER_STATE: u32 = win32::WM_APP + 46;
const WM_APP_REFRESH_TITLEBAR: u32 = win32::WM_APP + 47;
const WM_APP_EXIT_FS_WINDOWED: u32 = win32::WM_APP + 48;
const WM_APP_REVERSE_SYNC: u32 = win32::WM_APP + 49;
const WM_APP_REVERSE_CLOSE: u32 = win32::WM_APP + 50;
const TIMER_STATS: usize = 101;
const TIMER_HQ_REFINE: usize = 102;

/// Unique key identifying a concurrent Remote Desktop Viewer window instance.
/// Forward Desktop Host supports arbitrarily many independent windows simultaneously (one per
/// `device_id`), while Reverse Client holds at most one exclusive `Reverse` window.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ViewerKey {
    Forward(String),
    Reverse,
}

/// Active transport backend driving a Remote Desktop Viewer window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum ViewerBackend {
    /// Desktop Host viewing & controlling a specific Laptop (`device_id`) via `crate::server`.
    ForwardServer = 0,
    /// Laptop Client viewing & reverse-controlling the Desktop Host via `crate::client`.
    ReverseClient = 1,
}

impl ViewerBackend {
    fn from_u8(v: u8) -> Self {
        if v == Self::ReverseClient as u8 {
            Self::ReverseClient
        } else {
            Self::ForwardServer
        }
    }
}

#[derive(Debug, Clone)]
struct ReverseViewerMeta {
    host_name: String,
    lease_id: u64,
    monitor_index: u32,
    monitor_count: u32,
    secure_desk: bool,
    uipi_warn: bool,
    remaining_sec: Option<u32>,
}

impl Default for ReverseViewerMeta {
    fn default() -> Self {
        Self {
            host_name: "Desktop".to_string(),
            lease_id: 0,
            monitor_index: 0,
            monitor_count: 1,
            secure_desk: false,
            uipi_warn: false,
            remaining_sec: None,
        }
    }
}

/// Immutable snapshot of the currently focused Forward Remote Desktop Viewer window,
/// published atomically via a lock-free seqlock so `WH_KEYBOARD_LL` NEVER acquires a mutex
/// and NEVER observes a torn `(hwnd, session_id)` pair across window switches or reconnects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FocusedForwardSnapshot {
    pub hwnd: isize,
    pub session_id: u32,
    /// `true` iff the focused window is bound to a specific named laptop `device_id`.
    /// When `named == true && session_id == 0`, the laptop is offline and remote input MUST be blocked!
    pub named: bool,
    pub vgen: u64,
    pub fullscreen: bool,
}

/// Self-contained per-window runtime state so multiple laptops can stream, hardware-decode,
/// and accept mouse/keyboard/clipboard/file-drop input concurrently with zero cross-talk!
struct ViewerInstance {
    key: ViewerKey,
    backend: ViewerBackend,
    vgen: AtomicU64,
    hwnd: AtomicIsize,
    launching: AtomicBool,
    cancel_launch: AtomicBool,
    closing: AtomicBool,
    cascade_slot: AtomicU8,
    bound_sid: AtomicU32,
    render_mode_gen: AtomicU64,
    fullscreen_active: AtomicBool,
    stream_fps: AtomicU8,
    paint_pending: AtomicBool,
    video_posted: AtomicBool,
    hw_init_failed: AtomicBool,
    video_worker_running: AtomicBool,
    video_worker_gen: AtomicU64,
    pacer_active: AtomicBool,
    last_w: AtomicU32,
    last_h: AtomicU32,
    remote_cursor_shape: AtomicU8,
    desired_quality: AtomicU8,
    laptop_blanked: AtomicBool,
    audio_enabled: AtomicBool,
    frame_state: Mutex<FrameState>,
    video_worker: Arc<(Mutex<VideoWorkerState>, Condvar)>,
}

impl ViewerInstance {
    fn new(key: ViewerKey, vgen: u64, quality: u8, audio: bool, blanked: bool) -> Arc<Self> {
        let backend = match key {
            ViewerKey::Forward(_) => ViewerBackend::ForwardServer,
            ViewerKey::Reverse => ViewerBackend::ReverseClient,
        };
        Arc::new(Self {
            key,
            backend,
            vgen: AtomicU64::new(vgen),
            hwnd: AtomicIsize::new(0),
            launching: AtomicBool::new(false),
            cancel_launch: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            cascade_slot: AtomicU8::new(u8::MAX),
            bound_sid: AtomicU32::new(0),
            render_mode_gen: AtomicU64::new(1),
            fullscreen_active: AtomicBool::new(false),
            stream_fps: AtomicU8::new(60),
            paint_pending: AtomicBool::new(false),
            video_posted: AtomicBool::new(false),
            hw_init_failed: AtomicBool::new(false),
            video_worker_running: AtomicBool::new(false),
            video_worker_gen: AtomicU64::new(0),
            pacer_active: AtomicBool::new(false),
            last_w: AtomicU32::new(0),
            last_h: AtomicU32::new(0),
            remote_cursor_shape: AtomicU8::new(win32::CURSOR_SHAPE_ARROW),
            desired_quality: AtomicU8::new(quality),
            laptop_blanked: AtomicBool::new(blanked),
            audio_enabled: AtomicBool::new(audio),
            frame_state: Mutex::new(FrameState::new()),
            video_worker: Arc::new((Mutex::new(VideoWorkerState::new()), Condvar::new())),
        })
    }

    #[inline]
    fn vgen(&self) -> u64 {
        self.vgen.load(Ordering::Acquire)
    }

    #[inline]
    fn is_reverse(&self) -> bool {
        self.backend == ViewerBackend::ReverseClient
    }

    #[inline]
    fn forward_device_id(&self) -> Option<&str> {
        match &self.key {
            ViewerKey::Forward(id) => Some(id.as_str()),
            ViewerKey::Reverse => None,
        }
    }

    #[inline]
    fn is_named_forward(&self) -> bool {
        matches!(&self.key, ViewerKey::Forward(id) if !id.is_empty())
    }

    #[inline]
    fn hwnd(&self) -> isize {
        self.hwnd.load(Ordering::Acquire)
    }

    #[inline]
    fn is_closing_or_cancelled(&self) -> bool {
        self.closing.load(Ordering::Acquire) || self.cancel_launch.load(Ordering::Acquire)
    }

    #[inline]
    fn is_active_open(&self) -> bool {
        self.hwnd() != 0 && !self.is_closing_or_cancelled()
    }

    /// Filter out late frames/status/disconnect notifications arriving from an older TCP session
    /// after the same laptop has already reconnected with a newer monotonic `session_id`.
    #[inline]
    fn accepts_session_event(&self, session_id: u32) -> bool {
        if session_id == 0 {
            return true;
        }
        let cur = self.bound_sid.load(Ordering::Acquire);
        if cur == 0 {
            let _ = self
                .bound_sid
                .compare_exchange(0, session_id, Ordering::AcqRel, Ordering::Acquire);
            return true;
        }
        if session_id > cur {
            let _ = self.bound_sid.fetch_max(session_id, Ordering::AcqRel);
            return true;
        }
        session_id == cur
    }

    #[inline]
    fn stream_fps(&self) -> u8 {
        self.stream_fps.load(Ordering::Relaxed)
    }

    fn refresh_stream_fps(&self, hwnd: isize) -> bool {
        if hwnd == 0 {
            return false;
        }
        let fps = stream_fps_for_refresh(win32::monitor_refresh_hz_for_window(hwnd).unwrap_or(60));
        self.stream_fps.swap(fps, Ordering::Relaxed) != fps
    }

    #[inline]
    fn current_quality(&self) -> u8 {
        if self.is_reverse() {
            REVERSE_QUALITY.load(Ordering::Acquire)
        } else {
            self.desired_quality.load(Ordering::Acquire)
        }
    }

    #[inline]
    fn is_audio_enabled(&self) -> bool {
        if self.is_reverse() {
            REVERSE_AUDIO_ENABLED.load(Ordering::Acquire)
        } else {
            self.audio_enabled.load(Ordering::Acquire)
        }
    }

    #[inline]
    fn is_connected(&self) -> bool {
        match &self.key {
            ViewerKey::Forward(dev_id) => {
                !dev_id.is_empty() && server::is_device_connected(dev_id)
            }
            ViewerKey::Reverse => client::is_reverse_control_active(),
        }
    }

    fn current_sleep_mode(&self) -> SleepOverlayMode {
        self.frame_state
            .lock()
            .map(|st| st.sleep_mode)
            .unwrap_or(SleepOverlayMode::Awake)
    }

    fn request_keyframe(&self) {
        match &self.key {
            ViewerKey::Forward(dev_id) => {
                if !dev_id.is_empty() && server::is_device_connected(dev_id) {
                    let _ = server::request_screen_stream_for_device(
                        dev_id,
                        true,
                        self.stream_fps(),
                        true,
                        self.current_quality(),
                    );
                }
            }
            ViewerKey::Reverse => {
                if client::is_reverse_control_active() {
                    let _ = client::send_reverse_request_keyframe();
                }
            }
        }
    }

    fn request_fps_update(&self, fps: u8) {
        match &self.key {
            ViewerKey::Forward(dev_id) => {
                if !dev_id.is_empty() && server::is_device_connected(dev_id) {
                    let _ = server::request_screen_stream_for_device(
                        dev_id,
                        true,
                        fps,
                        false,
                        self.current_quality(),
                    );
                }
            }
            ViewerKey::Reverse => {
                if client::is_reverse_control_active() {
                    let mon = reverse_meta()
                        .lock()
                        .map(|m| m.monitor_index as u8)
                        .unwrap_or(0);
                    let _ = client::send_reverse_screen_ctl(
                        true,
                        false,
                        self.current_quality(),
                        self.is_audio_enabled(),
                        fps,
                        mon,
                    );
                }
            }
        }
    }
}

/// Global strict lock order:
/// `DESKTOP_AUDIO_OWNER_LOCK -> VIEWERS -> HWND_TO_VIEWER -> FOCUSED_WRITE_LOCK`.
/// NEVER call Win32 APIs, `server::*`, or per-instance mutexes while holding any of these locks!
static VIEWERS: OnceLock<Mutex<HashMap<ViewerKey, Arc<ViewerInstance>>>> = OnceLock::new();
static HWND_TO_VIEWER: OnceLock<Mutex<HashMap<isize, Arc<ViewerInstance>>>> = OnceLock::new();
static DESKTOP_AUDIO_OWNER: OnceLock<Mutex<Option<String>>> = OnceLock::new();
static FOCUSED_WRITE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static LEGACY_DEFAULT_INST: OnceLock<Arc<ViewerInstance>> = OnceLock::new();

static ACTIVE_BACKEND: AtomicU8 = AtomicU8::new(ViewerBackend::ForwardServer as u8);
static REVERSE_CLOSE_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static REVERSE_ABORT_LAUNCH: AtomicBool = AtomicBool::new(false);
static VIEWER_GEN: AtomicU64 = AtomicU64::new(0);
static REVERSE_VIEWER_GEN: AtomicU64 = AtomicU64::new(0);
static REVERSE_LAUNCHING: AtomicBool = AtomicBool::new(false);
static REVERSE_AUDIO_ENABLED: AtomicBool = AtomicBool::new(true);
static REVERSE_QUALITY: AtomicU8 = AtomicU8::new(SCREEN_QUALITY_ORIGINAL);
static REVERSE_META: OnceLock<Mutex<ReverseViewerMeta>> = OnceLock::new();
static DEFAULT_FORWARD_QUALITY: AtomicU8 = AtomicU8::new(SCREEN_QUALITY_ORIGINAL);
static DEFAULT_FORWARD_AUDIO: AtomicBool = AtomicBool::new(true);
static DEFAULT_LAPTOP_BLANKED: AtomicBool = AtomicBool::new(false);

/// Free-slot bitmap for cascading concurrent Forward windows without overlapping.
static CASCADE_SLOTS_MASK: AtomicU32 = AtomicU32::new(0);
/// Process-wide one-time window-class registration & permanent black background brush (P2-2).
static VIEWER_CLASS_ONCE: Once = Once::new();
static VIEWER_CLASS_BG_BRUSH: AtomicIsize = AtomicIsize::new(0);

/// Lock-free seqlock snapshot of the currently focused Forward Viewer window (P0-1 / P0-2 / P1-6).
static FOCUSED_SEQ: AtomicU64 = AtomicU64::new(0);
static FOCUSED_FWD_HWND: AtomicIsize = AtomicIsize::new(0);
static FOCUSED_FWD_SID: AtomicU32 = AtomicU32::new(0);
static FOCUSED_FWD_NAMED: AtomicBool = AtomicBool::new(false);
static FOCUSED_FWD_VGEN: AtomicU64 = AtomicU64::new(0);
static FOCUSED_FWD_FULLSCREEN: AtomicBool = AtomicBool::new(false);

fn ensure_viewer_class_registered() -> isize {
    VIEWER_CLASS_ONCE.call_once(|| {
        let brush = win32::create_solid_brush(win32::rgb(0, 0, 0));
        VIEWER_CLASS_BG_BRUSH.store(brush, Ordering::Release);
        let _ = win32::register_main_window_class(VIEWER_CLASS, viewer_wnd_proc, brush);
    });
    VIEWER_CLASS_BG_BRUSH.load(Ordering::Acquire)
}

fn alloc_cascade_slot() -> u8 {
    for _ in 0..8 {
        let mask = CASCADE_SLOTS_MASK.load(Ordering::Acquire);
        let mut chosen = None;
        for slot in 0..16u8 {
            if (mask & (1u32 << slot)) == 0 {
                chosen = Some(slot);
                break;
            }
        }
        let Some(slot) = chosen else {
            return u8::MAX;
        };
        if CASCADE_SLOTS_MASK
            .compare_exchange(
                mask,
                mask | (1u32 << slot),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            return slot;
        }
    }
    u8::MAX
}

fn release_cascade_slot(slot: u8) {
    if slot < 16 {
        CASCADE_SLOTS_MASK.fetch_and(!(1u32 << slot), Ordering::AcqRel);
    }
}

fn viewers_map() -> &'static Mutex<HashMap<ViewerKey, Arc<ViewerInstance>>> {
    VIEWERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn hwnd_map() -> &'static Mutex<HashMap<isize, Arc<ViewerInstance>>> {
    HWND_TO_VIEWER.get_or_init(|| Mutex::new(HashMap::new()))
}

fn desktop_audio_owner() -> &'static Mutex<Option<String>> {
    DESKTOP_AUDIO_OWNER.get_or_init(|| Mutex::new(None))
}

fn focused_write_lock() -> &'static Mutex<()> {
    FOCUSED_WRITE_LOCK.get_or_init(|| Mutex::new(()))
}

fn legacy_default_inst() -> Arc<ViewerInstance> {
    Arc::clone(LEGACY_DEFAULT_INST.get_or_init(|| {
        ViewerInstance::new(
            ViewerKey::Forward(String::new()),
            0,
            DEFAULT_FORWARD_QUALITY.load(Ordering::Acquire),
            DEFAULT_FORWARD_AUDIO.load(Ordering::Acquire),
            false,
        )
    }))
}

fn reverse_meta() -> &'static Mutex<ReverseViewerMeta> {
    REVERSE_META.get_or_init(|| Mutex::new(ReverseViewerMeta::default()))
}

fn find_inst_by_key(key: &ViewerKey) -> Option<Arc<ViewerInstance>> {
    viewers_map().lock().ok().and_then(|m| m.get(key).cloned())
}

/// Strictly O(1) lookup by exact `ViewerKey::Forward(device_id)` without calling `server::*`
/// under `VIEWERS` lock (P1-5) and without routing named devices into an unbound placeholder (P1-3).
fn find_forward_inst(device_id: &str) -> Option<Arc<ViewerInstance>> {
    viewers_map()
        .lock()
        .ok()
        .and_then(|m| m.get(&ViewerKey::Forward(device_id.to_string())).cloned())
}

fn find_reverse_inst() -> Option<Arc<ViewerInstance>> {
    find_inst_by_key(&ViewerKey::Reverse)
}

fn all_forward_insts() -> Vec<Arc<ViewerInstance>> {
    viewers_map()
        .lock()
        .ok()
        .map(|m| {
            m.iter()
                .filter(|(k, _)| matches!(k, ViewerKey::Forward(_)))
                .map(|(_, v)| Arc::clone(v))
                .collect()
        })
        .unwrap_or_default()
}

fn all_insts() -> Vec<Arc<ViewerInstance>> {
    viewers_map()
        .lock()
        .ok()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default()
}

fn has_any_forward_slot_locked(map: &HashMap<ViewerKey, Arc<ViewerInstance>>) -> bool {
    map.keys().any(|k| matches!(k, ViewerKey::Forward(_)))
}

fn has_reverse_slot_locked(map: &HashMap<ViewerKey, Arc<ViewerInstance>>) -> bool {
    map.contains_key(&ViewerKey::Reverse) || REVERSE_LAUNCHING.load(Ordering::Acquire)
}

fn any_forward_slot_alive() -> bool {
    viewers_map()
        .lock()
        .ok()
        .is_some_and(|m| has_any_forward_slot_locked(&m))
        || (legacy_default_inst().hwnd() != 0 && !is_reverse_backend())
}

fn register_hwnd_binding(hwnd: isize, inst: &Arc<ViewerInstance>) {
    if hwnd != 0
        && let Ok(mut hm) = hwnd_map().lock()
    {
        hm.insert(hwnd, Arc::clone(inst));
    }
}

fn unregister_hwnd_binding(hwnd: isize) {
    if hwnd != 0
        && let Ok(mut hm) = hwnd_map().lock()
    {
        hm.remove(&hwnd);
    }
}

fn inst_for_hwnd(hwnd: isize) -> Arc<ViewerInstance> {
    if let Some(cur) = CUR_INST.with(|c| c.borrow().clone()) {
        let ch = cur.hwnd();
        if ch == 0 || ch == hwnd {
            return cur;
        }
    }
    if hwnd != 0
        && let Ok(hm) = hwnd_map().lock()
        && let Some(inst) = hm.get(&hwnd)
    {
        return Arc::clone(inst);
    }
    if is_reverse_backend()
        && let Some(rev) = find_reverse_inst()
    {
        return rev;
    }
    legacy_default_inst()
}

fn current_ui_inst() -> Option<Arc<ViewerInstance>> {
    CUR_INST.with(|c| c.borrow().clone())
}

fn write_focused_seqlock_locked(
    hwnd: isize,
    sid: u32,
    named: bool,
    vgen: u64,
    fullscreen: bool,
) {
    let s = FOCUSED_SEQ.load(Ordering::Relaxed);
    FOCUSED_SEQ.store(s.wrapping_add(1), Ordering::Release);
    std::sync::atomic::fence(Ordering::SeqCst);
    FOCUSED_FWD_HWND.store(hwnd, Ordering::Relaxed);
    FOCUSED_FWD_SID.store(sid, Ordering::Relaxed);
    FOCUSED_FWD_NAMED.store(named, Ordering::Relaxed);
    FOCUSED_FWD_VGEN.store(vgen, Ordering::Relaxed);
    FOCUSED_FWD_FULLSCREEN.store(fullscreen, Ordering::Relaxed);
    FOCUSED_SEQ.store(s.wrapping_add(2), Ordering::Release);
}

fn clear_focused_forward_if(hwnd: isize, vgen: u64) {
    if hwnd == 0 {
        return;
    }
    if let Ok(_g) = focused_write_lock().lock()
        && FOCUSED_FWD_HWND.load(Ordering::Relaxed) == hwnd
        && FOCUSED_FWD_VGEN.load(Ordering::Relaxed) == vgen
    {
        write_focused_seqlock_locked(0, 0, false, 0, false);
    }
}

#[cfg(test)]
fn clear_focused_forward_unconditional() {
    if let Ok(_g) = focused_write_lock().lock() {
        write_focused_seqlock_locked(0, 0, false, 0, false);
    }
}

fn update_focused_sid_if(hwnd: isize, vgen: u64, new_sid: u32) {
    if hwnd == 0 {
        return;
    }
    if let Ok(_g) = focused_write_lock().lock()
        && FOCUSED_FWD_HWND.load(Ordering::Relaxed) == hwnd
        && FOCUSED_FWD_VGEN.load(Ordering::Relaxed) == vgen
    {
        let named = FOCUSED_FWD_NAMED.load(Ordering::Relaxed);
        let fs = FOCUSED_FWD_FULLSCREEN.load(Ordering::Relaxed);
        write_focused_seqlock_locked(hwnd, new_sid, named, vgen, fs);
    }
}

fn update_focused_fullscreen_if(hwnd: isize, vgen: u64, fullscreen: bool) {
    if hwnd == 0 {
        return;
    }
    if let Ok(_g) = focused_write_lock().lock()
        && FOCUSED_FWD_HWND.load(Ordering::Relaxed) == hwnd
        && FOCUSED_FWD_VGEN.load(Ordering::Relaxed) == vgen
    {
        let sid = FOCUSED_FWD_SID.load(Ordering::Relaxed);
        let named = FOCUSED_FWD_NAMED.load(Ordering::Relaxed);
        write_focused_seqlock_locked(hwnd, sid, named, vgen, fullscreen);
    }
}

fn sync_focused_forward_atoms(inst: &ViewerInstance, hwnd: isize, active: bool) {
    if inst.backend != ViewerBackend::ForwardServer || hwnd == 0 {
        return;
    }
    let vgen = inst.vgen();
    if active && !inst.is_closing_or_cancelled() {
        let named = inst.is_named_forward();
        let sid = match inst.forward_device_id() {
            Some(dev_id) if !dev_id.is_empty() => {
                let s = server::session_id_for_device(dev_id).unwrap_or(0);
                if s != 0 {
                    inst.bound_sid.store(s, Ordering::Release);
                }
                s
            }
            _ => 0,
        };
        let fs = inst.fullscreen_active.load(Ordering::Acquire);
        if let Ok(_g) = focused_write_lock().lock() {
            write_focused_seqlock_locked(hwnd, sid, named, vgen, fs);
        }
    } else {
        clear_focused_forward_if(hwnd, vgen);
    }
}

#[inline]
fn active_backend() -> ViewerBackend {
    if let Some(cur) = current_ui_inst() {
        return cur.backend;
    }
    ViewerBackend::from_u8(ACTIVE_BACKEND.load(Ordering::Acquire))
}

#[inline]
fn is_reverse_backend() -> bool {
    active_backend() == ViewerBackend::ReverseClient
}

fn build_forward_device_chips(
    current_device_id: Option<&str>,
) -> (Vec<QuickDeviceChip>, Vec<(String, String)>) {
    let cards = server::device_cards();
    let mut online = Vec::new();
    let mut offline_wake = Vec::new();
    for c in cards {
        let display_name = if !c.alias.trim().is_empty() {
            c.alias.trim().to_string()
        } else {
            c.name
        };
        if c.online {
            let is_this = match current_device_id {
                Some(id) if !id.is_empty() => c.id == id,
                _ => c.active,
            };
            online.push(QuickDeviceChip {
                id: c.id,
                display_name,
                is_wan: c.is_wan,
                blanked: c.blanked,
                active: is_this,
                hotkey_slot: c.hotkey_slot,
                rtt_ms: c.rtt_ms,
            });
        } else if c.can_wake {
            offline_wake.push((c.id, display_name));
        }
    }
    (online, offline_wake)
}

fn build_reverse_bar_spec() -> ReverseBarSpec {
    let m = reverse_meta()
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    ReverseBarSpec {
        host_name: if m.host_name.trim().is_empty() {
            if is_zh() { "台式机".into() } else { "Desktop".into() }
        } else {
            m.host_name
        },
        quality_wire: current_quality(),
        audio_enabled: is_audio_enabled(),
        monitor_index: m.monitor_index,
        monitor_count: m.monitor_count.max(1),
        secure_desk: m.secure_desk,
        remaining_sec: m.remaining_sec,
    }
}

/// Pull latest Host metadata & countdown from `crate::client::client_reverse_snapshot()`.
/// Returns `(is_active, newly_triggered_uipi_warn)`.
fn sync_reverse_meta_from_client() -> (bool, bool) {
    let snap = client::client_reverse_snapshot();
    let is_active = snap.phase == ReverseClientPhase::Active;
    let mut newly_uipi = false;
    if let Ok(mut m) = reverse_meta().lock() {
        if !snap.host_name.trim().is_empty() {
            m.host_name = snap.host_name.clone();
        }
        if let Some(a) = snap.active {
            let lease_changed = m.lease_id != a.lease_id;
            m.lease_id = a.lease_id;
            m.monitor_index = a.monitor_index as u32;
            m.monitor_count = (a.monitor_count as u32).max(1);
            m.secure_desk = a.secure_desk;
            if a.uipi_warn && (!m.uipi_warn || lease_changed) {
                newly_uipi = true;
            }
            m.uipi_warn = a.uipi_warn;
            m.remaining_sec = if a.remaining_sec > 0 {
                Some(a.remaining_sec)
            } else {
                None
            };
            REVERSE_AUDIO_ENABLED.store(a.audio_streaming, Ordering::Release);
        } else {
            m.monitor_count = (snap.host_monitor_count as u32).max(1);
            m.remaining_sec = None;
        }
    }
    (is_active, newly_uipi)
}

fn apply_reverse_host_meta(lease_id: u64, active_monitor: u8, flags: u8, monitor_count: u32) -> bool {
    let secure_desk = (flags & HOST_META_SECURE_DESK) != 0;
    let uipi_warn = (flags & HOST_META_UIPI_WARN) != 0;
    let mut newly_uipi = false;
    if let Ok(mut m) = reverse_meta().lock() {
        let lease_changed = lease_id != 0 && m.lease_id != lease_id;
        if lease_id != 0 {
            m.lease_id = lease_id;
        }
        m.monitor_count = monitor_count.max(1);
        m.monitor_index = (active_monitor as u32).min(m.monitor_count.saturating_sub(1));
        m.secure_desk = secure_desk;
        if uipi_warn && (!m.uipi_warn || lease_changed) {
            newly_uipi = true;
        }
        m.uipi_warn = uipi_warn;
    }
    newly_uipi
}
/// `59` (59.94 Hz) -> `60`, `119` -> `120`, high-refresh panels capped at the 120 fps capture limit.
fn stream_fps_for_refresh(hz: u32) -> u8 {
    let hz = if hz % 10 == 9 { hz + 1 } else { hz };
    hz.clamp(30, 120) as u8
}

/// Re-query the monitor hosting the active/current Viewer (if open) and return its matched FPS cap.
pub fn current_stream_fps() -> u8 {
    if let Some(cur) = current_ui_inst() {
        let h = cur.hwnd();
        if h != 0 {
            let _ = cur.refresh_stream_fps(h);
        }
        return cur.stream_fps();
    }
    if let Some(snap) = focused_forward_snapshot()
        && let Ok(hm) = hwnd_map().lock()
        && let Some(inst) = hm.get(&snap.hwnd).cloned()
    {
        drop(hm);
        let _ = inst.refresh_stream_fps(snap.hwnd);
        return inst.stream_fps();
    }
    if let Some(inst) = all_insts().into_iter().find(|i| i.is_active_open()) {
        let h = inst.hwnd();
        let _ = inst.refresh_stream_fps(h);
        return inst.stream_fps();
    }
    60
}

/// Return the monitor-matched stream FPS cap for a specific device's open Viewer window.
pub fn stream_fps_for_device(device_id: &str) -> u8 {
    if let Some(inst) = find_forward_inst(device_id) {
        let h = inst.hwnd();
        if h != 0 {
            let _ = inst.refresh_stream_fps(h);
        }
        return inst.stream_fps();
    }
    current_stream_fps()
}

/// Return the desired quality tier (`SCREEN_QUALITY_*`) for a specific device's Viewer window.
pub fn quality_for_device(device_id: &str) -> u8 {
    if let Some(inst) = find_forward_inst(device_id) {
        return inst.current_quality();
    }
    if !device_id.is_empty()
        && let Some(q) = config::runtime_snapshot()
            .find_device_profile(device_id)
            .and_then(|p| p.quality.map(|q| q.to_wire()))
    {
        return q;
    }
    DEFAULT_FORWARD_QUALITY.load(Ordering::Acquire)
}

/// Return whether desktop audio is enabled for a specific device's Viewer window.
pub fn is_audio_enabled_for_device(device_id: &str) -> bool {
    if let Some(inst) = find_forward_inst(device_id) {
        return inst.is_audio_enabled();
    }
    DEFAULT_FORWARD_AUDIO.load(Ordering::Acquire)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SleepOverlayMode {
    Awake,
    DisplayOff,
    Sleeping,
    Waking(Instant),
}

impl SleepOverlayMode {
    fn is_overlay_active(self) -> bool {
        !matches!(self, Self::Awake)
    }
}

struct IncomingVideoFrame {
    width: u16,
    height: u16,
    codec: u8,
    keyframe: bool,
    data: Vec<u8>,
}

struct VideoWorkerState {
    worker_gen: u64,
    /// Monotonic child-surface generation paired with `detach_waiters` (P1-9 reentrancy safety).
    child_gen: u64,
    target_hwnd: isize,
    resize_req: Option<(u32, u32)>,
    repaint_req: bool,
    /// Set by the vsync pacer once per display refresh (present exactly one queued frame).
    vsync_tick: bool,
    /// Timestamp of most recent incoming H.264 packet (lets the pacer drop to 0% CPU when idle).
    last_video_at: Option<Instant>,
    /// Shared list of waiters for the current SwapChain detach cycle (never drops a reentrant waiter!).
    detach_waiters: Vec<mpsc::Sender<()>>,
    stop: bool,
    frames: VecDeque<IncomingVideoFrame>,
    awaiting_keyframe: bool,
    last_idr_req: Option<Instant>,
}

impl VideoWorkerState {
    fn new() -> Self {
        Self {
            worker_gen: 0,
            child_gen: 0,
            target_hwnd: 0,
            resize_req: None,
            repaint_req: false,
            vsync_tick: false,
            last_video_at: None,
            detach_waiters: Vec::new(),
            stop: false,
            frames: VecDeque::with_capacity(16),
            awaiting_keyframe: true,
            last_idr_req: None,
        }
    }
}

struct FrameState {
    decoder: TileDecoder,
    frame_gen: u64,
    pending_dirty: Option<DirtyBounds>,
    need_full_upload: bool,
    /// True 1-second sliding window of frame arrival timestamps (instant live FPS readout!).
    frame_times: VecDeque<Instant>,
    connected: bool,
    video_mode: bool,
    video_w: u16,
    video_h: u16,
    hw_video_accel: bool,
    sleep_mode: SleepOverlayMode,
    sleep_since: Option<Instant>,
    transfer_banner: Option<(String, Instant)>,
}

impl FrameState {
    fn new() -> Self {
        Self {
            decoder: TileDecoder::new(),
            frame_gen: 0,
            pending_dirty: None,
            need_full_upload: true,
            frame_times: VecDeque::with_capacity(140),
            connected: false,
            video_mode: false,
            video_w: 0,
            video_h: 0,
            hw_video_accel: false,
            sleep_mode: SleepOverlayMode::Awake,
            sleep_since: None,
            transfer_banner: None,
        }
    }

    fn record_frame(&mut self) {
        let now = Instant::now();
        self.frame_times.push_back(now);
        self.prune_frame_times(now);
    }

    fn prune_frame_times(&mut self, now: Instant) {
        let one_sec = Duration::from_secs(1);
        while let Some(&front) = self.frame_times.front() {
            if now.duration_since(front) > one_sec {
                self.frame_times.pop_front();
            } else {
                break;
            }
        }
    }
}

struct ViewerUiLocal {
    viewer_gen: u64,
    active: bool,
    was_maximized: bool,
    style: u32,
    rect: win32::RECT,
    placement: Option<win32::WindowPlacement>,
    buttons_down: u8,
    tracking_leave: bool,
    /// Separate upload generations for D2D vs GDI fallback so a failed D2D paint never skips GDI upload (P2-3).
    d2d_uploaded_gen: u64,
    gdi_uploaded_gen: u64,
    high_quality_next: bool,
    last_sent_norm: Option<(u16, u16)>,
    video_hwnd: isize,
    /// Child HWNDs hidden after a detach timeout; destroyed safely after worker exit (P1-9).
    pending_orphan_children: Vec<isize>,
    video_bg_brush: isize,
    d2d: Option<D2dViewerRenderer>,
    d2d_tried: bool,
    gdi_fallback: Option<win32::ViewerRenderer>,
    cached_title: String,
    hovered_action: Option<TitleBarAction>,
    pressed_action: Option<TitleBarAction>,
    window_active: bool,
}

impl Default for ViewerUiLocal {
    fn default() -> Self {
        Self {
            viewer_gen: 0,
            active: false,
            was_maximized: false,
            style: win32::WS_OVERLAPPEDWINDOW | win32::WS_CLIPCHILDREN,
            rect: win32::RECT::default(),
            placement: None,
            buttons_down: 0,
            tracking_leave: false,
            d2d_uploaded_gen: 0,
            gdi_uploaded_gen: 0,
            high_quality_next: true,
            last_sent_norm: None,
            video_hwnd: 0,
            pending_orphan_children: Vec::new(),
            video_bg_brush: 0,
            d2d: None,
            d2d_tried: false,
            gdi_fallback: None,
            cached_title: "RustKVM Remote Desktop".to_string(),
            hovered_action: None,
            pressed_action: None,
            window_active: true,
        }
    }
}

/// Presentation lead time before the next vblank (DWM must receive the frame before it composes).
/// Override with `RK_PACE_MARGIN_MS` (1..=12); disable pacing entirely with `RK_NO_PACING`.
fn pace_margin() -> Duration {
    let ms = std::env::var("RK_PACE_MARGIN_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(3)
        .clamp(1, 12);
    Duration::from_millis(ms)
}

fn precise_sleep_until(target: Instant, stop_flag: &AtomicBool) {
    loop {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        let now = Instant::now();
        if now >= target {
            break;
        }
        let rem = target - now;
        // HighResTimerGuard sets 0.5ms Windows timer resolution, so sleeping down to 600us keeps
        // sub-0.1ms tick accuracy while trimming active spin time by 60%.
        if rem > Duration::from_micros(600) {
            thread::sleep((rem - Duration::from_micros(500)).min(Duration::from_millis(4)));
        } else {
            std::hint::spin_loop();
        }
    }
}

/// Per-window display-refresh pacer: checks video activity BEFORE waiting for vblank (0% CPU
/// when idle across arbitrarily many concurrent windows, P2-6), then waits for the vblank of the
/// monitor hosting THIS window (`IDXGIOutput::WaitForVBlank`) and fires one tick `margin` early.
fn run_vsync_pacer(inst: Arc<ViewerInstance>, vgen: u64, stop_flag: Arc<AtomicBool>) {
    let _timer = win32::HighResTimerGuard::acquire();
    win32::boost_current_thread_priority();
    let disabled = std::env::var_os("RK_NO_PACING").is_some();
    let margin = pace_margin();
    let worker = Arc::clone(&inst.video_worker);
    let mut waiter: Option<crate::hw_dec::VblankWaiter> = None;
    let mut period = Duration::from_micros(16_683);
    let mut last_vb: Option<Instant> = None;
    let mut last_mon_check = Instant::now() - Duration::from_secs(1);
    let mut failures = 0u32;
    loop {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        let (stop, hwnd, idle) = {
            let Ok(st) = worker.0.lock() else {
                break;
            };
            let stale_gen = st.worker_gen != 0 && st.worker_gen != vgen;
            if stop_flag.load(Ordering::Acquire) || st.stop || stale_gen {
                (true, 0, true)
            } else {
                let recently_active = st
                    .last_video_at
                    .is_some_and(|t| t.elapsed() < Duration::from_millis(250));
                if disabled
                    || st.target_hwnd == 0
                    || !recently_active
                    || inst.current_sleep_mode().is_overlay_active()
                {
                    if inst.video_worker_gen.load(Ordering::Acquire) == vgen {
                        inst.pacer_active.store(false, Ordering::Release);
                    }
                    // Sleep on condvar with bounded timeout so incoming packets or shutdown wake immediately!
                    let _ = worker.1.wait_timeout(st, Duration::from_millis(120));
                    (false, 0, true)
                } else {
                    (false, st.target_hwnd, false)
                }
            }
        };
        if stop {
            break;
        }
        if idle || hwnd == 0 {
            if disabled || hwnd == 0 || inst.current_sleep_mode().is_overlay_active() {
                waiter = None;
                last_vb = None;
            }
            continue;
        }
        if waiter.is_none() || last_mon_check.elapsed() >= Duration::from_millis(500) {
            last_mon_check = Instant::now();
            let hmon = win32::monitor_handle_for_window(hwnd);
            if waiter.as_ref().map(|w| w.hmonitor) != Some(hmon) {
                waiter = crate::hw_dec::VblankWaiter::for_monitor(hmon);
                last_vb = None;
                if let Some(hz) = win32::monitor_refresh_hz_for_window(hwnd) {
                    // 59 / 119 Hz modes are really 59.94 / 119.88 Hz (NTSC 1000/1001 timing).
                    let exact = if hz % 10 == 9 {
                        (hz + 1) as f64 * 1000.0 / 1001.0
                    } else {
                        hz as f64
                    };
                    period = Duration::from_secs_f64(1.0 / exact.max(24.0));
                }
            }
        }
        let Some(w) = waiter.as_ref() else {
            if inst.video_worker_gen.load(Ordering::Acquire) == vgen {
                inst.pacer_active.store(false, Ordering::Release);
            }
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        if !w.wait() {
            failures += 1;
            if failures >= 5 {
                waiter = None;
                failures = 0;
            }
            if inst.video_worker_gen.load(Ordering::Acquire) == vgen {
                inst.pacer_active.store(false, Ordering::Release);
            }
            thread::sleep(Duration::from_millis(5));
            continue;
        }
        failures = 0;
        let t_v = Instant::now();
        if let Some(prev) = last_vb {
            let iv = t_v - prev;
            if iv < period / 2 {
                thread::sleep(Duration::from_millis(1));
                continue;
            }
            if iv < period * 3 / 2 {
                period = period.mul_f64(0.95) + iv.mul_f64(0.05);
            }
        }
        last_vb = Some(t_v);
        if inst.video_worker_gen.load(Ordering::Acquire) == vgen {
            inst.pacer_active.store(true, Ordering::Release);
        }
        let eff_margin = margin.min(period / 3);
        precise_sleep_until(t_v + period.saturating_sub(eff_margin), &stop_flag);
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        if let Ok(mut st) = worker.0.lock() {
            if st.stop || (st.worker_gen != 0 && st.worker_gen != vgen) {
                break;
            }
            st.vsync_tick = true;
            worker.1.notify_all();
        }
    }
    if inst.video_worker_gen.load(Ordering::Acquire) == vgen {
        inst.pacer_active.store(false, Ordering::Release);
    }
}

/// Load persisted default audio preference without re-writing `rust-kvm.ini`.
pub fn load_audio_pref(enable: bool) {
    DEFAULT_FORWARD_AUDIO.store(enable, Ordering::Release);
}

/// Returns whether remote audio sync is enabled for the active viewer window / backend.
pub fn is_audio_enabled() -> bool {
    if let Some(cur) = current_ui_inst() {
        return cur.is_audio_enabled();
    }
    if is_reverse_backend() {
        REVERSE_AUDIO_ENABLED.load(Ordering::Acquire)
    } else {
        if let Some(snap) = focused_forward_snapshot()
            && let Ok(hm) = hwnd_map().lock()
            && let Some(inst) = hm.get(&snap.hwnd)
        {
            return inst.is_audio_enabled();
        }
        if let Some(active) = server::active_device_info()
            && let Some(inst) = find_forward_inst(&active.id)
        {
            return inst.is_audio_enabled();
        }
        DEFAULT_FORWARD_AUDIO.load(Ordering::Acquire)
    }
}

/// Release single-source desktop audio ownership if `device_id` currently owns it.
fn release_desktop_audio_owner(device_id: &str) {
    if let Ok(mut owner) = desktop_audio_owner().lock()
        && owner.as_deref() == Some(device_id)
    {
        *owner = None;
    }
}

/// Serialized radio-button single-source audio switch across all concurrent forward Viewer windows
/// so concurrent launches or toggles NEVER mix audio into Desktop speakers (P1-14)!
fn set_audio_enabled_for_inst(inst: &Arc<ViewerInstance>, enable: bool, persist_default: bool) {
    if inst.is_reverse() {
        REVERSE_AUDIO_ENABLED.store(enable, Ordering::Release);
        inst.audio_enabled.store(enable, Ordering::Release);
        let _ = client::send_reverse_set_audio(enable);
        let hwnd = inst.hwnd();
        if hwnd != 0 {
            unsafe {
                let _ = win32::PostMessageW(hwnd, WM_APP_REFRESH_TITLEBAR, 0, 0);
            }
        }
        return;
    }

    let my_dev_id = inst.forward_device_id().unwrap_or("").to_string();
    let mut muted_others: Vec<(String, isize)> = Vec::new();
    {
        // Strict lock order: `DESKTOP_AUDIO_OWNER -> VIEWERS`, NO `server::*` or Win32 calls inside!
        let Ok(mut owner) = desktop_audio_owner().lock() else {
            return;
        };
        if enable {
            if let Ok(map) = viewers_map().lock() {
                for (k, other) in map.iter() {
                    if let ViewerKey::Forward(oid) = k
                        && other.key != inst.key
                        && other.audio_enabled.swap(false, Ordering::AcqRel)
                    {
                        muted_others.push((oid.clone(), other.hwnd()));
                    }
                }
            }
            inst.audio_enabled.store(true, Ordering::Release);
            *owner = Some(my_dev_id.clone());
        } else {
            inst.audio_enabled.store(false, Ordering::Release);
            if owner.as_deref() == Some(my_dev_id.as_str()) {
                *owner = None;
            }
        }
    }

    // Apply network & UI notifications strictly outside registry locks
    for (oid, oh) in muted_others {
        if !oid.is_empty() {
            let _ = server::set_laptop_audio_for_device(&oid, false);
        }
        if oh != 0 {
            unsafe {
                let _ = win32::PostMessageW(oh, WM_APP_REFRESH_TITLEBAR, 0, 0);
            }
        }
    }

    if persist_default {
        DEFAULT_FORWARD_AUDIO.store(enable, Ordering::Release);
        let _ = config::update_runtime_settings(true, |cfg| {
            cfg.remote_audio = enable;
        });
    }
    let hwnd = inst.hwnd();
    if hwnd != 0 {
        if !my_dev_id.is_empty() {
            let _ = server::set_laptop_audio_for_device(&my_dev_id, enable);
        }
        unsafe {
            let _ = win32::PostMessageW(hwnd, WM_APP_REFRESH_TITLEBAR, 0, 0);
        }
    }
}

/// Enable or disable remote WASAPI audio sync, persisting safely via `update_runtime_settings`
/// (Forward mode) or updating the live reverse-control stream (Reverse mode).
pub fn set_audio_enabled(enable: bool) {
    if let Some(cur) = current_ui_inst() {
        set_audio_enabled_for_inst(&cur, enable, !cur.is_reverse());
        return;
    }
    if is_reverse_backend() {
        REVERSE_AUDIO_ENABLED.store(enable, Ordering::Release);
        let _ = client::send_reverse_set_audio(enable);
        if let Some(rev) = find_reverse_inst() {
            rev.audio_enabled.store(enable, Ordering::Release);
            let h = rev.hwnd();
            if h != 0 {
                unsafe {
                    let _ = win32::PostMessageW(h, WM_APP_REFRESH_TITLEBAR, 0, 0);
                }
            }
        }
        return;
    }
    DEFAULT_FORWARD_AUDIO.store(enable, Ordering::Release);
    let _ = config::update_runtime_settings(true, |cfg| {
        cfg.remote_audio = enable;
    });
    let target = focused_forward_snapshot()
        .and_then(|snap| hwnd_map().lock().ok().and_then(|hm| hm.get(&snap.hwnd).cloned()))
        .or_else(|| {
            server::active_device_info().and_then(|d| find_forward_inst(&d.id))
        })
        .or_else(|| all_forward_insts().into_iter().find(|i| i.is_active_open()));
    if let Some(inst) = target {
        set_audio_enabled_for_inst(&inst, enable, false);
    }
}

/// Toggle remote WASAPI audio sync ON/OFF and return the new state.
pub fn toggle_audio_enabled() -> bool {
    let next = !is_audio_enabled();
    set_audio_enabled(next);
    next
}

/// Update viewer title indicator when a specific laptop's Privacy Blank Screen toggles ON/OFF,
/// filtering stale events from superseded TCP sessions (P1-13).
pub fn on_device_blank_state_session(device_id: &str, session_id: u32, blanked: bool) {
    if let Some(inst) = find_forward_inst(device_id) {
        if !inst.accepts_session_event(session_id) {
            return;
        }
        let prev = inst.laptop_blanked.swap(blanked, Ordering::AcqRel);
        let hwnd = inst.hwnd();
        if hwnd != 0 && prev != blanked {
            unsafe {
                let _ = win32::PostMessageW(hwnd, WM_APP_REFRESH_TITLEBAR, 0, 0);
            }
        }
    }
}

/// Update viewer title indicator when a specific laptop's Privacy Blank Screen toggles ON/OFF.
pub fn on_device_blank_state(device_id: &str, blanked: bool) {
    on_device_blank_state_session(device_id, 0, blanked);
}

/// Legacy single-device hook: update active laptop's Privacy Blank Screen indicator.
pub fn on_laptop_blank_state(blanked: bool) {
    let prev = DEFAULT_LAPTOP_BLANKED.swap(blanked, Ordering::AcqRel);
    if is_reverse_backend() {
        return;
    }
    if let Some(active) = server::active_device_info() {
        on_device_blank_state(&active.id, blanked);
        return;
    }
    if let Some(inst) = find_inst_by_key(&ViewerKey::Forward(String::new())) {
        let iprev = inst.laptop_blanked.swap(blanked, Ordering::AcqRel);
        let hwnd = inst.hwnd();
        if hwnd != 0 && (prev != blanked || iprev != blanked) {
            unsafe {
                let _ = win32::PostMessageW(hwnd, WM_APP_REFRESH_TITLEBAR, 0, 0);
            }
        }
    }
}

/// Immediately repaint custom title bars across all open Viewer windows (e.g. device list or language changed).
pub fn refresh_titlebar() {
    for inst in all_insts() {
        let hwnd = inst.hwnd();
        if hwnd != 0 {
            unsafe {
                let _ = win32::PostMessageW(hwnd, WM_APP_REFRESH_TITLEBAR, 0, 0);
            }
        }
    }
}

fn notify_wake_initiated_for_inst(inst: &ViewerInstance) {
    if inst.is_reverse() {
        return;
    }
    let mut should_repaint = false;
    if let Ok(mut st) = inst.frame_state.lock()
        && (st.sleep_mode.is_overlay_active() || !st.connected)
    {
        st.sleep_mode = SleepOverlayMode::Waking(Instant::now());
        st.sleep_since = None;
        should_repaint = true;
    }
    if should_repaint {
        let hwnd = inst.hwnd();
        if hwnd != 0 {
            unsafe {
                let _ = win32::PostMessageW(hwnd, WM_APP_CONN_CHANGED, 1, 0);
            }
        }
    }
}

/// Switch Viewer sleep screen into active `Waking` state when user clicks Wake from title bar or Settings.
pub fn notify_wake_initiated() {
    if let Some(cur) = current_ui_inst() {
        notify_wake_initiated_for_inst(&cur);
        return;
    }
    if is_reverse_backend() {
        return;
    }
    if let Some(active) = server::active_device_info()
        && let Some(inst) = find_forward_inst(&active.id)
    {
        notify_wake_initiated_for_inst(&inst);
        return;
    }
    for inst in all_forward_insts() {
        notify_wake_initiated_for_inst(&inst);
    }
}

/// Returns the active remote desktop quality (`SCREEN_QUALITY_*`).
pub fn current_quality() -> u8 {
    if let Some(cur) = current_ui_inst() {
        return cur.current_quality();
    }
    if is_reverse_backend() {
        REVERSE_QUALITY.load(Ordering::Acquire)
    } else {
        if let Some(snap) = focused_forward_snapshot()
            && let Ok(hm) = hwnd_map().lock()
            && let Some(inst) = hm.get(&snap.hwnd)
        {
            return inst.current_quality();
        }
        DEFAULT_FORWARD_QUALITY.load(Ordering::Acquire)
    }
}

fn set_transfer_banner_for_inst(inst: &ViewerInstance, msg: String, ttl_secs: u64) {
    if let Ok(mut st) = inst.frame_state.lock() {
        st.transfer_banner = Some((msg, Instant::now() + Duration::from_secs(ttl_secs)));
    }
    let hwnd = inst.hwnd();
    if hwnd != 0 {
        unsafe {
            let _ = win32::PostMessageW(hwnd, WM_APP_REFRESH_TITLEBAR, 0, 0);
        }
    }
}

/// Show a temporary status notice right in the active/current Viewer title bar.
pub fn set_transfer_banner(msg: String, ttl_secs: u64) {
    if let Some(cur) = current_ui_inst() {
        set_transfer_banner_for_inst(&cur, msg, ttl_secs);
        return;
    }
    if is_reverse_backend()
        && let Some(rev) = find_reverse_inst()
    {
        set_transfer_banner_for_inst(&rev, msg, ttl_secs);
        return;
    }
    if let Some(snap) = focused_forward_snapshot()
        && let Ok(hm) = hwnd_map().lock()
        && let Some(inst) = hm.get(&snap.hwnd).cloned()
    {
        drop(hm);
        set_transfer_banner_for_inst(&inst, msg, ttl_secs);
        return;
    }
    if let Some(inst) = all_insts().into_iter().find(|i| i.is_active_open()) {
        set_transfer_banner_for_inst(&inst, msg, ttl_secs);
    }
}

fn set_quality_for_inst(inst: &ViewerInstance, quality_wire: u8) {
    if inst.is_reverse() {
        let prev = REVERSE_QUALITY.swap(quality_wire, Ordering::AcqRel);
        inst.desired_quality.store(quality_wire, Ordering::Release);
        let hwnd = inst.hwnd();
        if hwnd != 0 && prev != quality_wire {
            inst.refresh_stream_fps(hwnd);
            if client::is_reverse_control_active() {
                let _ = client::send_reverse_set_quality(quality_wire);
            }
            unsafe {
                let _ = win32::PostMessageW(hwnd, WM_APP_REFRESH_TITLEBAR, 0, 0);
            }
        }
        return;
    }
    let prev = inst.desired_quality.swap(quality_wire, Ordering::AcqRel);
    let hwnd = inst.hwnd();
    if hwnd != 0 && prev != quality_wire {
        inst.refresh_stream_fps(hwnd);
        if let Some(dev_id) = inst.forward_device_id()
            && !dev_id.is_empty()
            && server::is_device_connected(dev_id)
        {
            let _ = server::request_screen_stream_for_device(
                dev_id,
                true,
                inst.stream_fps(),
                true,
                quality_wire,
            );
        }
        unsafe {
            let _ = win32::PostMessageW(hwnd, WM_APP_CONN_CHANGED, 1, 0);
        }
    }
}

/// Update ONLY the global default quality for newly opened Forward Viewer windows WITHOUT
/// overwriting per-device custom quality on already-open windows (P1-18).
#[allow(dead_code)]
pub fn set_default_quality(quality_wire: u8) {
    DEFAULT_FORWARD_QUALITY.store(quality_wire, Ordering::Release);
}

/// Update desired remote desktop quality (`Original` / `2K` / `1K`) and live-switch open viewer(s).
/// When called from inside a specific Viewer window's UI thread (e.g. `titlebar::show_quality_popup`),
/// updates ONLY that window; when called externally, updates global default and open windows without
/// clobbering devices with explicit `DeviceProfile` quality overrides.
pub fn set_quality(quality_wire: u8) {
    if let Some(cur) = current_ui_inst() {
        if !cur.is_reverse() {
            DEFAULT_FORWARD_QUALITY.store(quality_wire, Ordering::Release);
        }
        set_quality_for_inst(&cur, quality_wire);
        return;
    }
    if is_reverse_backend() {
        let prev = REVERSE_QUALITY.swap(quality_wire, Ordering::AcqRel);
        if let Some(rev) = find_reverse_inst() {
            rev.desired_quality.store(quality_wire, Ordering::Release);
            let h = rev.hwnd();
            if h != 0 && prev != quality_wire {
                rev.refresh_stream_fps(h);
                if client::is_reverse_control_active() {
                    let _ = client::send_reverse_set_quality(quality_wire);
                }
                unsafe {
                    let _ = win32::PostMessageW(h, WM_APP_REFRESH_TITLEBAR, 0, 0);
                }
            }
        }
        return;
    }
    DEFAULT_FORWARD_QUALITY.store(quality_wire, Ordering::Release);
    let snap = config::runtime_snapshot();
    for inst in all_forward_insts() {
        let has_override = inst
            .forward_device_id()
            .filter(|id| !id.is_empty())
            .and_then(|id| snap.find_device_profile(id))
            .and_then(|p| p.quality)
            .is_some();
        if !has_override {
            set_quality_for_inst(&inst, quality_wire);
        }
    }
}

thread_local! {
    static VIEWER_LOCAL: RefCell<ViewerUiLocal> = RefCell::new(ViewerUiLocal::default());
    static CUR_INST: RefCell<Option<Arc<ViewerInstance>>> = const { RefCell::new(None) };
}

/// Lock-free seqlock read of the currently focused Forward Remote Desktop Viewer snapshot
/// (ZERO mutex locks — safe for `WH_KEYBOARD_LL`!).
pub fn focused_forward_snapshot() -> Option<FocusedForwardSnapshot> {
    for _ in 0..16 {
        let s1 = FOCUSED_SEQ.load(Ordering::Acquire);
        if (s1 & 1) != 0 {
            std::hint::spin_loop();
            continue;
        }
        let hwnd = FOCUSED_FWD_HWND.load(Ordering::Relaxed);
        let session_id = FOCUSED_FWD_SID.load(Ordering::Relaxed);
        let named = FOCUSED_FWD_NAMED.load(Ordering::Relaxed);
        let vgen = FOCUSED_FWD_VGEN.load(Ordering::Relaxed);
        let fullscreen = FOCUSED_FWD_FULLSCREEN.load(Ordering::Relaxed);
        std::sync::atomic::fence(Ordering::Acquire);
        let s2 = FOCUSED_SEQ.load(Ordering::Acquire);
        if s1 == s2 {
            return if hwnd == 0 {
                None
            } else {
                Some(FocusedForwardSnapshot {
                    hwnd,
                    session_id,
                    named,
                    vgen,
                    fullscreen,
                })
            };
        }
    }
    None
}

/// Lock-free compatibility wrapper returning `(hwnd, session_id)` of the currently focused Forward Viewer.
#[allow(dead_code)]
pub fn focused_forward_hwnd_and_session() -> Option<(isize, u32)> {
    focused_forward_snapshot().map(|s| (s.hwnd, s.session_id))
}

/// Returns the current/focused Remote Desktop Viewer HWND if any window is open.
#[allow(dead_code)]
pub fn current_hwnd() -> isize {
    if let Some(cur) = current_ui_inst() {
        return cur.hwnd();
    }
    if let Some(snap) = focused_forward_snapshot() {
        return snap.hwnd;
    }
    if is_reverse_backend()
        && let Some(rev) = find_reverse_inst()
    {
        let h = rev.hwnd();
        if h != 0 {
            return h;
        }
    }
    if let Some(inst) = all_insts().into_iter().find(|i| i.is_active_open()) {
        return inst.hwnd();
    }
    legacy_default_inst().hwnd()
}

/// Returns `true` when ANY Desktop Host **Forward** Remote Desktop Viewer window is open and not closing.
pub fn is_forward_viewer_open() -> bool {
    if all_forward_insts().iter().any(|i| i.is_active_open()) {
        return true;
    }
    legacy_default_inst().is_active_open() && !is_reverse_backend()
}

/// Returns `true` iff a **Forward** Remote Desktop Viewer window is currently open (and not closing)
/// for `device_id`. Never routes a named `device_id` into an unbound placeholder window (P1-3 / P1-12).
pub fn is_forward_viewer_open_for(device_id: &str) -> bool {
    find_forward_inst(device_id).is_some_and(|i| i.is_active_open())
}

fn any_reverse_window_alive() -> bool {
    viewers_map()
        .lock()
        .ok()
        .is_some_and(|m| has_reverse_slot_locked(&m))
}

fn close_all_forward_viewers() {
    for inst in all_forward_insts() {
        inst.cancel_launch.store(true, Ordering::Release);
        inst.closing.store(true, Ordering::Release);
        let hwnd = inst.hwnd();
        if hwnd != 0 {
            clear_focused_forward_if(hwnd, inst.vgen());
            unsafe {
                let _ = win32::PostMessageW(hwnd, win32::WM_CLOSE, 0, 0);
            }
        }
    }
}

/// Voluntarily return an active reverse-control lease before switching back to Forward Desktop mode
/// so the remote Host is NEVER left holding an orphaned lease after the Reverse window closes (P0-5).
fn release_active_reverse_for_mode_switch() {
    client::set_reverse_media_sink(None);
    if client::is_reverse_control_active()
        && !REVERSE_CLOSE_IN_PROGRESS.swap(true, Ordering::AcqRel)
    {
        let _ = client::send_reverse_release_all();
        let _ = client::send_reverse_screen_ctl(
            false,
            false,
            REVERSE_QUALITY.load(Ordering::Acquire),
            false,
            0,
            0,
        );
        let _ = client::release_reverse_control();
    }
    close_reverse();
}

/// Open a dedicated independent Remote Desktop Viewer window for `device_id`, or focus it if
/// already open. NEVER closes or overwrites other laptops' open Viewer windows!
pub fn open_or_focus_for_device(device_id: &str) {
    let clean_id = device_id.trim().to_string();

    // Reverse mode is mutually exclusive with Forward viewer windows: actively release any live
    // reverse lease first so switching modes never leaves an orphaned lease on the Host (P0-5).
    if any_reverse_window_alive() || is_reverse_backend() || client::is_reverse_control_active() {
        release_active_reverse_for_mode_switch();
        let deadline = Instant::now() + Duration::from_millis(400);
        while any_reverse_window_alive() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        if any_reverse_window_alive() {
            return;
        }
    }

    let key = ViewerKey::Forward(clean_id.clone());
    // Fast-path check for an already open, non-closing window for this device
    if let Some(inst) = find_inst_by_key(&key) {
        if !inst.is_closing_or_cancelled() {
            let h = inst.hwnd();
            if h != 0 {
                // Only bring to front; actual focus & clipboard sync wait for verified WM_ACTIVATE/WM_SETFOCUS (P1-4)!
                win32::bring_to_front(h);
                inst.refresh_stream_fps(h);
                if !clean_id.is_empty() && server::is_device_connected(&clean_id) {
                    let _ = server::request_screen_stream_for_device(
                        &clean_id,
                        true,
                        inst.stream_fps(),
                        true,
                        inst.current_quality(),
                    );
                }
                return;
            }
            if inst.launching.load(Ordering::Acquire) {
                return;
            }
        } else {
            // Previous window for this same device is closing: wait briefly for its teardown
            let deadline = Instant::now() + Duration::from_millis(300);
            while find_inst_by_key(&key).is_some_and(|cur| Arc::ptr_eq(&cur, &inst))
                && Instant::now() < deadline
            {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    let snap = config::runtime_snapshot();
    let prof = if clean_id.is_empty() {
        None
    } else {
        snap.find_device_profile(&clean_id)
    };
    let init_q = prof
        .and_then(|p| p.quality.map(|q| q.to_wire()))
        .unwrap_or_else(|| DEFAULT_FORWARD_QUALITY.load(Ordering::Acquire));
    let want_audio_pref = prof
        .and_then(|p| p.audio)
        .unwrap_or_else(|| DEFAULT_FORWARD_AUDIO.load(Ordering::Acquire));
    let init_blanked = if clean_id.is_empty() {
        false
    } else {
        server::is_laptop_blanked_for(&clean_id)
    };
    let init_sid = if clean_id.is_empty() {
        0
    } else {
        server::session_id_for_device(&clean_id).unwrap_or(0)
    };

    // Single critical section (`DESKTOP_AUDIO_OWNER -> VIEWERS`) atomically checks mode exclusion,
    // reserves single-source desktop audio ownership, allocates a free cascade slot, and inserts the
    // forward instance BEFORE incrementing `VIEWER_GEN` (P0-4 / P1-14 / P2-1).
    let (inst, vgen, cascade_slot) = {
        let Ok(mut audio_owner) = desktop_audio_owner().lock() else {
            return;
        };
        let Ok(mut map) = viewers_map().lock() else {
            return;
        };
        if has_reverse_slot_locked(&map) {
            return;
        }
        if let Some(prev) = map.get(&key)
            && !prev.is_closing_or_cancelled()
            && (prev.hwnd() != 0 || prev.launching.load(Ordering::Acquire))
        {
            return;
        }
        let init_audio = if !clean_id.is_empty() && want_audio_pref && audio_owner.is_none() {
            *audio_owner = Some(clean_id.clone());
            true
        } else {
            false
        };
        let vgen = VIEWER_GEN.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let slot = alloc_cascade_slot();
        let inst = ViewerInstance::new(key.clone(), vgen, init_q, init_audio, init_blanked);
        inst.launching.store(true, Ordering::Release);
        inst.cascade_slot.store(slot, Ordering::Release);
        if init_sid != 0 {
            inst.bound_sid.store(init_sid, Ordering::Release);
        }
        map.insert(key.clone(), Arc::clone(&inst));
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);
        (inst, vgen, slot)
    };

    let short_tag: String = clean_id.chars().take(8).collect();
    let tname = if short_tag.is_empty() {
        "remote-viewer-ui".to_string()
    } else {
        format!("remote-viewer-{short_tag}")
    };
    let t_inst = Arc::clone(&inst);
    if thread::Builder::new()
        .name(tname)
        .spawn(move || {
            run_viewer_thread(t_inst, vgen, cascade_slot);
        })
        .is_err()
    {
        inst.launching.store(false, Ordering::Release);
        release_cascade_slot(cascade_slot);
        if inst.audio_enabled.swap(false, Ordering::AcqRel) {
            release_desktop_audio_owner(&clean_id);
        }
        if let Ok(mut map) = viewers_map().lock()
            && map.get(&key).is_some_and(|v| Arc::ptr_eq(v, &inst))
        {
            map.remove(&key);
        }
    }
}

/// Legacy single-device open entrypoint: opens/focuses the currently active laptop's independent window.
pub fn open_or_focus() {
    let dev_id = server::active_device_info()
        .map(|d| d.id)
        .unwrap_or_default();
    open_or_focus_for_device(&dev_id);
}

/// Close the independent Forward Remote Desktop Viewer window for `device_id`, if open OR mid-launch (P1-8).
#[allow(dead_code)]
pub fn close_forward_viewer_for_device(device_id: &str) {
    if let Some(inst) = find_inst_by_key(&ViewerKey::Forward(device_id.trim().to_string())) {
        inst.cancel_launch.store(true, Ordering::Release);
        inst.closing.store(true, Ordering::Release);
        let hwnd = inst.hwnd();
        if hwnd != 0 {
            clear_focused_forward_if(hwnd, inst.vgen());
            unsafe {
                let _ = win32::PostMessageW(hwnd, win32::WM_CLOSE, 0, 0);
            }
        }
    }
}

/// Open or focus the Reverse-Control Remote Desktop Viewer window on the Laptop Client,
/// subscribing to Desktop H.264 / CPU fallback frames via `client::set_reverse_media_sink`
/// and requesting an immediate initial stream via `client::send_reverse_screen_ctl`.
///
/// Returns `true` iff the Reverse Viewer is now focused or its UI thread has been spawned.
/// Callers (`gui.rs`) should record `opened_reverse_viewer_lease` ONLY when this returns `true`.
#[allow(dead_code)]
pub fn open_or_focus_reverse() -> bool {
    let (_, newly_uipi) = sync_reverse_meta_from_client();
    if let Some(rev) = find_reverse_inst() {
        let existing = rev.hwnd();
        if existing != 0 && !rev.is_closing_or_cancelled() {
            win32::bring_to_front(existing);
            rev.refresh_stream_fps(existing);
            let mon = reverse_meta()
                .lock()
                .map(|m| m.monitor_index as u8)
                .unwrap_or(0);
            let _ = client::send_reverse_screen_ctl(
                true,
                true,
                REVERSE_QUALITY.load(Ordering::Acquire),
                REVERSE_AUDIO_ENABLED.load(Ordering::Acquire),
                rev.stream_fps(),
                mon,
            );
            if newly_uipi {
                show_uipi_warning_banner();
            }
            unsafe {
                let _ = win32::PostMessageW(existing, WM_APP_REVERSE_SYNC, 0, 0);
            }
            return true;
        }
    }

    // Close all forward windows (including mid-launch slots via cancel_launch) before opening Reverse Viewer
    if any_forward_slot_alive() {
        close_all_forward_viewers();
        let deadline = Instant::now() + Duration::from_millis(400);
        while any_forward_slot_alive() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        if any_forward_slot_alive() {
            // Forward viewer(s) did not close within 400ms: NEVER corrupt `ACTIVE_BACKEND`!
            return false;
        }
    }

    let cfg = config::runtime_snapshot();
    // Atomic exclusion + slot reservation inside `VIEWERS` lock using dedicated `REVERSE_VIEWER_GEN` (P0-4)
    let (inst, rev_gen) = {
        let Ok(mut map) = viewers_map().lock() else {
            return false;
        };
        if has_any_forward_slot_locked(&map) || has_reverse_slot_locked(&map) {
            return false;
        }
        REVERSE_LAUNCHING.store(true, Ordering::Release);
        REVERSE_QUALITY.store(cfg.remote_quality.to_wire(), Ordering::Release);
        REVERSE_ABORT_LAUNCH.store(false, Ordering::Release);
        REVERSE_CLOSE_IN_PROGRESS.store(false, Ordering::Release);
        let rev_gen = REVERSE_VIEWER_GEN
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        let inst = ViewerInstance::new(
            ViewerKey::Reverse,
            rev_gen,
            REVERSE_QUALITY.load(Ordering::Acquire),
            REVERSE_AUDIO_ENABLED.load(Ordering::Acquire),
            false,
        );
        inst.launching.store(true, Ordering::Release);
        map.insert(ViewerKey::Reverse, Arc::clone(&inst));
        ACTIVE_BACKEND.store(ViewerBackend::ReverseClient as u8, Ordering::Release);
        (inst, rev_gen)
    };

    let t_inst = Arc::clone(&inst);
    match thread::Builder::new()
        .name("remote-viewer-rev".into())
        .spawn(move || {
            run_viewer_thread(t_inst, rev_gen, u8::MAX);
        })
    {
        Ok(_) => true,
        Err(_) => {
            inst.launching.store(false, Ordering::Release);
            if let Ok(mut map) = viewers_map().lock()
                && map
                    .get(&ViewerKey::Reverse)
                    .is_some_and(|v| Arc::ptr_eq(v, &inst))
            {
                map.remove(&ViewerKey::Reverse);
            }
            if REVERSE_VIEWER_GEN.load(Ordering::Acquire) == rev_gen {
                ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);
                REVERSE_CLOSE_IN_PROGRESS.store(false, Ordering::Release);
                REVERSE_ABORT_LAUNCH.store(false, Ordering::Release);
                REVERSE_LAUNCHING.store(false, Ordering::Release);
            }
            false
        }
    }
}

/// Safely close the Reverse-Control Remote Desktop Viewer window (if currently open in
/// `ReverseClient` mode) and detach `client::set_reverse_media_sink(None)` without re-entrancy.
#[allow(dead_code)]
pub fn close_reverse() {
    close_reverse_for_gen(0);
}

fn close_reverse_for_gen(expected_gen: u64) {
    let cur_gen = REVERSE_VIEWER_GEN.load(Ordering::Acquire);
    if expected_gen != 0 && cur_gen != expected_gen {
        // Stale media pump or timer targeting a superseded Reverse generation: do NOT touch the new window!
        return;
    }
    client::set_reverse_media_sink(None);
    let rev_inst = find_reverse_inst();
    if rev_inst.is_none() && !is_reverse_backend() {
        return;
    }
    REVERSE_CLOSE_IN_PROGRESS.store(true, Ordering::Release);
    if let Some(ref inst) = rev_inst {
        inst.closing.store(true, Ordering::Release);
    }
    let hwnd = rev_inst.as_ref().map(|i| i.hwnd()).unwrap_or(0);
    if hwnd != 0 {
        unsafe {
            let _ = win32::PostMessageW(hwnd, WM_APP_REVERSE_CLOSE, cur_gen as usize, 0);
        }
    } else if REVERSE_LAUNCHING.load(Ordering::Acquire)
        || rev_inst.as_ref().is_some_and(|i| i.launching.load(Ordering::Acquire))
    {
        // Window is mid-launch on the UI thread: signal cooperative abort so `run_viewer_thread`
        // tears down & restores `ACTIVE_BACKEND` cleanly instead of racing here!
        REVERSE_ABORT_LAUNCH.store(true, Ordering::Release);
    } else {
        if let Ok(mut map) = viewers_map().lock() {
            map.remove(&ViewerKey::Reverse);
        }
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);
        REVERSE_CLOSE_IN_PROGRESS.store(false, Ordering::Release);
        REVERSE_ABORT_LAUNCH.store(false, Ordering::Release);
    }
}

fn show_uipi_warning_banner() {
    let msg = if is_zh() {
        "⚠ 台式机高权限窗口需要安装 RustKVM 系统服务方可完整输入".to_string()
    } else {
        "⚠ Elevated Host window requires RustKVM System Service for full input".to_string()
    };
    if let Some(rev) = find_reverse_inst() {
        set_transfer_banner_for_inst(&rev, msg, 6);
    } else {
        set_transfer_banner(msg, 6);
    }
}

/// Refresh reverse-control titlebar monitor list (`屏 1/N`), `secure_desk` CAD highlight,
/// `uipi_warn` banner, countdown, and host name from `client::client_reverse_snapshot()`.
#[allow(dead_code)]
pub fn sync_reverse_state() {
    let (is_active, newly_uipi) = sync_reverse_meta_from_client();
    let rev = find_reverse_inst();
    if rev.is_none() && !is_reverse_backend() {
        return;
    }
    if !is_active {
        close_reverse();
        return;
    }
    if newly_uipi {
        show_uipi_warning_banner();
    }
    if let Some(inst) = rev {
        let hwnd = inst.hwnd();
        if hwnd != 0 {
            unsafe {
                let _ = win32::PostMessageW(hwnd, WM_APP_REVERSE_SYNC, 0, 0);
            }
        }
    }
}

/// Close ALL open Remote Desktop Viewer windows cleanly (both Forward windows & Reverse window).
pub fn close_if_open() {
    close_reverse();
    close_all_forward_viewers();
}

/// Returns whether the current/focused Remote Desktop Viewer window is in borderless fullscreen mode.
#[allow(dead_code)]
pub fn is_fullscreen() -> bool {
    if let Some(cur) = current_ui_inst() {
        return cur.fullscreen_active.load(Ordering::Acquire);
    }
    if let Some(snap) = focused_forward_snapshot() {
        return snap.fullscreen;
    }
    all_insts()
        .iter()
        .any(|i| i.fullscreen_active.load(Ordering::Acquire))
        || legacy_default_inst().fullscreen_active.load(Ordering::Acquire)
}

/// Lock-free (on focused window) fullscreen check for a specific Viewer HWND (used by `WH_KEYBOARD_LL`).
#[allow(dead_code)]
pub fn is_fullscreen_hwnd(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }
    if let Some(snap) = focused_forward_snapshot()
        && snap.hwnd == hwnd
    {
        return snap.fullscreen;
    }
    hwnd_map()
        .lock()
        .ok()
        .and_then(|hm| hm.get(&hwnd).map(|i| i.fullscreen_active.load(Ordering::Acquire)))
        .unwrap_or_else(|| legacy_default_inst().fullscreen_active.load(Ordering::Acquire))
}

/// Toggle borderless fullscreen mode on a specific Viewer HWND.
pub fn toggle_fullscreen_hwnd(hwnd: isize) {
    if hwnd != 0 {
        unsafe {
            let _ = win32::PostMessageW(hwnd, WM_APP_TOGGLE_FS, 0, 0);
        }
    }
}

/// Toggle borderless fullscreen mode on the current/focused Viewer window.
pub fn toggle_fullscreen() {
    toggle_fullscreen_hwnd(current_hwnd());
}

/// Exit fullscreen cleanly while keeping Viewer focused (triggered by the floating fullscreen bar).
pub fn exit_fullscreen_keep_focus() {
    let hwnd = current_hwnd();
    if hwnd != 0 {
        unsafe {
            let _ = win32::PostMessageW(hwnd, WM_APP_EXIT_FS_WINDOWED, 0, 0);
        }
    }
}

/// Exit fullscreen (if active) and release held remote keys on a specific Viewer HWND.
pub fn exit_fullscreen_and_release_hwnd(hwnd: isize) {
    if hwnd != 0 {
        unsafe {
            let _ = win32::PostMessageW(hwnd, WM_APP_EXIT_FS, 0, 0);
        }
    }
}

/// Exit fullscreen (if active) and release held remote keys on the current/focused Viewer window.
#[allow(dead_code)]
pub fn exit_fullscreen_and_release() {
    exit_fullscreen_and_release_hwnd(current_hwnd());
}

fn on_power_state_for_inst(inst: &ViewerInstance, power_state: u8) {
    if inst.is_reverse() || inst.is_closing_or_cancelled() {
        return;
    }
    let turning_dark = power_state != POWER_STATE_AWAKE;
    if let Ok(mut st) = inst.frame_state.lock() {
        match power_state {
            POWER_STATE_DISPLAY_OFF => {
                st.sleep_mode = SleepOverlayMode::DisplayOff;
                st.sleep_since = Some(Instant::now());
                st.decoder.clear();
                st.frame_times.clear();
                st.pending_dirty = None;
                st.need_full_upload = true;
            }
            POWER_STATE_SLEEPING => {
                st.sleep_mode = SleepOverlayMode::Sleeping;
                st.sleep_since = Some(Instant::now());
                st.decoder.clear();
                st.frame_times.clear();
                st.pending_dirty = None;
                st.need_full_upload = true;
            }
            _ => {
                st.sleep_mode = SleepOverlayMode::Awake;
                st.sleep_since = None;
            }
        }
    }
    if turning_dark && let Ok(mut vq) = inst.video_worker.0.lock() {
        vq.frames.clear();
        vq.awaiting_keyframe = true;
        vq.last_idr_req = None;
    }
    if power_state == POWER_STATE_AWAKE {
        inst.hw_init_failed.store(false, Ordering::Release);
        inst.video_posted.store(false, Ordering::Release);
    }
    let hwnd = inst.hwnd();
    if hwnd != 0 {
        if power_state == POWER_STATE_AWAKE
            && let Some(dev_id) = inst.forward_device_id()
            && !dev_id.is_empty()
            && server::is_device_connected(dev_id)
        {
            inst.refresh_stream_fps(hwnd);
            let _ = server::request_screen_stream_for_device(
                dev_id,
                true,
                inst.stream_fps(),
                true,
                inst.current_quality(),
            );
            if inst.is_audio_enabled() {
                let _ = server::set_laptop_audio_for_device(dev_id, true);
            }
        }
        unsafe {
            let _ = win32::PostMessageW(hwnd, WM_APP_POWER_STATE, power_state as usize, 0);
        }
    }
}

/// Notify a specific laptop's Viewer window when that laptop reports Display-Off / Sleep / Awake,
/// filtering stale events from superseded TCP sessions (P1-13).
pub fn on_device_power_state_session(device_id: &str, session_id: u32, power_state: u8) {
    if let Some(inst) = find_forward_inst(device_id) {
        if !inst.accepts_session_event(session_id) {
            return;
        }
        on_power_state_for_inst(&inst, power_state);
    }
}

/// Notify a specific laptop's Viewer window when that laptop reports Display-Off / Sleep / Awake.
#[allow(dead_code)]
pub fn on_device_power_state(device_id: &str, power_state: u8) {
    on_device_power_state_session(device_id, 0, power_state);
}

/// Legacy hook: notify active/default Forward Viewer when laptop power state changes.
#[allow(dead_code)]
pub fn on_laptop_power_state(power_state: u8) {
    if is_reverse_backend() {
        return;
    }
    if let Some(active) = server::active_device_info()
        && let Some(inst) = find_forward_inst(&active.id)
    {
        on_power_state_for_inst(&inst, power_state);
        return;
    }
    on_power_state_for_inst(&legacy_default_inst(), power_state);
}

fn on_connection_changed_for_inst(inst: &ViewerInstance, session_id: u32, connected: bool) {
    if inst.is_reverse() {
        return;
    }
    if connected {
        if session_id != 0 {
            let cur = inst.bound_sid.load(Ordering::Acquire);
            if cur != 0 && session_id < cur {
                return;
            }
            inst.bound_sid.store(session_id, Ordering::Release);
        }
    } else if session_id != 0 {
        let cur = inst.bound_sid.load(Ordering::Acquire);
        if cur != 0 && session_id != cur {
            // Late disconnect from an older TCP session after laptop already reconnected: ignore! (P1-13)
            return;
        }
        let _ = inst
            .bound_sid
            .compare_exchange(session_id, 0, Ordering::AcqRel, Ordering::Acquire);
    } else {
        inst.bound_sid.store(0, Ordering::Release);
    }

    let hwnd = inst.hwnd();
    if !connected {
        // Immediately revoke focused `session_id` (only if this exact `(hwnd, vgen)` is still focused!) (P0-2)
        update_focused_sid_if(hwnd, inst.vgen(), 0);
    } else if session_id != 0 {
        // Only refresh focused `session_id` if this exact `(hwnd, vgen)` is still focused! (P0-2)
        update_focused_sid_if(hwnd, inst.vgen(), session_id);
    }

    let mut should_send_wake = false;
    if let Ok(mut st) = inst.frame_state.lock() {
        st.connected = connected;
        if !connected {
            st.decoder.clear();
            st.frame_times.clear();
            st.pending_dirty = None;
            st.need_full_upload = true;
            inst.remote_cursor_shape
                .store(win32::CURSOR_SHAPE_ARROW, Ordering::Release);
        } else if matches!(st.sleep_mode, SleepOverlayMode::Waking(_)) {
            should_send_wake = true;
        }
    }
    if !connected && let Ok(mut vq) = inst.video_worker.0.lock() {
        vq.frames.clear();
        vq.awaiting_keyframe = true;
    }
    if hwnd != 0 && !inst.is_closing_or_cancelled() {
        if connected {
            inst.refresh_stream_fps(hwnd);
            if let Some(dev_id) = inst.forward_device_id()
                && !dev_id.is_empty()
            {
                if should_send_wake {
                    let _ = server::wake_device(dev_id);
                }
                let _ = server::request_screen_stream_for_device(
                    dev_id,
                    true,
                    inst.stream_fps(),
                    true,
                    inst.current_quality(),
                );
                if inst.is_audio_enabled() {
                    let _ = server::set_laptop_audio_for_device(dev_id, true);
                }
            }
        } else if inst.is_audio_enabled() {
            server::clear_remote_audio_buffer();
        }
        unsafe {
            let _ = win32::PostMessageW(hwnd, WM_APP_CONN_CHANGED, usize::from(connected), 0);
        }
    }
}

/// Notify a specific laptop's Viewer window when that laptop connects or disconnects,
/// filtering stale disconnects from superseded TCP sessions (P1-13 / P0-2).
pub fn on_device_connection_changed_session(device_id: &str, session_id: u32, connected: bool) {
    if let Some(inst) = find_forward_inst(device_id) {
        on_connection_changed_for_inst(&inst, session_id, connected);
    }
}

/// Notify a specific laptop's Viewer window when that laptop connects or disconnects.
#[allow(dead_code)]
pub fn on_device_connection_changed(device_id: &str, connected: bool) {
    on_device_connection_changed_session(device_id, 0, connected);
}

/// Legacy hook: notify default/active Viewer when client connection state changes.
pub fn on_client_connection_changed(connected: bool) {
    if is_reverse_backend() {
        return;
    }
    if let Some(inst) = find_inst_by_key(&ViewerKey::Forward(String::new())) {
        on_connection_changed_for_inst(&inst, 0, connected);
        return;
    }
    if !connected {
        for inst in all_forward_insts() {
            if inst
                .forward_device_id()
                .is_some_and(|id| !id.is_empty() && !server::is_device_connected(id))
            {
                on_connection_changed_for_inst(&inst, 0, false);
            }
        }
    }
    on_connection_changed_for_inst(&legacy_default_inst(), 0, connected);
}

/// Refresh all open Forward Viewer titlebars when active device changes.
/// Unbound placeholder windows (`""`) stay offline-only UI without hijacking active streams (P1-3).
pub fn notify_device_switched() {
    if is_reverse_backend() {
        return;
    }
    refresh_titlebar();
}

fn on_cursor_shape_for_inst(inst: &ViewerInstance, shape: u8) {
    if inst.is_closing_or_cancelled() {
        return;
    }
    let prev = inst.remote_cursor_shape.swap(shape, Ordering::AcqRel);
    if prev != shape {
        let hwnd = inst.hwnd();
        if hwnd != 0 {
            unsafe {
                let _ = win32::PostMessageW(hwnd, WM_APP_CURSOR_CHANGED, 0, 0);
            }
        }
    }
}

/// Update remote cursor shape for a specific laptop's open Viewer window (session-filtered, P1-13).
pub fn on_cursor_shape_for_device_session(device_id: &str, session_id: u32, shape: u8) {
    if let Some(inst) = find_forward_inst(device_id) {
        if !inst.accepts_session_event(session_id) {
            return;
        }
        on_cursor_shape_for_inst(&inst, shape);
    }
}

/// Update remote cursor shape for a specific laptop's open Viewer window.
#[allow(dead_code)]
pub fn on_cursor_shape_for_device(device_id: &str, shape: u8) {
    on_cursor_shape_for_device_session(device_id, 0, shape);
}

/// Legacy single-device cursor shape update.
#[allow(dead_code)]
pub fn on_cursor_shape(shape: u8) {
    if let Some(active) = server::active_device_info() {
        on_cursor_shape_for_device(&active.id, shape);
    }
}

fn on_video_frame_for_inst(
    inst: &ViewerInstance,
    width: u16,
    height: u16,
    codec: u8,
    keyframe: bool,
    data: Vec<u8>,
) {
    let is_lossless = codec == VIDEO_CODEC_LOSSLESS_TILES;
    if (codec != VIDEO_CODEC_H264 && !is_lossless) || data.is_empty() || width < 64 || height < 64 {
        return;
    }
    if inst.is_closing_or_cancelled() {
        return;
    }
    let hwnd = inst.hwnd();
    if hwnd == 0 {
        return;
    }
    if !inst.is_reverse()
        && let Ok(st) = inst.frame_state.lock()
        && matches!(
            st.sleep_mode,
            SleepOverlayMode::DisplayOff | SleepOverlayMode::Sleeping
        )
        && st
            .sleep_since
            .map(|t| t.elapsed() < Duration::from_millis(1500))
            .unwrap_or(false)
    {
        return;
    }

    let mut need_idr = false;
    let mut need_attach_hwnd = false;
    let queued = if let Ok(mut vq) = inst.video_worker.0.lock() {
        let ok = if is_lossless {
            if vq.awaiting_keyframe || vq.frames.len() >= 16 {
                false
            } else {
                vq.frames.push_back(IncomingVideoFrame {
                    width,
                    height,
                    codec,
                    keyframe,
                    data,
                });
                true
            }
        } else if keyframe {
            vq.frames.clear();
            vq.awaiting_keyframe = false;
            vq.last_idr_req = None;
            if vq.target_hwnd == 0 {
                inst.hw_init_failed.store(false, Ordering::Release);
            }
            vq.frames.push_back(IncomingVideoFrame {
                width,
                height,
                codec,
                keyframe: true,
                data,
            });
            true
        } else if vq.awaiting_keyframe {
            let due = vq
                .last_idr_req
                .map(|t| t.elapsed() >= Duration::from_millis(350))
                .unwrap_or(true);
            if due {
                vq.last_idr_req = Some(Instant::now());
                need_idr = true;
            }
            false
        } else if vq.frames.len() >= 16 {
            vq.frames.clear();
            vq.awaiting_keyframe = true;
            vq.last_idr_req = Some(Instant::now());
            need_idr = true;
            false
        } else {
            vq.frames.push_back(IncomingVideoFrame {
                width,
                height,
                codec,
                keyframe: false,
                data,
            });
            true
        };
        if ok {
            if !is_lossless {
                vq.last_video_at = Some(Instant::now());
            }
            if vq.target_hwnd == 0 {
                need_attach_hwnd = true;
            }
            // Wake BOTH decode worker AND idle vsync pacer sleeping on the shared condvar (P2-6)!
            inst.video_worker.1.notify_all();
        }
        ok
    } else {
        false
    };

    if need_idr {
        inst.request_keyframe();
        return;
    }
    if !queued {
        return;
    }

    let mut mode_gen = inst.render_mode_gen.load(Ordering::Acquire);
    if !is_lossless {
        inst.last_w.store(width as u32, Ordering::Relaxed);
        inst.last_h.store(height as u32, Ordering::Relaxed);
        if let Ok(mut st) = inst.frame_state.lock() {
            if !st.video_mode {
                mode_gen = inst.render_mode_gen.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
            }
            st.connected = true;
            st.video_mode = true;
            st.video_w = width;
            st.video_h = height;
            st.sleep_mode = SleepOverlayMode::Awake;
            st.sleep_since = None;
            st.record_frame();
        }
    } else if let Ok(mut st) = inst.frame_state.lock() {
        st.connected = true;
        st.sleep_mode = SleepOverlayMode::Awake;
        st.sleep_since = None;
    }

    if need_attach_hwnd && !inst.video_posted.swap(true, Ordering::AcqRel) {
        let posted = unsafe { win32::PostMessageW(hwnd, WM_APP_VIDEO_READY, mode_gen as usize, 0) };
        if posted == 0 {
            // Reset pending flag if PostMessageW failed so subsequent frames can retry (P1-11)!
            inst.video_posted.store(false, Ordering::Release);
        }
    }
}

/// Queue an incoming pure-GPU H.264 / lossless-tile video frame directly into `device_id`'s
/// independent Viewer decode & present pipeline, filtering stale sessions (P1-13)!
pub fn on_video_frame_for_device_session(
    device_id: &str,
    session_id: u32,
    width: u16,
    height: u16,
    codec: u8,
    keyframe: bool,
    data: Vec<u8>,
) {
    if let Some(inst) = find_forward_inst(device_id) {
        if !inst.accepts_session_event(session_id) {
            return;
        }
        on_video_frame_for_inst(&inst, width, height, codec, keyframe, data);
    }
}

/// Queue an incoming pure-GPU H.264 / lossless-tile video frame directly into `device_id`'s
/// independent Viewer decode & present pipeline!
#[allow(dead_code)]
pub fn on_video_frame_for_device(
    device_id: &str,
    width: u16,
    height: u16,
    codec: u8,
    keyframe: bool,
    data: Vec<u8>,
) {
    on_video_frame_for_device_session(device_id, 0, width, height, codec, keyframe, data);
}

/// Legacy single-device H.264 frame entrypoint.
#[allow(dead_code)]
pub fn on_video_frame(width: u16, height: u16, codec: u8, keyframe: bool, data: Vec<u8>) {
    if let Some(active) = server::active_device_info() {
        on_video_frame_for_device(&active.id, width, height, codec, keyframe, data);
    }
}

fn on_frame_for_inst(
    inst: &ViewerInstance,
    width: u16,
    height: u16,
    keyframe: bool,
    data: &[u8],
    scratch: &mut crate::screen::DecodeScratch,
) -> bool {
    if inst.is_closing_or_cancelled() {
        return false;
    }
    let Ok(prep) = crate::screen::prepare_frame(data, scratch) else {
        return false;
    };
    let mut mode_gen = inst.render_mode_gen.load(Ordering::Acquire);
    let ok = {
        let Ok(mut st) = inst.frame_state.lock() else {
            return false;
        };
        if !inst.is_reverse()
            && matches!(
                st.sleep_mode,
                SleepOverlayMode::DisplayOff | SleepOverlayMode::Sleeping
            )
            && st
                .sleep_since
                .map(|t| t.elapsed() < Duration::from_millis(1500))
                .unwrap_or(false)
        {
            return false;
        }
        if st.video_mode {
            mode_gen = inst.render_mode_gen.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        }
        st.connected = true;
        st.video_mode = false;
        st.hw_video_accel = false;
        if let Ok(bounds) = st.decoder.apply_prepared(width, height, keyframe, prep) {
            st.sleep_mode = SleepOverlayMode::Awake;
            st.sleep_since = None;
            st.frame_gen = st.frame_gen.wrapping_add(1);
            if keyframe {
                st.need_full_upload = true;
                st.pending_dirty = Some(bounds);
            } else {
                st.pending_dirty = Some(match st.pending_dirty {
                    Some(prev) => DirtyBounds {
                        left: prev.left.min(bounds.left),
                        top: prev.top.min(bounds.top),
                        right: prev.right.max(bounds.right),
                        bottom: prev.bottom.max(bounds.bottom),
                    },
                    None => bounds,
                });
            }
            inst.last_w
                .store(st.decoder.width as u32, Ordering::Relaxed);
            inst.last_h
                .store(st.decoder.height as u32, Ordering::Relaxed);
            st.record_frame();
            true
        } else {
            false
        }
    };

    if ok {
        let hwnd = inst.hwnd();
        if hwnd != 0 && !inst.paint_pending.swap(true, Ordering::AcqRel) {
            let posted = unsafe { win32::PostMessageW(hwnd, WM_APP_FRAME_READY, mode_gen as usize, 0) };
            if posted == 0 {
                inst.paint_pending.store(false, Ordering::Release);
            }
        }
    }
    ok
}

/// Decode an incoming dirty-tile `ScreenFrame` directly into `device_id`'s independent Viewer window
/// (session-filtered, P1-13).
pub fn on_frame_for_device_session(
    device_id: &str,
    session_id: u32,
    width: u16,
    height: u16,
    keyframe: bool,
    data: &[u8],
    scratch: &mut crate::screen::DecodeScratch,
) -> bool {
    let Some(inst) = find_forward_inst(device_id) else {
        return false;
    };
    if !inst.accepts_session_event(session_id) {
        return false;
    }
    on_frame_for_inst(&inst, width, height, keyframe, data, scratch)
}

/// Decode an incoming dirty-tile `ScreenFrame` directly into `device_id`'s independent Viewer window.
#[allow(dead_code)]
pub fn on_frame_for_device(
    device_id: &str,
    width: u16,
    height: u16,
    keyframe: bool,
    data: &[u8],
    scratch: &mut crate::screen::DecodeScratch,
) -> bool {
    on_frame_for_device_session(device_id, 0, width, height, keyframe, data, scratch)
}

/// Legacy single-device dirty-tile frame entrypoint.
#[allow(dead_code)]
pub fn on_frame(
    width: u16,
    height: u16,
    keyframe: bool,
    data: &[u8],
    scratch: &mut crate::screen::DecodeScratch,
) -> bool {
    let Some(active) = server::active_device_info() else {
        return false;
    };
    on_frame_for_device(&active.id, width, height, keyframe, data, scratch)
}

fn set_viewer_title(hwnd: isize, title: &str) {
    let changed = VIEWER_LOCAL.with(|c| {
        let mut ui = c.borrow_mut();
        if ui.cached_title == title {
            false
        } else {
            ui.cached_title.clear();
            ui.cached_title.push_str(title);
            true
        }
    });
    if changed {
        // Repaint ONLY our double-buffered custom title bar strip — never call SetWindowTextW
        // on every 500ms FPS tick, because DefWindowProcW(WM_SETTEXT) flashes the stock non-client
        // caption on custom WM_NCCALCSIZE windows!
        titlebar::invalidate_bar(hwnd, top_inset(hwnd));
    }
}

fn update_title(hwnd: isize) {
    let inst = inst_for_hwnd(hwnd);
    let (w, h, fps, connected, video_mode, hw_accel, sleep_mode, banner) =
        match inst.frame_state.lock() {
            Ok(mut st) => {
                let now = Instant::now();
                st.prune_frame_times(now);
                let live_fps = st.frame_times.len() as u32;
                // Auto-reset Waking -> Sleeping/DisplayOff if 10s passed without receiving a live frame
                if let SleepOverlayMode::Waking(since) = st.sleep_mode
                    && now.duration_since(since) >= Duration::from_secs(10)
                {
                    st.sleep_mode = if st.connected {
                        SleepOverlayMode::DisplayOff
                    } else {
                        SleepOverlayMode::Awake
                    };
                    win32::invalidate_window_no_erase(hwnd);
                }
                let active_banner = match &st.transfer_banner {
                    Some((msg, exp)) if *exp > now => Some(msg.clone()),
                    Some(_) => {
                        st.transfer_banner = None;
                        None
                    }
                    None => None,
                };
                if st.video_mode && st.video_w > 0 && st.video_h > 0 {
                    (
                        st.video_w,
                        st.video_h,
                        live_fps,
                        st.connected,
                        true,
                        st.hw_video_accel,
                        st.sleep_mode,
                        active_banner,
                    )
                } else {
                    (
                        st.decoder.width as u16,
                        st.decoder.height as u16,
                        live_fps,
                        st.connected,
                        false,
                        false,
                        st.sleep_mode,
                        active_banner,
                    )
                }
            }
            Err(_) => (0, 0, 0, false, false, false, SleepOverlayMode::Awake, None),
        };
    let is_rev = inst.is_reverse();
    let q_badge = match RemoteQuality::from_wire(inst.current_quality()) {
        RemoteQuality::Original => if is_zh() { "原画质" } else { "Native" },
        RemoteQuality::Qhd2k => "2K",
        RemoteQuality::Fhd1k => "1K",
    };
    let fps_str = if fps == 0 {
        if is_zh() { "静止省流".to_string() } else { "Idle".to_string() }
    } else {
        format!("{fps} fps")
    };

    if is_rev {
        let spec = build_reverse_bar_spec();
        let base = titlebar::format_reverse_title(&spec);
        if let Some(msg) = banner {
            set_viewer_title(hwnd, &format!("{base} — {msg}"));
            return;
        }
        let title = if connected && w > 0 && h > 0 {
            if video_mode {
                let tag = if is_zh() {
                    if hw_accel { "GPU H.264" } else { "H.264" }
                } else if hw_accel {
                    "GPU H.264"
                } else {
                    "H.264"
                };
                if is_zh() {
                    format!("{base} — {w}×{h} ({q_badge}) | {fps_str} | {tag}")
                } else {
                    format!("{base} — {w}x{h} ({q_badge}) | {fps_str} | {tag}")
                }
            } else if is_zh() {
                format!("{base} — {w}×{h} | {fps_str}")
            } else {
                format!("{base} — {w}x{h} | {fps_str}")
            }
        } else if connected {
            if is_zh() {
                format!("{base} — 正在接收台式机画面...")
            } else {
                format!("{base} — Receiving desktop display...")
            }
        } else if is_zh() {
            format!("{base} — 反控连接已结束")
        } else {
            format!("{base} — Reverse session ended")
        };
        set_viewer_title(hwnd, &title);
        return;
    }

    let dev_prefix = {
        let cards = server::device_cards();
        let matched = match inst.forward_device_id() {
            Some(dev_id) if !dev_id.is_empty() => cards.into_iter().find(|d| d.id == dev_id),
            _ => cards.into_iter().find(|d| d.online && d.active),
        };
        match matched {
            Some(dev) => {
                let disp = if !dev.alias.trim().is_empty() {
                    dev.alias
                } else {
                    dev.name
                };
                let net = if dev.is_wan {
                    if is_zh() { "公网" } else { "WAN" }
                } else if is_zh() {
                    "局域网"
                } else {
                    "LAN"
                };
                format!("{disp} [{net}] · ")
            }
            None => {
                let info = match inst.forward_device_id() {
                    Some(dev_id) if !dev_id.is_empty() => server::device_info_by_id(dev_id),
                    _ => server::active_device_info(),
                };
                match info {
                    Some(dev) => {
                        let net = if dev.is_wan {
                            if is_zh() { "公网" } else { "WAN" }
                        } else if is_zh() {
                            "局域网"
                        } else {
                            "LAN"
                        };
                        format!("{} [{net}] · ", dev.name)
                    }
                    None => match inst.forward_device_id() {
                        Some(dev_id) if !dev_id.is_empty() => format!("{dev_id} · "),
                        _ => String::new(),
                    },
                }
            }
        }
    };

    if let Some(msg) = banner {
        let title = if is_zh() {
            format!("RustKVM 远程桌面 — {dev_prefix}{msg}")
        } else {
            format!("RustKVM Remote Desktop — {dev_prefix}{msg}")
        };
        set_viewer_title(hwnd, &title);
        return;
    }
    match sleep_mode {
        SleepOverlayMode::DisplayOff => {
            set_viewer_title(
                hwnd,
                &if is_zh() {
                    format!("RustKVM 远程桌面 — {dev_prefix}笔记本已息屏（点击画面唤醒恢复）")
                } else {
                    format!("RustKVM Remote Desktop — {dev_prefix}Display Off (Click to Wake)")
                },
            );
            return;
        }
        SleepOverlayMode::Sleeping => {
            set_viewer_title(
                hwnd,
                &if is_zh() {
                    format!("RustKVM 远程桌面 — {dev_prefix}笔记本已休眠（点击画面唤醒恢复）")
                } else {
                    format!("RustKVM Remote Desktop — {dev_prefix}Sleeping (Click to Wake)")
                },
            );
            return;
        }
        SleepOverlayMode::Waking(_) => {
            set_viewer_title(
                hwnd,
                &if is_zh() {
                    format!("RustKVM 远程桌面 — {dev_prefix}正在唤醒笔记本并恢复画面...")
                } else {
                    format!("RustKVM Remote Desktop — {dev_prefix}Waking laptop & restoring display...")
                },
            );
            return;
        }
        SleepOverlayMode::Awake => {}
    }
    let title = if connected && w > 0 && h > 0 {
        if video_mode {
            let tag = if is_zh() {
                if hw_accel { "GPU H.264 硬解" } else { "H.264 视频流" }
            } else if hw_accel {
                "GPU H.264"
            } else {
                "H.264"
            };
            if is_zh() {
                format!("RustKVM 远程桌面 — {dev_prefix}{w}×{h} ({q_badge}) | {fps_str} | {tag}")
            } else {
                format!("RustKVM Remote Desktop — {dev_prefix}{w}x{h} ({q_badge}) | {fps_str} | {tag}")
            }
        } else if is_zh() {
            format!("RustKVM 远程桌面 — {dev_prefix}{w}×{h} | {fps_str}")
        } else {
            format!("RustKVM Remote Desktop — {dev_prefix}{w}x{h} | {fps_str}")
        }
    } else if connected {
        if is_zh() {
            format!("RustKVM 远程桌面 — {dev_prefix}正在接收笔记本画面...")
        } else {
            format!("RustKVM Remote Desktop — {dev_prefix}Receiving laptop display...")
        }
    } else if is_zh() {
        format!("RustKVM 远程桌面 — {dev_prefix}等待笔记本连接...")
    } else {
        format!("RustKVM Remote Desktop — {dev_prefix}Waiting for laptop connection...")
    };
    set_viewer_title(hwnd, &title);
}

fn current_fullscreen() -> bool {
    VIEWER_LOCAL.with(|c| c.borrow().active)
}

fn top_inset(hwnd: isize) -> i32 {
    titlebar::bar_height(hwnd, current_fullscreen())
}

fn build_titlebar_layout_v2(hwnd: isize) -> TitleBarLayoutV2 {
    let inst = inst_for_hwnd(hwnd);
    let client = win32::get_client_rect(hwnd);
    let cw = (client.right - client.left).max(1);
    let dpi = win32::window_dpi(hwnd).max(96);
    match inst.backend {
        ViewerBackend::ForwardServer => {
            let (online_chips, _) = build_forward_device_chips(inst.forward_device_id());
            titlebar::compute_forward_layout(
                cw,
                dpi,
                current_fullscreen(),
                inst.current_quality(),
                inst.is_audio_enabled(),
                inst.laptop_blanked.load(Ordering::Acquire),
                titlebar::current_toolbar_prefs(),
                &online_chips,
            )
        }
        ViewerBackend::ReverseClient => {
            let spec = build_reverse_bar_spec();
            titlebar::compute_reverse_layout(cw, dpi, current_fullscreen(), &spec)
        }
    }
}

/// Voluntary user-initiated return of reverse control from the Reverse Viewer window
/// (Return Control button, fullscreen bar return, `×` close button, or `Ctrl+Alt+Q`).
fn release_and_close_reverse(hwnd: isize) {
    let inst = inst_for_hwnd(hwnd);
    client::set_reverse_media_sink(None);
    if !REVERSE_CLOSE_IN_PROGRESS.swap(true, Ordering::AcqRel) {
        let _ = client::send_reverse_release_all();
        let _ = client::send_reverse_screen_ctl(false, false, inst.current_quality(), false, 0, 0);
        let _ = client::release_reverse_control();
    }
    win32::destroy_window(hwnd);
}

fn execute_titlebar_action_v2(
    hwnd: isize,
    action: TitleBarAction,
    item_device_id: Option<&str>,
    layout: &TitleBarLayoutV2,
) {
    let inst = inst_for_hwnd(hwnd);
    match action {
        TitleBarAction::Minimize => win32::show_window(hwnd, win32::SW_MINIMIZE),
        TitleBarAction::Maximize => {
            if win32::is_window_maximized(hwnd) {
                win32::show_window(hwnd, win32::SW_RESTORE);
            } else {
                win32::show_window(hwnd, win32::SW_MAXIMIZE);
            }
        }
        TitleBarAction::Close => unsafe {
            let _ = win32::PostMessageW(hwnd, win32::WM_CLOSE, 0, 0);
        },
        TitleBarAction::QuickDevice(_) => {
            if let Some(dev_id) = item_device_id {
                let _ = server::select_active_device(dev_id);
                // Open or focus that laptop's own independent Viewer window (never overwrites this window!)
                open_or_focus_for_device(dev_id);
                update_title(hwnd);
                titlebar::invalidate_bar(hwnd, top_inset(hwnd));
            }
        }
        TitleBarAction::DevicePopup => {
            if let Some(rc) = layout.rect_of(TitleBarAction::DevicePopup) {
                let (online_chips, offline_wake) =
                    build_forward_device_chips(inst.forward_device_id());
                match titlebar::show_device_popup_v2(hwnd, rc, &online_chips, &offline_wake) {
                    Some(DevicePopupSelection::Select(dev_id)) => {
                        let _ = server::select_active_device(&dev_id);
                        open_or_focus_for_device(&dev_id);
                    }
                    Some(DevicePopupSelection::Wake(dev_id)) => {
                        if let Some(target_inst) = find_forward_inst(&dev_id) {
                            notify_wake_initiated_for_inst(&target_inst);
                        }
                        let _ = server::wake_device(&dev_id);
                        set_transfer_banner_for_inst(
                            &inst,
                            if is_zh() {
                                "⚡ 已向目标笔记本发送定向 WoL 唤醒包".to_string()
                            } else {
                                "⚡ Targeted WoL wake packet sent".to_string()
                            },
                            3,
                        );
                    }
                    None => {}
                }
                update_title(hwnd);
                titlebar::invalidate_bar(hwnd, top_inset(hwnd));
            }
        }
        TitleBarAction::Quality => {
            if let Some(rc) = layout.rect_of(TitleBarAction::Quality) {
                titlebar::show_quality_popup(hwnd, rc);
                update_title(hwnd);
                titlebar::invalidate_bar(hwnd, top_inset(hwnd));
            }
        }
        TitleBarAction::Audio => {
            let on = toggle_audio_enabled();
            if !inst.is_reverse() {
                titlebar::sync_settings_audio_state(on);
            }
            titlebar::invalidate_bar(hwnd, top_inset(hwnd));
            let msg = if inst.is_reverse() {
                if on {
                    if is_zh() {
                        "🔊 已开启台式机声音回传".to_string()
                    } else {
                        "🔊 Desktop audio enabled".to_string()
                    }
                } else if is_zh() {
                    "🔇 已静音台式机声音".to_string()
                } else {
                    "🔇 Desktop audio muted".to_string()
                }
            } else if on {
                if is_zh() {
                    "🔊 已开启笔记本声音回传".to_string()
                } else {
                    "🔊 Laptop audio enabled".to_string()
                }
            } else if is_zh() {
                "🔇 已静音笔记本声音".to_string()
            } else {
                "🔇 Laptop audio muted".to_string()
            };
            set_transfer_banner_for_inst(&inst, msg, 2);
        }
        TitleBarAction::Blank => {
            let ok = match inst.forward_device_id() {
                Some(dev_id) if !dev_id.is_empty() => server::toggle_laptop_blanked_for(dev_id),
                _ => server::toggle_laptop_blanked(),
            };
            if !ok {
                set_transfer_banner_for_inst(
                    &inst,
                    if is_zh() {
                        "未连接笔记本，无法息屏".to_string()
                    } else {
                        "Laptop not connected".to_string()
                    },
                    2,
                );
            }
        }
        TitleBarAction::Wake => {
            notify_wake_initiated_for_inst(&inst);
            match inst.forward_device_id() {
                Some(dev_id) if !dev_id.is_empty() => server::trigger_wake_from_viewer_for(dev_id),
                _ => server::trigger_wake_from_viewer(),
            }
            set_transfer_banner_for_inst(
                &inst,
                if is_zh() {
                    "⚡ 已发送唤醒信号与 WoL 魔术包".to_string()
                } else {
                    "⚡ Wake signal & WoL packets sent".to_string()
                },
                3,
            );
        }
        TitleBarAction::Snip => {
            let ok = match inst.forward_device_id() {
                Some(dev_id) if !dev_id.is_empty() => server::trigger_laptop_snip_for(dev_id),
                _ => server::trigger_laptop_snip(),
            };
            if !ok {
                set_transfer_banner_for_inst(
                    &inst,
                    if is_zh() {
                        "未连接笔记本，无法截图".to_string()
                    } else {
                        "Laptop not connected".to_string()
                    },
                    2,
                );
            }
        }
        TitleBarAction::Fullscreen => {
            set_fullscreen(hwnd, !current_fullscreen());
        }
        TitleBarAction::Settings => {
            if !inst.is_reverse() {
                titlebar::open_settings_dialog(hwnd);
            }
        }
        TitleBarAction::ReverseMonitor => {
            if inst.is_reverse() {
                let (next_mon, cnt) = if let Ok(mut m) = reverse_meta().lock() {
                    let cnt = m.monitor_count.max(1);
                    let next = (m.monitor_index + 1) % cnt;
                    m.monitor_index = next;
                    (next, cnt)
                } else {
                    (0, 1)
                };
                if let Ok(mut vq) = inst.video_worker.0.lock() {
                    vq.frames.clear();
                    vq.awaiting_keyframe = true;
                    vq.last_idr_req = None;
                }
                let _ = client::send_reverse_switch_monitor(next_mon as u8);
                set_transfer_banner_for_inst(
                    &inst,
                    if is_zh() {
                        format!("🖥 已切换至台式机屏幕 {}/{cnt}", next_mon + 1)
                    } else {
                        format!("🖥 Switched to Desktop monitor {}/{cnt}", next_mon + 1)
                    },
                    2,
                );
                update_title(hwnd);
                titlebar::invalidate_bar(hwnd, top_inset(hwnd));
            }
        }
        TitleBarAction::ReverseSendSas => {
            if inst.is_reverse() {
                let ok = client::send_reverse_sas();
                set_transfer_banner_for_inst(
                    &inst,
                    if ok {
                        if is_zh() {
                            "🔑 已向台式机发送 Ctrl+Alt+Del".to_string()
                        } else {
                            "🔑 Sent Ctrl+Alt+Del to Desktop".to_string()
                        }
                    } else if is_zh() {
                        "⚠ 发送 Ctrl+Alt+Del 失败（请确认台式机已安装系统服务）".to_string()
                    } else {
                        "⚠ Failed to send Ctrl+Alt+Del (requires Host System Service)".to_string()
                    },
                    3,
                );
            }
        }
        TitleBarAction::ReverseReturn => {
            if inst.is_reverse() {
                release_and_close_reverse(hwnd);
            }
        }
    }
}

/// Map a viewer window client coordinate (`lparam`) into normalized `0..=65535` remote virtual-desktop coordinates.
fn map_lparam_to_norm(hwnd: isize, lparam: isize) -> Option<(u16, u16)> {
    let inst = inst_for_hwnd(hwnd);
    let img_w = inst.last_w.load(Ordering::Relaxed) as i32;
    let img_h = inst.last_h.load(Ordering::Relaxed) as i32;
    if img_w <= 0 || img_h <= 0 {
        return None;
    }
    let client = win32::get_client_rect(hwnd);
    let top = top_inset(hwnd);
    let cw = (client.right - client.left).max(1);
    let vh = ((client.bottom - client.top) - top).max(1);
    let (dx, dy, dw, dh) = win32::fit_rect(cw, vh, img_w, img_h);
    if dw <= 0 || dh <= 0 {
        return None;
    }

    let mx = (lparam & 0xFFFF) as i16 as i32;
    let my = ((lparam >> 16) & 0xFFFF) as i16 as i32 - top;

    let rx = (mx - dx).clamp(0, dw - 1) as i64;
    let ry = (my - dy).clamp(0, dh - 1) as i64;
    let nx = if dw > 1 {
        ((rx * 65535 + (dw as i64 - 1) / 2) / (dw as i64 - 1)).clamp(0, 65535) as u16
    } else {
        0
    };
    let ny = if dh > 1 {
        ((ry * 65535 + (dh as i64 - 1) / 2) / (dh as i64 - 1)).clamp(0, 65535) as u16
    } else {
        0
    };
    Some((nx, ny))
}

fn is_point_in_video(hwnd: isize, mx: i32, my: i32) -> bool {
    let top = top_inset(hwnd);
    if my < top {
        return false;
    }
    let inst = inst_for_hwnd(hwnd);
    let img_w = inst.last_w.load(Ordering::Relaxed) as i32;
    let img_h = inst.last_h.load(Ordering::Relaxed) as i32;
    if img_w <= 0 || img_h <= 0 {
        return false;
    }
    let client = win32::get_client_rect(hwnd);
    let cw = (client.right - client.left).max(1);
    let vh = ((client.bottom - client.top) - top).max(1);
    let (dx, dy, dw, dh) = win32::fit_rect(cw, vh, img_w, img_h);
    let vy = my - top;
    dw > 0 && dh > 0 && mx >= dx && mx < dx + dw && vy >= dy && vy < dy + dh
}

/// Synchronize child video surface (`video_hwnd`), DXGI SwapChain / D2D dimensions, and titlebar
/// immediately after entering or exiting borderless fullscreen — even if `(cw, ch)` did not change!
fn sync_viewer_layout_after_mode_change(hwnd: isize) {
    let inst = inst_for_hwnd(hwnd);
    let client = win32::get_client_rect(hwnd);
    let cw = (client.right - client.left).max(0) as u32;
    let ch = (client.bottom - client.top).max(0) as u32;
    if cw == 0 || ch == 0 {
        return;
    }
    let top = top_inset(hwnd);
    let vh = (ch as i32 - top).max(1) as u32;
    let (vhwnd, has_d2d) = VIEWER_LOCAL.with(|c| {
        let mut ui = c.borrow_mut();
        ui.high_quality_next = true;
        (ui.video_hwnd, ui.d2d.is_some())
    });
    if vhwnd != 0 {
        win32::position_child_window(vhwnd, 0, top, cw as i32, vh as i32);
    }
    if vhwnd != 0 && !has_d2d && !inst.hw_init_failed.load(Ordering::Acquire) {
        if let Ok(mut st) = inst.video_worker.0.lock()
            && st.target_hwnd == vhwnd
        {
            st.resize_req = Some((cw, vh));
            st.repaint_req = true;
            inst.video_worker.1.notify_one();
        }
    } else if has_d2d {
        VIEWER_LOCAL.with(|c| {
            if let Some(d2d) = c.borrow_mut().d2d.as_mut() {
                d2d.resize(cw, vh);
            }
        });
    }
    update_title(hwnd);
    win32::invalidate_window_no_erase(hwnd);
}

fn set_fullscreen(hwnd: isize, enable: bool) {
    let inst = inst_for_hwnd(hwnd);
    let (should_change, was_maximized, saved_style, saved_rect, saved_placement) =
        VIEWER_LOCAL.with(|cell| {
            let mut st = cell.borrow_mut();
            if st.active == enable {
                return (false, false, 0, win32::RECT::default(), None);
            }
            if enable {
                st.was_maximized = win32::is_window_maximized(hwnd);
                st.placement = win32::get_window_placement(hwnd);
                st.style = (win32::get_window_style(hwnd) & !win32::WS_MAXIMIZE)
                    | win32::WS_OVERLAPPEDWINDOW;
                st.rect = win32::get_window_rect(hwnd);
                st.active = true;
                (true, st.was_maximized, st.style, st.rect, st.placement)
            } else {
                st.active = false;
                (true, st.was_maximized, st.style, st.rect, st.placement)
            }
        });
    if !should_change {
        return;
    }
    inst.fullscreen_active.store(enable, Ordering::Release);
    update_focused_fullscreen_if(hwnd, inst.vgen(), enable);
    if enable {
        let mon = win32::get_monitor_rect_for_window(hwnd);
        let popup_style =
            (saved_style & !(win32::WS_OVERLAPPEDWINDOW | win32::WS_MAXIMIZE))
                | 0x8000_0000
                | win32::WS_VISIBLE
                | win32::WS_CLIPCHILDREN;
        win32::set_window_style_only(hwnd, popup_style);
        win32::set_window_pos_rect(hwnd, mon, false);
        sync_viewer_layout_after_mode_change(hwnd);
        if inst.is_reverse() {
            let host_name = build_reverse_bar_spec().host_name;
            titlebar::show_reverse_fullscreen_bar(hwnd, mon, &host_name, true);
        } else {
            // Show auto-hide top-center `[⤢ 退出全屏 (F11)]` capsule for 3.5s (and on top-edge hover)
            titlebar::show_fullscreen_bar(hwnd, mon, true);
        }
    } else {
        titlebar::destroy_fullscreen_bar();
        let restore_style = (saved_style & !(0x8000_0000 | win32::WS_MAXIMIZE))
            | win32::WS_OVERLAPPEDWINDOW
            | win32::WS_VISIBLE
            | win32::WS_CLIPCHILDREN;
        win32::set_window_style_only(hwnd, restore_style);
        if was_maximized {
            // Reset internal normal placement cleanly before re-maximizing so Windows recalculates
            // work-area bounds, taskbar visibility, and WM_NCCALCSIZE from scratch!
            if let Some(mut wp) = saved_placement {
                wp.show_cmd = 1; // SW_SHOWNORMAL
                let _ = win32::set_window_placement(hwnd, &wp);
            } else {
                win32::show_window(hwnd, win32::SW_RESTORE);
            }
            win32::show_window(hwnd, win32::SW_MAXIMIZE);
        } else {
            win32::show_window(hwnd, win32::SW_RESTORE);
            let restore_rc = if (saved_rect.right - saved_rect.left) >= 320
                && (saved_rect.bottom - saved_rect.top) >= 200
            {
                saved_rect
            } else if let Some(wp) = saved_placement {
                wp.normal_position
            } else {
                win32::RECT {
                    left: 120,
                    top: 80,
                    right: 1400,
                    bottom: 800,
                }
            };
            win32::set_window_pos_rect(hwnd, restore_rc, false);
        }
        titlebar::extend_dwm_frame(hwnd);
        win32::refresh_window_frame(hwnd);
        sync_viewer_layout_after_mode_change(hwnd);
    }
}

unsafe extern "system" fn video_child_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    match msg {
        // Completely input-transparent so every mouse move, click, cursor shape, hover-leave,
        // and file drag-drop routes straight to the parent RustKvmRemoteViewer window!
        win32::WM_NCHITTEST => win32::HTTRANSPARENT,
        win32::WM_ERASEBKGND => 1,
        win32::WM_PAINT => {
            win32::validate_window(hwnd);
            0
        }
        _ => win32::default_wnd_proc(hwnd, msg, wparam, lparam),
    }
}

/// Create the child `RustKvmVideoSurface` HWND without holding any `VIEWER_LOCAL` RefCell borrow
/// across `CreateWindowExW` (which synchronously sends Win32 messages back into `viewer_wnd_proc`!).
fn ensure_video_child_on_ui(parent: isize) -> isize {
    let (existing, active, bg_brush) = VIEWER_LOCAL.with(|c| {
        let ui = c.borrow();
        (ui.video_hwnd, ui.active, ui.video_bg_brush)
    });
    if existing != 0 {
        return existing;
    }
    let top = titlebar::bar_height(parent, active);
    let created = win32::create_video_child_window_at(
        parent,
        VIDEO_CHILD_CLASS,
        video_child_wnd_proc,
        bg_brush,
        top,
    )
    .unwrap_or(0);
    if created != 0 {
        VIEWER_LOCAL.with(|c| c.borrow_mut().video_hwnd = created);
    }
    created
}

/// Synchronously detach the off-UI-thread GPU SwapChain without risking SendMessage deadlocks.
/// MUST ONLY be called with ZERO `VIEWER_LOCAL` RefCell borrows held (since `PeekMessageW`
/// dispatches incoming inter-thread `SendMessage` calls straight into `viewer_wnd_proc`!).
/// Uses a shared `detach_waiters` list keyed by `child_gen` so reentrant detach calls NEVER drop
/// an earlier waiter's confirmation, and lock failure conservatively returns `false` (P1-9).
fn detach_video_worker_on_ui(inst: &ViewerInstance, clear_queue: bool) -> bool {
    let rx = if inst.video_worker_running.load(Ordering::Acquire) {
        if let Ok(mut st) = inst.video_worker.0.lock() {
            let (tx, rx) = mpsc::channel::<()>();
            st.child_gen = st.child_gen.wrapping_add(1);
            st.target_hwnd = 0;
            st.resize_req = None;
            st.repaint_req = false;
            if clear_queue {
                st.frames.clear();
                st.awaiting_keyframe = true;
                st.last_idr_req = None;
            }
            st.detach_waiters.push(tx);
            inst.video_worker.1.notify_all();
            Some(rx)
        } else {
            return false;
        }
    } else {
        if let Ok(mut st) = inst.video_worker.0.lock() {
            st.child_gen = st.child_gen.wrapping_add(1);
            st.target_hwnd = 0;
            st.resize_req = None;
            st.repaint_req = false;
            if clear_queue {
                st.frames.clear();
                st.awaiting_keyframe = true;
                st.last_idr_req = None;
            }
        } else {
            return false;
        }
        None
    };

    if let Some(rx) = rx {
        let deadline = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < deadline {
            win32::pump_sent_messages_once();
            match rx.try_recv() {
                Ok(()) => return true,
                Err(mpsc::TryRecvError::Disconnected) => {
                    return !inst.video_worker_running.load(Ordering::Acquire);
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
            if !inst.video_worker_running.load(Ordering::Acquire) {
                return true;
            }
            win32::sleep_half_ms();
        }
        return false;
    }
    true
}

/// Release GPU SwapChain & D2D target AND destroy the child video HWND safely without holding
/// any `VIEWER_LOCAL` RefCell borrow across `PeekMessageW` or `DestroyWindow`!
fn destroy_video_child_on_ui(inst: &ViewerInstance) {
    let old_hwnd = VIEWER_LOCAL.with(|c| {
        let mut ui = c.borrow_mut();
        let h = ui.video_hwnd;
        ui.video_hwnd = 0;
        ui.d2d = None;
        ui.d2d_tried = false;
        h
    });
    let had_worker_target = inst
        .video_worker
        .0
        .lock()
        .map(|st| st.target_hwnd != 0)
        .unwrap_or(true);
    let detached = if old_hwnd != 0 || had_worker_target {
        detach_video_worker_on_ui(inst, true)
    } else {
        true
    };
    inst.hw_init_failed.store(false, Ordering::Release);
    if old_hwnd != 0 {
        if detached {
            win32::destroy_window(old_hwnd);
        } else {
            // Worker did not acknowledge SwapChain release within 1.5s: hide & defer destruction
            // until after the decode worker finishes exiting in `run_viewer_thread` (P1-9).
            win32::show_window(old_hwnd, win32::SW_HIDE);
            VIEWER_LOCAL.with(|c| c.borrow_mut().pending_orphan_children.push(old_hwnd));
        }
    }
}

/// Release GPU SwapChain/D2D, destroy the Flip-Model child video HWND, and wipe any cached image
/// pixels so the Remote Desktop Viewer switches immediately to an unobstructed pure `#000000` black screen.
fn enter_black_sleep_screen_on_ui(hwnd: isize) {
    let inst = inst_for_hwnd(hwnd);
    destroy_video_child_on_ui(&inst);
    VIEWER_LOCAL.with(|cell| {
        let ui = &mut *cell.borrow_mut();
        if let Some(gdi) = ui.gdi_fallback.as_mut() {
            gdi.clear_image();
        }
    });
    win32::invalidate_window_no_erase(hwnd);
    win32::update_window(hwnd);
}

fn handle_button_msg(hwnd: isize, lparam: isize, btn: MouseButton, down: bool) {
    let inst = inst_for_hwnd(hwnd);
    let is_rev = inst.is_reverse();
    // Always release local mouse button counter & SetCapture on button-up BEFORE sleep/connection
    // gates so disconnecting or blanking mid-drag NEVER traps local mouse capture (P2-4)!
    if !down {
        let count = VIEWER_LOCAL.with(|cell| {
            let mut st = cell.borrow_mut();
            st.buttons_down = st.buttons_down.saturating_sub(1);
            st.buttons_down
        });
        if count == 0 {
            win32::release_capture();
        }
    }
    if !is_rev {
        let sleep_mode = inst.current_sleep_mode();
        if sleep_mode.is_overlay_active() {
            // Clicking anywhere on a genuine Display-Off / Sleeping black screen wakes THIS laptop immediately
            // WITHOUT forwarding a stray click to the underlying laptop app!
            if down && btn == MouseButton::Left {
                win32::focus_window(hwnd);
                if let Ok(mut st) = inst.frame_state.lock() {
                    st.sleep_mode = SleepOverlayMode::Waking(Instant::now());
                    st.sleep_since = None;
                }
                match inst.forward_device_id() {
                    Some(dev_id) if !dev_id.is_empty() => {
                        server::trigger_wake_from_viewer_for(dev_id)
                    }
                    _ => server::trigger_wake_from_viewer(),
                }
                update_title(hwnd);
                win32::invalidate_window_no_erase(hwnd);
            }
            return;
        }
    }
    if !inst.is_connected() {
        // Disconnected while awake (not sleeping): focus window and ignore stray clicks without falsely
        // claiming "Waking laptop..."! (User can always click the explicit `⚡ Wake` titlebar pill for WoL.)
        if down && btn == MouseButton::Left {
            win32::focus_window(hwnd);
        }
        return;
    }
    if down {
        // Focus without ShowWindow(SW_RESTORE) so maximized / resized viewer windows never snap back!
        win32::focus_window(hwnd);
        let count = VIEWER_LOCAL.with(|cell| {
            let mut st = cell.borrow_mut();
            st.buttons_down = st.buttons_down.saturating_add(1);
            st.buttons_down
        });
        if count == 1 {
            win32::set_capture(hwnd);
        }
    }
    if is_rev {
        if let Some((nx, ny)) = map_lparam_to_norm(hwnd, lparam) {
            // Click coordinates go strictly ordered on TCP right before MouseButton (contract #3)
            let _ = client::send_reverse_mouse_abs_reliable(nx, ny);
        }
        let _ = client::send_reverse_mouse_btn(btn, down);
    } else if let Some(dev_id) = inst.forward_device_id()
        && !dev_id.is_empty()
    {
        if let Some((nx, ny)) = map_lparam_to_norm(hwnd, lparam) {
            let _ = server::send_viewer_mouse_abs_for(dev_id, nx, ny, true);
        }
        let _ = server::send_viewer_mouse_button_for(dev_id, btn, down);
    }
}

/// Upload dirty rect to Direct2D VRAM and present immediately on GPU (zero `WM_PAINT` starvation!).
/// Returns `true` if presented via Direct2D; `false` if caller should fall back to GDI `WM_PAINT`.
fn present_d2d_frame(hwnd: isize) -> bool {
    let inst = inst_for_hwnd(hwnd);
    // Never create a throwaway D2D child HWND while in H.264 mode or before any tile image exists
    // (otherwise WM_PAINT racing ahead of WM_APP_VIDEO_READY creates and tears down a child HWND!).
    let has_tile_image = inst
        .frame_state
        .lock()
        .map(|st| !st.video_mode && st.decoder.width > 0 && st.decoder.height > 0)
        .unwrap_or(false);
    if !has_tile_image {
        return false;
    }
    let target = ensure_video_child_on_ui(hwnd);
    if target == 0 {
        return false;
    }
    let (has_image, used_d2d, target_hwnd) = VIEWER_LOCAL.with(|cell| {
        let ui = &mut *cell.borrow_mut();
        if !ui.d2d_tried {
            ui.d2d_tried = true;
            ui.d2d = D2dViewerRenderer::new();
        }
        if let Ok(mut st) = inst.frame_state.lock() {
            let has_img = st.decoder.width > 0 && st.decoder.height > 0;
            let changed = st.frame_gen != ui.d2d_uploaded_gen;
            let mut d2d_ok = false;
            if has_img {
                if let Some(d2d) = ui.d2d.as_mut() {
                    if changed || !d2d.has_bitmap() {
                        let dirty = if st.need_full_upload || !d2d.has_bitmap() {
                            None
                        } else {
                            st.pending_dirty.map(|b| (b.left, b.top, b.right, b.bottom))
                        };
                        d2d_ok = d2d.upload_bgra(
                            target,
                            &st.decoder.bgra,
                            st.decoder.width as u32,
                            st.decoder.height as u32,
                            dirty,
                        );
                        if d2d_ok {
                            st.pending_dirty = None;
                            st.need_full_upload = false;
                            ui.d2d_uploaded_gen = st.frame_gen;
                        }
                    } else {
                        d2d_ok = true;
                    }
                }
            } else {
                if let Some(d2d) = ui.d2d.as_mut() {
                    d2d.clear_bitmap();
                }
                ui.d2d_uploaded_gen = st.frame_gen;
            }
            (has_img, d2d_ok, target)
        } else {
            (false, false, target)
        }
    });

    if has_image && used_d2d && target_hwnd != 0 {
        VIEWER_LOCAL.with(|cell| {
            let ui = &mut *cell.borrow_mut();
            ui.d2d.as_mut().map(|d| d.paint(target_hwnd)).unwrap_or(false)
        })
    } else {
        false
    }
}

/// Create & attach the dedicated child `RustKvmVideoSurface` HWND on the UI thread (once per stream/wake),
/// then hand off 100% of H.264 decode & DXGI SwapChain presentation to `viewer-hw-decode`!
fn attach_video_child_on_ui(hwnd: isize) {
    let inst = inst_for_hwnd(hwnd);
    if inst.current_sleep_mode().is_overlay_active()
        || inst.hw_init_failed.load(Ordering::Acquire)
        || inst.is_closing_or_cancelled()
    {
        return;
    }
    let old_d2d_hwnd = VIEWER_LOCAL.with(|cell| {
        let ui = &mut *cell.borrow_mut();
        ui.gdi_fallback = None;
        if ui.d2d.is_some() {
            ui.d2d = None;
            ui.d2d_tried = false;
            let h = ui.video_hwnd;
            ui.video_hwnd = 0;
            h
        } else {
            0
        }
    });
    if old_d2d_hwnd != 0 {
        // Switching from D2D tile fallback (e.g. Lock Screen / UAC) back to H.264:
        // tear down the old D2D child HWND WITHOUT clearing `inst.video_worker.0.frames` so the
        // freshly-arrived H.264 IDR keyframe is preserved and decoded on frame 0!
        let had_worker_target = inst
            .video_worker
            .0
            .lock()
            .map(|st| st.target_hwnd != 0)
            .unwrap_or(true);
        let detached = if had_worker_target {
            detach_video_worker_on_ui(&inst, false)
        } else {
            true
        };
        if detached {
            win32::destroy_window(old_d2d_hwnd);
        } else {
            win32::show_window(old_d2d_hwnd, win32::SW_HIDE);
            VIEWER_LOCAL.with(|c| c.borrow_mut().pending_orphan_children.push(old_d2d_hwnd));
        }
    }
    let vhwnd = ensure_video_child_on_ui(hwnd);
    let mut need_idr = false;
    if vhwnd != 0
        && let Ok(mut st) = inst.video_worker.0.lock()
    {
        st.target_hwnd = vhwnd;
        // If only orphan P-frames are queued for a brand-new HWND, drop them and request an IDR now!
        if !st.frames.is_empty() && !st.frames.iter().any(|f| f.keyframe) {
            st.frames.clear();
            st.awaiting_keyframe = true;
            st.last_idr_req = Some(Instant::now());
            need_idr = true;
        }
        inst.video_worker.1.notify_all();
    }
    if need_idr {
        inst.refresh_stream_fps(hwnd);
        inst.request_keyframe();
    }
}

/// Dedicated per-window off-UI-thread RTX/NVDEC Hardware H.264 decoder & DXGI SwapChain presenter.
/// Completely decoupled from `WM_MOUSEMOVE` / `WM_NCHITTEST` / `WM_TIMER` so 1000Hz mouse movement
/// while opening/closing windows NEVER starves 120fps video presentation!
fn run_video_decode_worker(inst: Arc<ViewerInstance>, vgen: u64, stop_flag: Arc<AtomicBool>) {
    win32::disable_win11_timer_and_power_throttling();
    win32::boost_current_thread_priority();
    inst.video_worker_gen.store(vgen, Ordering::Release);
    inst.video_worker_running.store(true, Ordering::Release);

    let worker = Arc::clone(&inst.video_worker);
    let mut hw_dec: Option<HwH264Presenter> = None;
    let mut bound_hwnd: isize = 0;
    let mut stat_win = Instant::now();
    let mut stat_frames: u32 = 0;
    let mut stat_pres_frames: u32 = 0;
    let mut stat_dec_us: u64 = 0;
    let mut stat_pres_us: u64 = 0;
    let mut stat_max_us: u64 = 0;
    let mut stat_batch_max: usize = 0;
    let mut stat_skips: u32 = 0;
    let mut stat_dims: (u32, u32) = (0, 0);
    let mut stat_win_dims: (u32, u32) = (0, 0);
    let mut stat_tearing: bool = false;
    let mut stat_sharp: u32 = 0;
    let mut stat_sharp_us: u64 = 0;
    let mut stat_sharp_dims: (u32, u32) = (0, 0);
    let mut consecutive_zero_out: u32 = 0;
    let mut last_idr_log = Instant::now() - Duration::from_secs(5);

    loop {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        let (target_hwnd, resize_req, repaint_req, detach_waiters, stop, batch, tick) = {
            let Ok(mut st) = worker.0.lock() else {
                break;
            };
            while !stop_flag.load(Ordering::Acquire)
                && !st.stop
                && (st.worker_gen == 0 || st.worker_gen == vgen)
                && st.detach_waiters.is_empty()
                && (st.target_hwnd == 0
                    || (st.frames.is_empty()
                        && st.resize_req.is_none()
                        && !st.repaint_req
                        && !st.vsync_tick))
            {
                st = match worker.1.wait(st) {
                    Ok(g) => g,
                    Err(_) => {
                        drop(hw_dec);
                        if inst.video_worker_gen.load(Ordering::Acquire) == vgen {
                            inst.video_worker_running.store(false, Ordering::Release);
                        }
                        return;
                    }
                };
            }
            let stale_gen = st.worker_gen != 0 && st.worker_gen != vgen;
            let stop = stop_flag.load(Ordering::Acquire) || st.stop || stale_gen;
            let target = st.target_hwnd;
            let resize = if stop { None } else { st.resize_req.take() };
            let repaint = if stop {
                false
            } else {
                std::mem::take(&mut st.repaint_req)
            };
            let tick = if stop {
                false
            } else {
                std::mem::take(&mut st.vsync_tick)
            };
            let waiters = if stale_gen {
                Vec::new()
            } else {
                std::mem::take(&mut st.detach_waiters)
            };
            let batch: Vec<IncomingVideoFrame> = if !stop && waiters.is_empty() && target != 0 {
                st.frames.drain(..).collect()
            } else {
                Vec::new()
            };
            (target, resize, repaint, waiters, stop, batch, tick)
        };

        if !detach_waiters.is_empty() {
            hw_dec = None;
            bound_hwnd = 0;
            for ack in detach_waiters {
                let _ = ack.send(());
            }
            if stop {
                break;
            }
            continue;
        }
        if stop {
            break;
        }
        if target_hwnd == 0 {
            continue;
        }
        if bound_hwnd != target_hwnd {
            hw_dec = None;
            bound_hwnd = target_hwnd;
        }
        if let Some((cw, vh)) = resize_req
            && let Some(dec) = hw_dec.as_mut()
            && !dec.resize(cw, vh)
        {
            hw_dec = None;
        }

        let pacer_on = inst.pacer_active.load(Ordering::Acquire);
        if let Some(dec) = hw_dec.as_mut() {
            dec.set_paced(pacer_on);
        }

        let mut presented_in_batch = false;
        if !batch.is_empty() && !inst.current_sleep_mode().is_overlay_active() {
            let batch_len = batch.len();
            if batch_len > stat_batch_max {
                stat_batch_max = batch_len;
            }
            let last_idx = batch_len.saturating_sub(1);
            // When vsync pacing is active, enqueue every decoded frame into the FIFO pace ring so a
            // 2-frame jitter burst spreads smoothly across two refreshes instead of dropping frame 1!
            // When unpaced, decode every packet in DPB order and present only the freshest frame.
            let skip_intermediates = !pacer_on && batch_len > 1;
            let mut decoded_any_unpresented = false;
            let mut need_idr = false;
            let mut idr_reason: &'static str = "";
            let mut new_hw_accel: Option<bool> = None;

            for (idx, pkt) in batch.into_iter().enumerate() {
                let w = pkt.width as u32;
                let h = pkt.height as u32;
                if pkt.codec == VIDEO_CODEC_LOSSLESS_TILES {
                    if let Some(dec) = hw_dec.as_mut() {
                        let t_s = Instant::now();
                        if let Ok(true) =
                            dec.present_lossless_tiles(pkt.width, pkt.height, pkt.keyframe, &pkt.data)
                        {
                            let s_us = t_s.elapsed().as_micros() as u64;
                            stat_sharp = stat_sharp.saturating_add(1);
                            stat_sharp_us = stat_sharp_us.saturating_add(s_us);
                            stat_sharp_dims = (w, h);
                            stat_win_dims = dec.win_dims();
                            presented_in_batch = true;
                        }
                    }
                    continue;
                }
                let need_new = match hw_dec.as_ref() {
                    Some(dec) => dec.video_dims() != (w, h),
                    None => true,
                };
                if need_new && !pkt.keyframe {
                    // Never feed a pre-IDR orphan P-frame into a brand-new or resized MFT decoder!
                    need_idr = true;
                    idr_reason = "dropped pre-IDR P-frame for fresh decoder";
                    continue;
                }
                if need_new {
                    drop(hw_dec.take());
                    consecutive_zero_out = 0;
                    hw_dec = HwH264Presenter::new(target_hwnd, w, h);
                    if let Some(ref mut dec) = hw_dec {
                        dec.set_paced(pacer_on);
                        let (ww, wh) = dec.win_dims();
                        let rc = win32::get_window_rect(target_hwnd);
                        server::log_viewer_telemetry(format!(
                            "[Viewer] SwapChain init: {w}x{h} -> {ww}x{wh} rect=({},{})-({},{}) | hw_dec={} | tearing={} | paced={}",
                            rc.left,
                            rc.top,
                            rc.right,
                            rc.bottom,
                            dec.hw_accelerated,
                            dec.allow_tearing(),
                            pacer_on
                        ));
                    } else {
                        inst.hw_init_failed.store(true, Ordering::Release);
                        break;
                    }
                    decoded_any_unpresented = false;
                }
                let present_now = !skip_intermediates || idx == last_idx;
                if !present_now {
                    stat_skips = stat_skips.saturating_add(1);
                }
                if let Some(dec) = hw_dec.as_mut() {
                    new_hw_accel = Some(dec.hw_accelerated);
                    let t_dec = Instant::now();
                    match dec.decode_packet(w, h, pkt.keyframe, &pkt.data, present_now) {
                        Ok(n) => {
                            let tot_us = t_dec.elapsed().as_micros() as u64;
                            let pres_us = dec.last_present_us();
                            stat_frames = stat_frames.saturating_add(n);
                            stat_dec_us = stat_dec_us.saturating_add(tot_us.saturating_sub(pres_us));
                            if pres_us > 0 {
                                stat_pres_us = stat_pres_us.saturating_add(pres_us);
                                stat_pres_frames = stat_pres_frames.saturating_add(1);
                                presented_in_batch = true;
                            }
                            if tot_us > stat_max_us {
                                stat_max_us = tot_us;
                            }
                            stat_dims = (w, h);
                            stat_win_dims = dec.win_dims();
                            stat_tearing = dec.allow_tearing();
                            if n > 0 {
                                consecutive_zero_out = 0;
                                decoded_any_unpresented = !pacer_on && !present_now;
                            } else {
                                consecutive_zero_out = consecutive_zero_out.saturating_add(1);
                                if idx == last_idx && decoded_any_unpresented {
                                    let _ = dec.present_cached();
                                    presented_in_batch = true;
                                    decoded_any_unpresented = false;
                                }
                                if consecutive_zero_out >= 2 {
                                    need_idr = true;
                                    idr_reason = "decoder produced 0 frames (NEED_MORE_INPUT)";
                                    consecutive_zero_out = 0;
                                    break;
                                }
                            }
                        }
                        Err(reason) => {
                            need_idr = true;
                            idr_reason = reason;
                            consecutive_zero_out = 0;
                            break;
                        }
                    }
                }
            }

            if let Some(hw_accel) = new_hw_accel {
                let changed = if let Ok(mut st) = inst.frame_state.lock() {
                    let diff = st.hw_video_accel != hw_accel;
                    st.hw_video_accel = hw_accel;
                    diff
                } else {
                    false
                };
                if changed {
                    let hwnd = inst.hwnd();
                    if hwnd != 0 {
                        unsafe {
                            let _ = win32::PostMessageW(hwnd, WM_APP_REFRESH_TITLEBAR, 0, 0);
                        }
                    }
                }
            }

            if need_idr {
                if last_idr_log.elapsed() >= Duration::from_secs(1) {
                    last_idr_log = Instant::now();
                    server::log_viewer_telemetry(format!(
                        "[Viewer] Requesting fresh IDR keyframe ({idr_reason})"
                    ));
                }
                if let Ok(mut st) = worker.0.lock() {
                    st.frames.clear();
                    st.awaiting_keyframe = true;
                    st.last_idr_req = Some(Instant::now());
                }
                inst.request_keyframe();
            }
        }

        // Vsync-paced presentation: present at most ONE queued frame per display refresh tick.
        let mut presented_on_tick = false;
        if tick
            && !inst.current_sleep_mode().is_overlay_active()
            && let Some(dec) = hw_dec.as_mut()
            && dec.is_paced()
            && dec.present_paced_tick()
        {
            presented_on_tick = true;
            let pres_us = dec.last_present_us();
            stat_pres_us = stat_pres_us.saturating_add(pres_us);
            stat_pres_frames = stat_pres_frames.saturating_add(1);
            if pres_us > stat_max_us {
                stat_max_us = pres_us;
            }
        }

        if repaint_req
            && !presented_in_batch
            && !presented_on_tick
            && let Some(dec) = hw_dec.as_mut()
        {
            let _ = dec.present_cached();
        }

        if stat_win.elapsed() >= Duration::from_secs(5) {
            if stat_frames >= 1 {
                let secs = stat_win.elapsed().as_secs_f64().max(0.1);
                let avg_fps = stat_frames as f64 / secs;
                let avg_dec_ms = stat_dec_us as f64 / (stat_frames as f64 * 1000.0);
                let avg_pres_ms = stat_pres_us as f64 / (stat_pres_frames.max(1) as f64 * 1000.0);
                let max_ms = stat_max_us as f64 / 1000.0;
                let ps = hw_dec.as_mut().map(|d| d.take_pace_stats()).unwrap_or_default();
                let sharp_str = if stat_sharp > 0 {
                    format!(
                        " | sharp={}({}x{}, {:.2}ms)",
                        stat_sharp,
                        stat_sharp_dims.0,
                        stat_sharp_dims.1,
                        stat_sharp_us as f64 / (stat_sharp as f64 * 1000.0)
                    )
                } else {
                    String::new()
                };
                server::log_viewer_telemetry(format!(
                    "[Viewer] HW H.264 decode ({}x{} -> {}x{}): {:.1} fps | dec {:.2}ms | pres {:.2}ms (max {:.1}ms) | bmax={} | skip={} | tearing={} | pace={}(p={} rep={} drop={} qmax={}){sharp_str}",
                    stat_dims.0,
                    stat_dims.1,
                    stat_win_dims.0,
                    stat_win_dims.1,
                    avg_fps,
                    avg_dec_ms,
                    avg_pres_ms,
                    max_ms,
                    stat_batch_max,
                    stat_skips,
                    stat_tearing,
                    pacer_on,
                    ps.presented,
                    ps.repeats,
                    ps.dropped,
                    ps.max_queue
                ));
            } else if stat_sharp >= 1 {
                server::log_viewer_telemetry(format!(
                    "[Viewer] Lossless 4:4:4 sharp ({}x{} -> {}x{}): {} frame(s) | avg {:.2}ms",
                    stat_sharp_dims.0,
                    stat_sharp_dims.1,
                    stat_win_dims.0,
                    stat_win_dims.1,
                    stat_sharp,
                    stat_sharp_us as f64 / (stat_sharp as f64 * 1000.0)
                ));
            }
            stat_win = Instant::now();
            stat_frames = 0;
            stat_pres_frames = 0;
            stat_dec_us = 0;
            stat_pres_us = 0;
            stat_max_us = 0;
            stat_batch_max = 0;
            stat_skips = 0;
            stat_sharp = 0;
            stat_sharp_us = 0;
        }
    }

    drop(hw_dec);
    if inst.video_worker_gen.load(Ordering::Acquire) == vgen {
        inst.video_worker_running.store(false, Ordering::Release);
    }
}

unsafe extern "system" fn viewer_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    let inst = inst_for_hwnd(hwnd);
    match msg {
        titlebar::WM_NCCALCSIZE => {
            if let Some(res) = titlebar::handle_nccalcsize(hwnd, wparam, lparam, current_fullscreen())
            {
                return res;
            }
            win32::default_wnd_proc(hwnd, msg, wparam, lparam)
        }
        win32::WM_NCHITTEST => {
            let layout = build_titlebar_layout_v2(hwnd);
            titlebar::handle_nchittest_v2(hwnd, lparam, current_fullscreen(), &layout)
        }
        titlebar::WM_ACTIVATE => {
            let active = (wparam & 0xFFFF) != 0;
            sync_focused_forward_atoms(&inst, hwnd, active);
            VIEWER_LOCAL.with(|c| c.borrow_mut().window_active = active);
            if !active && !titlebar::is_fullscreen_bar_hwnd(lparam) {
                titlebar::hide_fullscreen_bar();
            }
            titlebar::extend_dwm_frame(hwnd);
            titlebar::invalidate_bar(hwnd, top_inset(hwnd));
            win32::default_wnd_proc(hwnd, msg, wparam, lparam)
        }
        titlebar::WM_DPICHANGED => {
            // Per-Monitor-V2 contract: apply the OS-suggested DPI-scaled window rect first so
            // dragging between 192 DPI (top) and 240 DPI (bottom) monitors never leaves a stale
            // child video rect or unresized DXGI SwapChain!
            if lparam != 0 {
                let suggested = unsafe { *(lparam as *const win32::RECT) };
                win32::set_window_pos_noactivate(hwnd, suggested);
            }
            let top = top_inset(hwnd);
            let client = win32::get_client_rect(hwnd);
            let cw = (client.right - client.left).max(0) as u32;
            let ch = (client.bottom - client.top).max(0) as u32;
            if cw > 0 && ch > 0 {
                let vh = (ch as i32 - top).max(1) as u32;
                let (vhwnd, has_d2d) = VIEWER_LOCAL.with(|c| {
                    let ui = c.borrow();
                    (ui.video_hwnd, ui.d2d.is_some())
                });
                if vhwnd != 0 {
                    win32::position_child_window(vhwnd, 0, top, cw as i32, vh as i32);
                }
                if vhwnd != 0 && !has_d2d && !inst.hw_init_failed.load(Ordering::Acquire) {
                    if let Ok(mut st) = inst.video_worker.0.lock()
                        && st.target_hwnd == vhwnd
                    {
                        st.resize_req = Some((cw, vh));
                        st.repaint_req = true;
                        inst.video_worker.1.notify_one();
                    }
                } else if has_d2d {
                    VIEWER_LOCAL.with(|c| {
                        if let Some(d2d) = c.borrow_mut().d2d.as_mut() {
                            d2d.resize(cw, vh);
                        }
                    });
                }
            }
            win32::invalidate_window_no_erase(hwnd);
            if inst.refresh_stream_fps(hwnd) {
                inst.request_fps_update(inst.stream_fps());
            }
            0
        }
        win32::WM_ERASEBKGND => 1,
        WM_APP_REFRESH_TITLEBAR => {
            if !inst.is_reverse() {
                titlebar::sync_settings_blank_state(inst.laptop_blanked.load(Ordering::Acquire));
                titlebar::sync_settings_audio_state(inst.is_audio_enabled());
            }
            update_title(hwnd);
            titlebar::invalidate_bar(hwnd, top_inset(hwnd));
            0
        }
        WM_APP_REVERSE_SYNC => {
            update_title(hwnd);
            titlebar::invalidate_bar(hwnd, top_inset(hwnd));
            0
        }
        WM_APP_REVERSE_CLOSE => {
            let my_gen = VIEWER_LOCAL.with(|c| c.borrow().viewer_gen);
            if wparam != 0 && my_gen != 0 && wparam as u64 != my_gen {
                // Late close message from a superseded Reverse Viewer generation: ignore!
                return 0;
            }
            client::set_reverse_media_sink(None);
            REVERSE_CLOSE_IN_PROGRESS.store(true, Ordering::Release);
            win32::destroy_window(hwnd);
            0
        }
        titlebar::WM_APP_REVERSE_RETURN => {
            if inst.is_reverse() {
                release_and_close_reverse(hwnd);
            }
            0
        }
        WM_APP_VIDEO_READY => {
            inst.video_posted.store(false, Ordering::Release);
            if wparam != 0 && wparam as u64 != inst.render_mode_gen.load(Ordering::Acquire) {
                return 0;
            }
            attach_video_child_on_ui(hwnd);
            0
        }
        WM_APP_FRAME_READY => {
            inst.paint_pending.store(false, Ordering::Release);
            // Ignore stale tile-ready notifications that raced behind a newer H.264 IDR (P1-11)!
            if wparam != 0 && wparam as u64 != inst.render_mode_gen.load(Ordering::Acquire) {
                return 0;
            }
            let still_tile_mode = inst
                .frame_state
                .lock()
                .map(|st| !st.video_mode && !st.sleep_mode.is_overlay_active())
                .unwrap_or(false);
            if !still_tile_mode {
                return 0;
            }
            // Switching back to tile fallback (e.g. UAC Secure Desktop): tear down Flip-Model child first!
            let had_video = inst
                .video_worker
                .0
                .lock()
                .map(|st| st.target_hwnd != 0)
                .unwrap_or(false);
            if had_video {
                destroy_video_child_on_ui(&inst);
            }
            // Present straight to RTX/GPU immediately instead of waiting for lowest-priority WM_PAINT
            // (eliminates frame starvation during 1000 Hz mouse movement & window dragging!)
            if !present_d2d_frame(hwnd) {
                destroy_video_child_on_ui(&inst);
                win32::invalidate_window_no_erase(hwnd);
            }
            0
        }
        WM_APP_CONN_CHANGED => {
            if wparam == 0 || inst.current_sleep_mode().is_overlay_active() {
                enter_black_sleep_screen_on_ui(hwnd);
            } else if lparam != 0 {
                // Unbound legacy placeholder switched active device while awake: drop old H.264 MFT & SwapChain
                // without clearing freshly queued frames so the newly selected laptop gets a clean decoder!
                let detached = detach_video_worker_on_ui(&inst, false);
                let old_vhwnd = VIEWER_LOCAL.with(|cell| {
                    let ui = &mut *cell.borrow_mut();
                    ui.d2d = None;
                    ui.d2d_tried = false;
                    ui.gdi_fallback = None;
                    std::mem::replace(&mut ui.video_hwnd, 0)
                });
                if old_vhwnd != 0 {
                    if detached {
                        win32::destroy_window(old_vhwnd);
                    } else {
                        win32::show_window(old_vhwnd, win32::SW_HIDE);
                    }
                }
                let has_queued = inst
                    .video_worker
                    .0
                    .lock()
                    .map(|vq| !vq.frames.is_empty())
                    .unwrap_or(false);
                if has_queued {
                    attach_video_child_on_ui(hwnd);
                }
            }
            update_title(hwnd);
            titlebar::invalidate_bar(hwnd, top_inset(hwnd));
            win32::invalidate_window_no_erase(hwnd);
            0
        }
        WM_APP_POWER_STATE => {
            if wparam as u8 != POWER_STATE_AWAKE {
                enter_black_sleep_screen_on_ui(hwnd);
            }
            update_title(hwnd);
            win32::invalidate_window_no_erase(hwnd);
            0
        }
        WM_APP_CURSOR_CHANGED => {
            if (inst.is_reverse() || !inst.current_sleep_mode().is_overlay_active())
                && inst.is_connected()
                && let Some(pt) = win32::get_cursor_client_pos_if_over(hwnd)
                && is_point_in_video(hwnd, pt.x, pt.y)
            {
                win32::apply_cursor_shape(inst.remote_cursor_shape.load(Ordering::Acquire));
            }
            0
        }
        win32::WM_SETCURSOR => {
            let hit = (lparam & 0xFFFF) as u16;
            if hit == 1 {
                let top = top_inset(hwnd);
                if let Some(pt) = win32::get_cursor_client_pos(hwnd)
                    && pt.y < top
                {
                    win32::apply_cursor_shape(win32::CURSOR_SHAPE_ARROW);
                    return 1;
                }
                if !inst.is_reverse()
                    && (inst.current_sleep_mode().is_overlay_active() || !inst.is_connected())
                {
                    // Show pointer hand cursor over the Click-to-Resume screen
                    win32::apply_cursor_shape(11);
                    return 1;
                }
                if inst.is_connected()
                    && let Some(pt) = win32::get_cursor_client_pos(hwnd)
                    && is_point_in_video(hwnd, pt.x, pt.y)
                {
                    win32::apply_cursor_shape(inst.remote_cursor_shape.load(Ordering::Acquire));
                    return 1;
                }
            }
            win32::default_wnd_proc(hwnd, msg, wparam, lparam)
        }
        WM_APP_TOGGLE_FS => {
            let cur = VIEWER_LOCAL.with(|c| c.borrow().active);
            set_fullscreen(hwnd, !cur);
            0
        }
        WM_APP_EXIT_FS_WINDOWED => {
            set_fullscreen(hwnd, false);
            0
        }
        WM_APP_EXIT_FS => {
            set_fullscreen(hwnd, false);
            if inst.is_reverse() {
                let _ = client::send_reverse_release_all();
            } else if let Some(dev_id) = inst.forward_device_id()
                && !dev_id.is_empty()
            {
                server::on_viewer_focus_for_device(dev_id, false);
            }
            0
        }
        x if x == win32::WM_KEYDOWN as u32
            || x == win32::WM_KEYUP as u32
            || x == win32::WM_SYSKEYDOWN as u32
            || x == win32::WM_SYSKEYUP as u32 =>
        {
            let is_down = x == win32::WM_KEYDOWN as u32 || x == win32::WM_SYSKEYDOWN as u32;
            let vk = (wparam & 0xFFFF) as u16;
            if is_down
                && vk == win32::VK_F11
                && !win32::get_async_key_state(win32::VK_CONTROL)
                && !win32::get_async_key_state(win32::VK_MENU)
            {
                set_fullscreen(hwnd, !current_fullscreen());
                return 0;
            }
            if inst.is_reverse() {
                if is_down
                    && vk == win32::VK_Q
                    && win32::get_async_key_state(win32::VK_CONTROL)
                    && win32::get_async_key_state(win32::VK_MENU)
                {
                    release_and_close_reverse(hwnd);
                    return 0;
                }
                if client::is_reverse_control_active() {
                    let scan = ((lparam >> 16) & 0xFF) as u16;
                    let extended = ((lparam >> 24) & 1) != 0;
                    let _ = client::send_reverse_key(vk, scan, is_down, extended);
                    return 0;
                }
            }
            win32::default_wnd_proc(hwnd, msg, wparam, lparam)
        }
        win32::WM_TIMER => {
            if wparam == TIMER_STATS {
                if inst.is_reverse() {
                    let (still_active, newly_uipi) = sync_reverse_meta_from_client();
                    if !still_active {
                        let my_gen = VIEWER_LOCAL.with(|c| c.borrow().viewer_gen);
                        let _ = unsafe {
                            win32::PostMessageW(hwnd, WM_APP_REVERSE_CLOSE, my_gen as usize, 0)
                        };
                        return 0;
                    }
                    if newly_uipi {
                        show_uipi_warning_banner();
                    }
                }
                update_title(hwnd);
                // Viewer dragged to a monitor with a different refresh rate -> re-pace the stream.
                if inst.refresh_stream_fps(hwnd) {
                    inst.request_fps_update(inst.stream_fps());
                }
            } else if wparam == TIMER_HQ_REFINE {
                win32::kill_timer(hwnd, TIMER_HQ_REFINE);
                VIEWER_LOCAL.with(|c| c.borrow_mut().high_quality_next = true);
                win32::invalidate_window_no_erase(hwnd);
            }
            0
        }
        win32::WM_EXITSIZEMOVE => {
            let client = win32::get_client_rect(hwnd);
            let cw = (client.right - client.left).max(0) as u32;
            let ch = (client.bottom - client.top).max(0) as u32;
            if cw > 0 && ch > 0 {
                let top = top_inset(hwnd);
                let vh = (ch as i32 - top).max(1) as u32;
                let (vhwnd, has_d2d) = VIEWER_LOCAL.with(|c| {
                    let ui = c.borrow();
                    (ui.video_hwnd, ui.d2d.is_some())
                });
                if vhwnd != 0 {
                    win32::position_child_window(vhwnd, 0, top, cw as i32, vh as i32);
                }
                if vhwnd != 0 && !has_d2d && !inst.hw_init_failed.load(Ordering::Acquire) {
                    if let Ok(mut st) = inst.video_worker.0.lock()
                        && st.target_hwnd == vhwnd
                    {
                        st.resize_req = Some((cw, vh));
                        st.repaint_req = true;
                        inst.video_worker.1.notify_one();
                    }
                }
            }
            win32::invalidate_window_no_erase(hwnd);
            if inst.refresh_stream_fps(hwnd) {
                inst.request_fps_update(inst.stream_fps());
            }
            0
        }
        win32::WM_SIZE => {
            const SIZE_MINIMIZED: usize = 1;
            let cw = (lparam & 0xFFFF) as u16 as u32;
            let ch = ((lparam >> 16) & 0xFFFF) as u16 as u32;
            if wparam == SIZE_MINIMIZED || cw == 0 || ch == 0 {
                return 0;
            }
            let top = top_inset(hwnd);
            let vh = (ch as i32 - top).max(1) as u32;
            let (vhwnd, has_d2d) = VIEWER_LOCAL.with(|c| {
                let mut ui = c.borrow_mut();
                ui.high_quality_next = true;
                (ui.video_hwnd, ui.d2d.is_some())
            });
            // Never hold VIEWER_LOCAL RefCell borrow across SetWindowPos!
            if vhwnd != 0 {
                win32::position_child_window(vhwnd, 0, top, cw as i32, vh as i32);
            }
            if vhwnd != 0 && !has_d2d && !inst.hw_init_failed.load(Ordering::Acquire) {
                if let Ok(mut st) = inst.video_worker.0.lock()
                    && st.target_hwnd == vhwnd
                {
                    st.resize_req = Some((cw, vh));
                    st.repaint_req = true;
                    inst.video_worker.1.notify_one();
                }
            } else if has_d2d {
                VIEWER_LOCAL.with(|c| {
                    if let Some(d2d) = c.borrow_mut().d2d.as_mut() {
                        d2d.resize(cw, vh);
                    }
                });
            }
            // Invalidate full parent client rect (WS_CLIPCHILDREN protects video_hwnd from flicker,
            // while paint_bar_only_v2 cleans any exposed strip so old unmaximized titlebars never linger!)
            win32::invalidate_window_no_erase(hwnd);
            0
        }
        win32::WM_PAINT => {
            let is_rev = inst.is_reverse();
            let (sleep_mode, connected_now) = inst
                .frame_state
                .lock()
                .map(|st| (st.sleep_mode, st.connected))
                .unwrap_or((SleepOverlayMode::Awake, false));
            let black_sleep_active =
                (!is_rev && sleep_mode.is_overlay_active()) || !connected_now;
            let layout = build_titlebar_layout_v2(hwnd);
            let (cached_title, hov, prs, win_act) = VIEWER_LOCAL.with(|c| {
                let ui = c.borrow();
                (
                    ui.cached_title.clone(),
                    ui.hovered_action,
                    ui.pressed_action,
                    ui.window_active,
                )
            });

            if !black_sleep_active {
                let hw_child = VIEWER_LOCAL.with(|c| {
                    let ui = c.borrow();
                    if ui.video_hwnd != 0
                        && ui.d2d.is_none()
                        && !inst.hw_init_failed.load(Ordering::Acquire)
                    {
                        ui.video_hwnd
                    } else {
                        0
                    }
                });
                let hw_bound = hw_child != 0
                    && inst
                        .video_worker
                        .0
                        .lock()
                        .map(|st| st.target_hwnd == hw_child)
                        .unwrap_or(false);
                if hw_bound {
                    let need_video_repaint = if layout.height > 0 {
                        titlebar::paint_bar_only_v2(hwnd, &cached_title, &layout, hov, prs, win_act)
                    } else {
                        win32::validate_window(hwnd);
                        true
                    };
                    // Only wake the decode worker for a cached repaint when the video region below
                    // the titlebar was actually exposed (never on 500ms titlebar FPS/hover repaints!).
                    if need_video_repaint
                        && let Ok(mut st) = inst.video_worker.0.lock()
                        && st.target_hwnd == hw_child
                    {
                        st.repaint_req = true;
                        inst.video_worker.1.notify_one();
                    }
                    return 0;
                }
                if present_d2d_frame(hwnd) {
                    if layout.height > 0 {
                        let _ = titlebar::paint_bar_only_v2(
                            hwnd,
                            &cached_title,
                            &layout,
                            hov,
                            prs,
                            win_act,
                        );
                    } else {
                        win32::validate_window(hwnd);
                    }
                    return 0;
                }
                // Only tear down an actually-existing stale child HWND; NEVER clear video_worker's
                // queued IDR when video_hwnd == 0 (e.g. WM_PAINT racing ahead of WM_APP_VIDEO_READY)!
                if VIEWER_LOCAL.with(|c| c.borrow().video_hwnd != 0) {
                    destroy_video_child_on_ui(&inst);
                }
            } else {
                // Defense-in-depth: guarantee child Flip-Model video surface is destroyed before painting black!
                destroy_video_child_on_ui(&inst);
            }

            // Pure-black Sleep / Display-Off screen OR GDI tile fallback path
            let (connected, is_lossy, new_frame, has_image) = VIEWER_LOCAL.with(|cell| {
                let ui = &mut *cell.borrow_mut();
                if black_sleep_active {
                    if let Some(gdi) = ui.gdi_fallback.as_mut() {
                        gdi.clear_image();
                    }
                    return (connected_now, false, false, false);
                }
                if let Ok(mut st) = inst.frame_state.lock() {
                    let has_img = st.decoder.width > 0 && st.decoder.height > 0;
                    let had_gdi = ui.gdi_fallback.is_some();
                    let changed = !had_gdi || st.frame_gen != ui.gdi_uploaded_gen;
                    if has_img {
                        let gdi = ui.gdi_fallback.get_or_insert_with(win32::ViewerRenderer::new);
                        if changed {
                            gdi.upload_bgra(
                                &st.decoder.bgra,
                                st.decoder.width as i32,
                                st.decoder.height as i32,
                            );
                            st.pending_dirty = None;
                            st.need_full_upload = false;
                            ui.gdi_uploaded_gen = st.frame_gen;
                        }
                    } else {
                        if let Some(gdi) = ui.gdi_fallback.as_mut() {
                            gdi.clear_image();
                        }
                        ui.gdi_uploaded_gen = st.frame_gen;
                    }
                    (st.connected, st.decoder.last_frame_lossy, changed, has_img)
                } else {
                    (false, false, false, false)
                }
            });

            let overlay = if connected {
                Some(if is_rev {
                    if is_zh() {
                        "正在连接台式机画面..."
                    } else {
                        "Connecting to Desktop display..."
                    }
                } else if is_zh() {
                    "正在连接笔记本画面..."
                } else {
                    "Connecting to laptop display..."
                })
            } else {
                None
            };

            let resume_card: Option<win32::ResumeOverlay<'static>> = if is_rev {
                if !connected {
                    Some(win32::ResumeOverlay {
                        title: if is_zh() {
                            "反向控制会话已结束"
                        } else {
                            "Reverse Control Session Ended"
                        },
                        subtitle: if is_zh() {
                            "控制权已归还台式机，窗口将自动关闭"
                        } else {
                            "Control returned to Desktop — closing window"
                        },
                        waking: false,
                    })
                } else {
                    None
                }
            } else {
                match sleep_mode {
                    SleepOverlayMode::DisplayOff => Some(win32::ResumeOverlay {
                        title: if is_zh() {
                            "笔记本已息屏 · ⚡ 点击恢复"
                        } else {
                            "Laptop Display Off · ⚡ Click to Wake"
                        },
                        subtitle: if is_zh() {
                            "笔记本已息屏 · 点击屏幕任意位置立即唤醒并恢复画面"
                        } else {
                            "Laptop Display Off · Click anywhere to wake & resume"
                        },
                        waking: false,
                    }),
                    SleepOverlayMode::Sleeping => Some(win32::ResumeOverlay {
                        title: if is_zh() {
                            "笔记本已休眠 · ⚡ 点击恢复"
                        } else {
                            "Laptop Sleeping · ⚡ Click to Wake"
                        },
                        subtitle: if is_zh() {
                            "点击屏幕任意位置远程唤醒笔记本并恢复实时画面"
                        } else {
                            "Laptop Sleeping · Click anywhere to wake & resume"
                        },
                        waking: false,
                    }),
                    SleepOverlayMode::Waking(_) => Some(win32::ResumeOverlay {
                        title: if is_zh() {
                            "⚡ 正在唤醒笔记本..."
                        } else {
                            "⚡ Waking Laptop..."
                        },
                        subtitle: if is_zh() {
                            "已发送唤醒指令与 WoL 魔术包，画面恢复后将自动亮起"
                        } else {
                            "Wake signal & WoL packets sent — restoring live display..."
                        },
                        waking: true,
                    }),
                    SleepOverlayMode::Awake if !connected => Some(win32::ResumeOverlay {
                        title: if is_zh() {
                            "连接已断开 · 正在等待笔记本自动重连..."
                        } else {
                            "Disconnected · Waiting for Laptop to Reconnect..."
                        },
                        subtitle: if is_zh() {
                            "未休眠时将自动重连恢复（请确认两端密钥一致；若笔记本已休眠可点顶部「⚡ 唤醒」）"
                        } else {
                            "Auto-resumes on reconnect (verify pairing secret matches; or click '⚡ Wake' if asleep)"
                        },
                        waking: false,
                    }),
                    SleepOverlayMode::Awake => None,
                }
            };

            let hq = VIEWER_LOCAL.with(|cell| {
                let ui = &mut *cell.borrow_mut();
                let use_hq = if new_frame {
                    !is_lossy && ui.high_quality_next
                } else {
                    ui.high_quality_next
                };
                ui.high_quality_next = false;
                let gdi = ui.gdi_fallback.get_or_insert_with(win32::ViewerRenderer::new);
                gdi.paint(hwnd, layout.height, use_hq, overlay, resume_card.as_ref(), |dc, cw| {
                    titlebar::paint_into_dc_v2(
                        hwnd,
                        dc,
                        cw,
                        &cached_title,
                        &layout,
                        hov,
                        prs,
                        win_act,
                    );
                });
                use_hq
            });
            if has_image && new_frame && !hq {
                win32::set_timer(hwnd, TIMER_HQ_REFINE, 180);
            }
            0
        }
        win32::WM_SETFOCUS => {
            if !inst.is_reverse() {
                sync_focused_forward_atoms(&inst, hwnd, true);
                if let Some(dev_id) = inst.forward_device_id()
                    && !dev_id.is_empty()
                {
                    server::on_viewer_focus_for_device(dev_id, true);
                }
            }
            0
        }
        win32::WM_KILLFOCUS => {
            VIEWER_LOCAL.with(|c| {
                let mut ui = c.borrow_mut();
                ui.buttons_down = 0;
                ui.tracking_leave = false;
            });
            win32::release_capture();
            if inst.is_reverse() {
                let _ = client::send_reverse_release_all();
            } else {
                sync_focused_forward_atoms(&inst, hwnd, false);
                if let Some(dev_id) = inst.forward_device_id()
                    && !dev_id.is_empty()
                {
                    server::on_viewer_focus_for_device(dev_id, false);
                }
            }
            0
        }
        0x0200 => {
            // Track when cursor leaves the viewer client area so moving back releases remote keys
            VIEWER_LOCAL.with(|cell| {
                let mut ui = cell.borrow_mut();
                if !ui.tracking_leave {
                    ui.tracking_leave = win32::track_mouse_leave(hwnd);
                }
            });
            let mx = (lparam & 0xFFFF) as i16 as i32;
            let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let top = top_inset(hwnd);
            let dragging_remote = VIEWER_LOCAL.with(|c| {
                let ui = c.borrow();
                ui.buttons_down > 0 && ui.pressed_action.is_none()
            });
            // In borderless fullscreen, moving the cursor to the top-center edge reveals the
            // floating fullscreen capsule without stealing focus or interfering with remote tabs!
            if current_fullscreen() && !dragging_remote && my <= 4 {
                let cr = win32::get_client_rect(hwnd);
                let cw = (cr.right - cr.left).max(1);
                if mx >= cw / 5 && mx <= cw * 4 / 5 {
                    titlebar::reveal_fullscreen_bar(hwnd);
                }
            }
            if my < top && !dragging_remote {
                let layout = build_titlebar_layout_v2(hwnd);
                let hit = layout.hit_test(mx, my);
                let changed = VIEWER_LOCAL.with(|cell| {
                    let mut ui = cell.borrow_mut();
                    let diff = ui.hovered_action != hit;
                    ui.hovered_action = hit;
                    diff
                });
                if changed {
                    titlebar::invalidate_bar(hwnd, top);
                }
                return 0;
            }
            let had_hover = VIEWER_LOCAL.with(|cell| {
                let mut ui = cell.borrow_mut();
                ui.hovered_action.take().is_some()
            });
            if had_hover {
                titlebar::invalidate_bar(hwnd, top);
            }
            let pressed_tb = VIEWER_LOCAL.with(|c| c.borrow().pressed_action.is_some());
            if pressed_tb {
                return 0;
            }
            let is_rev = inst.is_reverse();
            // WM_MOUSEMOVE -> deduplicated 21-byte UDP fast-path (< 1 ms, zero TCP head-of-line blocking!)
            if (is_rev || !inst.current_sleep_mode().is_overlay_active())
                && inst.is_connected()
                && let Some((nx, ny)) = map_lparam_to_norm(hwnd, lparam)
            {
                let should_send = VIEWER_LOCAL.with(|cell| {
                    let mut ui = cell.borrow_mut();
                    if ui.last_sent_norm == Some((nx, ny)) {
                        false
                    } else {
                        ui.last_sent_norm = Some((nx, ny));
                        true
                    }
                });
                if should_send {
                    if is_rev {
                        let _ = client::send_reverse_mouse_abs(nx, ny);
                    } else if let Some(dev_id) = inst.forward_device_id()
                        && !dev_id.is_empty()
                    {
                        let _ = server::send_viewer_mouse_abs_for(dev_id, nx, ny, false);
                    }
                }
            }
            0
        }
        win32::WM_MOUSELEAVE => {
            let (no_buttons, had_hover) = VIEWER_LOCAL.with(|cell| {
                let mut ui = cell.borrow_mut();
                ui.tracking_leave = false;
                let hh = ui.hovered_action.take().is_some();
                (ui.buttons_down == 0, hh)
            });
            if had_hover {
                titlebar::invalidate_bar(hwnd, top_inset(hwnd));
            }
            if no_buttons
                && !inst.is_reverse()
                && let Some(dev_id) = inst.forward_device_id()
                && !dev_id.is_empty()
            {
                server::on_viewer_cursor_leave_for_device(dev_id);
            }
            0
        }
        0x0201 | 0x0203 => {
            let mx = (lparam & 0xFFFF) as i16 as i32;
            let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let top = top_inset(hwnd);
            if my < top {
                let layout = build_titlebar_layout_v2(hwnd);
                if let Some(act) = layout.hit_test(mx, my) {
                    VIEWER_LOCAL.with(|c| c.borrow_mut().pressed_action = Some(act));
                    win32::set_capture(hwnd);
                    titlebar::invalidate_bar(hwnd, top);
                }
                return 0;
            }
            handle_button_msg(hwnd, lparam, MouseButton::Left, true);
            0
        }
        0x0202 => {
            let pressed = VIEWER_LOCAL.with(|c| c.borrow_mut().pressed_action.take());
            if let Some(act) = pressed {
                win32::release_capture();
                let top = top_inset(hwnd);
                let mx = (lparam & 0xFFFF) as i16 as i32;
                let my = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let layout = build_titlebar_layout_v2(hwnd);
                titlebar::invalidate_bar(hwnd, top);
                if let Some(item) = layout.hit_item(mx, my)
                    && item.action == act
                {
                    execute_titlebar_action_v2(hwnd, act, item.device_id.as_deref(), &layout);
                }
                return 0;
            }
            handle_button_msg(hwnd, lparam, MouseButton::Left, false);
            0
        }
        0x0204 => {
            handle_button_msg(hwnd, lparam, MouseButton::Right, true);
            0
        }
        0x0205 => {
            handle_button_msg(hwnd, lparam, MouseButton::Right, false);
            0
        }
        0x0207 => {
            handle_button_msg(hwnd, lparam, MouseButton::Middle, true);
            0
        }
        0x0208 => {
            handle_button_msg(hwnd, lparam, MouseButton::Middle, false);
            0
        }
        0x020B | 0x020C => {
            let down = msg == 0x020B;
            let xbtn = ((wparam >> 16) & 0xFFFF) as u16;
            let btn = if xbtn == 1 {
                MouseButton::X1
            } else {
                MouseButton::X2
            };
            handle_button_msg(hwnd, lparam, btn, down);
            1
        }
        0x001F | 0x0215 => {
            // WM_CANCELMODE / WM_CAPTURECHANGED: clear stuck local button/capture state (P2-4)
            VIEWER_LOCAL.with(|c| {
                let mut ui = c.borrow_mut();
                ui.buttons_down = 0;
                ui.pressed_action = None;
                ui.tracking_leave = false;
            });
            0
        }
        0x020A | 0x020E => {
            if (inst.is_reverse() || !inst.current_sleep_mode().is_overlay_active())
                && inst.is_connected()
            {
                let delta = ((wparam >> 16) & 0xFFFF) as i16;
                let horiz = msg == 0x020E;
                if inst.is_reverse() {
                    let _ = client::send_reverse_mouse_wheel(delta, horiz);
                } else if let Some(dev_id) = inst.forward_device_id()
                    && !dev_id.is_empty()
                {
                    let _ = server::send_viewer_mouse_wheel_for(dev_id, delta, horiz);
                }
            }
            0
        }
        win32::WM_DROPFILES => {
            let paths = win32::take_dropped_files(wparam);
            if !inst.is_reverse() && !paths.is_empty() {
                let ok = match inst.forward_device_id() {
                    Some(dev_id) if !dev_id.is_empty() => server::send_dropped_files_to(dev_id, paths),
                    _ => false,
                };
                if !ok {
                    set_transfer_banner_for_inst(
                        &inst,
                        if is_zh() {
                            "未连接笔记本，无法拷贝文件".to_string()
                        } else {
                            "Laptop not connected".to_string()
                        },
                        3,
                    );
                }
            }
            0
        }
        win32::WM_CLOSE => {
            inst.closing.store(true, Ordering::Release);
            if inst.is_reverse() {
                destroy_video_child_on_ui(&inst);
                release_and_close_reverse(hwnd);
            } else {
                clear_focused_forward_if(hwnd, inst.vgen());
                // Detach SwapChain before destroying parent HWND (P1-9)
                destroy_video_child_on_ui(&inst);
                if let Some(dev_id) = inst.forward_device_id()
                    && !dev_id.is_empty()
                {
                    if inst.audio_enabled.swap(false, Ordering::AcqRel) {
                        release_desktop_audio_owner(dev_id);
                    }
                    server::on_forward_viewer_closed(dev_id);
                }
                win32::destroy_window(hwnd);
            }
            0
        }
        win32::WM_DESTROY => {
            let my_gen = VIEWER_LOCAL.with(|c| c.borrow().viewer_gen);
            if inst.is_reverse()
                && (my_gen == 0 || REVERSE_VIEWER_GEN.load(Ordering::Acquire) == my_gen)
            {
                client::set_reverse_media_sink(None);
            }
            inst.closing.store(true, Ordering::Release);
            clear_focused_forward_if(hwnd, inst.vgen());
            unregister_hwnd_binding(hwnd);
            titlebar::destroy_fullscreen_bar();
            titlebar::close_settings_if_open();
            inst.fullscreen_active.store(false, Ordering::Release);
            win32::kill_timer(hwnd, TIMER_STATS);
            win32::kill_timer(hwnd, TIMER_HQ_REFINE);
            destroy_video_child_on_ui(&inst);
            VIEWER_LOCAL.with(|c| {
                c.borrow_mut().gdi_fallback = None;
            });
            if let Ok(mut vq) = inst.video_worker.0.lock()
                && (my_gen == 0 || vq.worker_gen == 0 || vq.worker_gen == my_gen)
            {
                vq.frames.clear();
                vq.awaiting_keyframe = true;
                vq.target_hwnd = 0;
                vq.stop = true;
                inst.video_worker.1.notify_all();
            }
            let _ = inst
                .hwnd
                .compare_exchange(hwnd, 0, Ordering::AcqRel, Ordering::Acquire);
            inst.paint_pending.store(false, Ordering::Release);
            inst.video_posted.store(false, Ordering::Release);
            win32::post_quit(0);
            0
        }
        _ => win32::default_wnd_proc(hwnd, msg, wparam, lparam),
    }
}

/// Dedicated consumer thread forwarding Desktop H.264 / CPU fallback frames, cursor shapes,
/// and Host metadata from `crate::client::set_reverse_media_sink` straight into the Reverse Viewer GPU pipeline.
/// Uses bounded `recv_timeout(50ms)` so UI teardown `join()` NEVER blocks indefinitely (P1-10).
fn run_reverse_media_pump(
    inst: Arc<ViewerInstance>,
    rx: mpsc::Receiver<ReverseMediaEvent>,
    rev_gen: u64,
    stop_flag: Arc<AtomicBool>,
) {
    win32::boost_current_thread_priority();
    let mut scratch = crate::screen::DecodeScratch::new();
    loop {
        if stop_flag.load(Ordering::Acquire)
            || !inst.is_reverse()
            || REVERSE_VIEWER_GEN.load(Ordering::Acquire) != rev_gen
        {
            break;
        }
        let ev = match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(ev) => ev,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        if stop_flag.load(Ordering::Acquire)
            || !inst.is_reverse()
            || REVERSE_VIEWER_GEN.load(Ordering::Acquire) != rev_gen
        {
            break;
        }
        match ev {
            ReverseMediaEvent::VideoFrame {
                seq,
                width,
                height,
                codec,
                keyframe,
                data,
            } => {
                client::send_reverse_screen_ack(seq);
                on_video_frame_for_inst(&inst, width, height, codec, keyframe, data);
            }
            ReverseMediaEvent::ScreenFrame {
                seq,
                width,
                height,
                keyframe,
                data,
            } => {
                client::send_reverse_screen_ack(seq);
                let _ = on_frame_for_inst(&inst, width, height, keyframe, &data, &mut scratch);
            }
            ReverseMediaEvent::CursorShape(shape) => {
                on_cursor_shape_for_inst(&inst, shape);
            }
            ReverseMediaEvent::HostMeta {
                lease_id,
                active_monitor,
                flags,
                monitors,
            } => {
                let newly_uipi = apply_reverse_host_meta(
                    lease_id,
                    active_monitor,
                    flags,
                    monitors.len().max(1) as u32,
                );
                if newly_uipi {
                    show_uipi_warning_banner();
                }
                let hwnd = inst.hwnd();
                if hwnd != 0 && REVERSE_VIEWER_GEN.load(Ordering::Acquire) == rev_gen {
                    unsafe {
                        let _ = win32::PostMessageW(hwnd, WM_APP_REVERSE_SYNC, 0, 0);
                    }
                }
            }
            ReverseMediaEvent::SessionState {
                active,
                lease_id,
                host_name,
                ..
            } => {
                if !host_name.trim().is_empty()
                    && let Ok(mut m) = reverse_meta().lock()
                {
                    m.host_name = host_name;
                    if lease_id != 0 {
                        m.lease_id = lease_id;
                    }
                }
                if !active {
                    close_reverse_for_gen(rev_gen);
                    break;
                }
                let hwnd = inst.hwnd();
                if hwnd != 0 && REVERSE_VIEWER_GEN.load(Ordering::Acquire) == rev_gen {
                    unsafe {
                        let _ = win32::PostMessageW(hwnd, WM_APP_REVERSE_SYNC, 0, 0);
                    }
                }
            }
        }
    }
}

/// RAII cleanup guard ensuring every exit path of `run_viewer_thread` clears thread-local
/// `CUR_INST`, releases cascade slot & audio ownership, unregisters `HWND_TO_VIEWER` / `VIEWERS`
/// (pointer-checked), and resets reverse launch flags cleanly (P0-4 / P1-8 / P1-14 / P2-1).
struct CurInstGuard {
    inst: Arc<ViewerInstance>,
    vgen: u64,
}

impl Drop for CurInstGuard {
    fn drop(&mut self) {
        CUR_INST.with(|c| {
            *c.borrow_mut() = None;
        });
        let hwnd = self.inst.hwnd.swap(0, Ordering::AcqRel);
        if hwnd != 0 {
            clear_focused_forward_if(hwnd, self.vgen);
            unregister_hwnd_binding(hwnd);
        }
        self.inst.launching.store(false, Ordering::Release);
        self.inst.closing.store(true, Ordering::Release);
        let slot = self.inst.cascade_slot.swap(u8::MAX, Ordering::AcqRel);
        release_cascade_slot(slot);
        if !self.inst.is_reverse()
            && self.inst.audio_enabled.swap(false, Ordering::AcqRel)
            && let Some(dev_id) = self.inst.forward_device_id()
            && !dev_id.is_empty()
        {
            release_desktop_audio_owner(dev_id);
        }
        let mut removed_me = false;
        if let Ok(mut map) = viewers_map().lock()
            && map
                .get(&self.inst.key)
                .is_some_and(|v| Arc::ptr_eq(v, &self.inst))
        {
            map.remove(&self.inst.key);
            removed_me = true;
        }
        if self.inst.is_reverse()
            && (removed_me || REVERSE_VIEWER_GEN.load(Ordering::Acquire) == self.vgen)
        {
            ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);
            REVERSE_CLOSE_IN_PROGRESS.store(false, Ordering::Release);
            REVERSE_ABORT_LAUNCH.store(false, Ordering::Release);
            REVERSE_LAUNCHING.store(false, Ordering::Release);
        }
    }
}

fn run_viewer_thread(inst: Arc<ViewerInstance>, vgen: u64, cascade_slot: u8) {
    win32::disable_win11_timer_and_power_throttling();
    win32::boost_current_thread_priority();

    CUR_INST.with(|c| {
        *c.borrow_mut() = Some(Arc::clone(&inst));
    });
    let _cur_guard = CurInstGuard {
        inst: Arc::clone(&inst),
        vgen,
    };

    let backend = inst.backend;
    if backend == ViewerBackend::ReverseClient {
        if REVERSE_ABORT_LAUNCH.load(Ordering::Acquire)
            || REVERSE_VIEWER_GEN.load(Ordering::Acquire) != vgen
        {
            return;
        }
    } else if inst.cancel_launch.load(Ordering::Acquire) {
        return;
    }

    // One-time process-wide window class registration with permanent black brush (P2-2)
    let bg_brush = ensure_viewer_class_registered();

    let prim = win32::primary_screen();
    let max_w = (prim.width - 48).max(320);
    let max_h = (prim.height - 64).max(240);
    let init_w = ((prim.width * 72) / 100).clamp(640.min(max_w), 1440.min(max_w));
    let init_h = ((init_w * 9) / 16)
        .min((prim.height * 78) / 100)
        .clamp(400.min(max_h), max_h);

    let init_title = match backend {
        ViewerBackend::ForwardServer => "RustKVM Remote Desktop".to_string(),
        ViewerBackend::ReverseClient => titlebar::format_reverse_title(&build_reverse_bar_spec()),
    };
    let Some(hwnd) = win32::create_resizable_window(VIEWER_CLASS, &init_title, init_w, init_h)
    else {
        if backend == ViewerBackend::ReverseClient {
            client::set_reverse_media_sink(None);
            if !REVERSE_ABORT_LAUNCH.load(Ordering::Acquire) && client::is_reverse_control_active() {
                let _ = client::release_reverse_control();
            }
        }
        return;
    };

    // Cascade concurrent forward windows using free slot indices wrapped across rows & clamped to monitor bounds (P2-1)
    if backend == ViewerBackend::ForwardServer && cascade_slot != u8::MAX && cascade_slot > 0 {
        let col = (cascade_slot % 6) as i32;
        let row = ((cascade_slot / 6) % 3) as i32;
        let step_x = col * 36 + row * 120;
        let step_y = col * 32 + row * 28;
        let base_x = prim.left + ((prim.width - init_w) / 2).max(24);
        let base_y = prim.top + ((prim.height - init_h) / 2).max(24);
        let max_x = (prim.left + prim.width - init_w).max(prim.left);
        let max_y = (prim.top + prim.height - init_h).max(prim.top);
        let x = (base_x + step_x).clamp(prim.left, max_x);
        let y = (base_y + step_y).clamp(prim.top, max_y);
        win32::set_window_pos_noactivate(
            hwnd,
            win32::RECT {
                left: x,
                top: y,
                right: x + init_w,
                bottom: y + init_h,
            },
        );
    }

    VIEWER_LOCAL.with(|c| {
        let mut ui = ViewerUiLocal::default();
        ui.viewer_gen = vgen;
        ui.video_bg_brush = bg_brush;
        ui.cached_title = init_title;
        *c.borrow_mut() = ui;
    });
    let connected = inst.is_connected();
    let init_dev_info = match &inst.key {
        ViewerKey::Forward(dev_id) if !dev_id.is_empty() => server::device_info_by_id(dev_id),
        ViewerKey::Forward(_) | ViewerKey::Reverse => None,
    };
    if let Some(ref info) = init_dev_info {
        inst.laptop_blanked.store(info.blanked, Ordering::Release);
    }
    if let Ok(mut st) = inst.frame_state.lock() {
        st.connected = connected;
        st.decoder.clear();
        st.frame_times.clear();
        st.pending_dirty = None;
        st.need_full_upload = true;
        st.video_mode = false;
        st.video_w = 0;
        st.video_h = 0;
        st.transfer_banner = None;
        if backend == ViewerBackend::ReverseClient {
            st.sleep_mode = SleepOverlayMode::Awake;
            st.sleep_since = None;
        } else if let Some(ref info) = init_dev_info {
            st.sleep_mode = match info.power_state {
                POWER_STATE_DISPLAY_OFF => SleepOverlayMode::DisplayOff,
                POWER_STATE_SLEEPING => SleepOverlayMode::Sleeping,
                _ => SleepOverlayMode::Awake,
            };
            st.sleep_since = if matches!(st.sleep_mode, SleepOverlayMode::Awake) {
                None
            } else {
                Some(Instant::now())
            };
        }
    }

    register_hwnd_binding(hwnd, &inst);
    inst.hwnd.store(hwnd, Ordering::Release);
    inst.launching.store(false, Ordering::Release);
    if backend == ViewerBackend::ReverseClient {
        REVERSE_LAUNCHING.store(false, Ordering::Release);
    }

    // Abort cleanly if `close_forward_viewer_for_device` / `close_all_forward_viewers` / `close_reverse`
    // arrived while the HWND was being constructed on this thread (P0-4 / P1-8).
    if (backend == ViewerBackend::ForwardServer && inst.cancel_launch.load(Ordering::Acquire))
        || (backend == ViewerBackend::ReverseClient
            && (REVERSE_ABORT_LAUNCH.swap(false, Ordering::AcqRel)
                || REVERSE_VIEWER_GEN.load(Ordering::Acquire) != vgen))
    {
        if backend == ViewerBackend::ReverseClient {
            client::set_reverse_media_sink(None);
        }
        win32::destroy_window(hwnd);
        return;
    }

    inst.hw_init_failed.store(false, Ordering::Release);
    let worker_stop = Arc::new(AtomicBool::new(false));
    if let Ok(mut st) = inst.video_worker.0.lock() {
        st.worker_gen = vgen;
        st.target_hwnd = 0;
        st.resize_req = None;
        st.repaint_req = false;
        st.vsync_tick = false;
        st.last_video_at = None;
        st.detach_waiters.clear();
        st.stop = false;
        st.frames.clear();
        st.awaiting_keyframe = true;
        st.last_idr_req = None;
        inst.video_worker.1.notify_all();
    }
    let dec_stop = Arc::clone(&worker_stop);
    let dec_inst = Arc::clone(&inst);
    let decode_handle = match thread::Builder::new()
        .name("viewer-hw-decode".into())
        .spawn(move || run_video_decode_worker(dec_inst, vgen, dec_stop))
    {
        Ok(h) => Some(h),
        Err(e) => {
            // Explicit degradation when GPU decode worker cannot spawn (P1-10)
            inst.hw_init_failed.store(true, Ordering::Release);
            server::log_viewer_telemetry(format!(
                "[Viewer] Failed to spawn viewer-hw-decode ({e}); falling back to CPU/D2D"
            ));
            None
        }
    };
    let pacer_handle = if decode_handle.is_some() {
        let pace_stop = Arc::clone(&worker_stop);
        let pace_inst = Arc::clone(&inst);
        thread::Builder::new()
            .name("viewer-vsync-pacer".into())
            .spawn(move || run_vsync_pacer(pace_inst, vgen, pace_stop))
            .ok()
    } else {
        None
    };
    let rev_media_handle = if backend == ViewerBackend::ReverseClient {
        let (tx, rx) = mpsc::sync_channel::<ReverseMediaEvent>(64);
        client::set_reverse_media_sink(Some(tx));
        let rev_inst = Arc::clone(&inst);
        let rev_stop = Arc::clone(&worker_stop);
        match thread::Builder::new()
            .name("viewer-rev-media".into())
            .spawn(move || run_reverse_media_pump(rev_inst, rx, vgen, rev_stop))
        {
            Ok(h) => Some(h),
            Err(_) => {
                // Fail-closed: never leave a reverse-control lease stranded without a media pump!
                client::set_reverse_media_sink(None);
                if !REVERSE_ABORT_LAUNCH.load(Ordering::Acquire)
                    && client::is_reverse_control_active()
                {
                    let _ = client::release_reverse_control();
                }
                win32::destroy_window(hwnd);
                worker_stop.store(true, Ordering::SeqCst);
                if let Ok(mut st) = inst.video_worker.0.lock()
                    && st.worker_gen == vgen
                {
                    st.stop = true;
                    st.target_hwnd = 0;
                    st.vsync_tick = false;
                    st.frames.clear();
                    inst.video_worker.1.notify_all();
                }
                if let Some(h) = pacer_handle {
                    let _ = h.join();
                }
                if let Some(h) = decode_handle {
                    let _ = h.join();
                }
                return;
            }
        }
    } else {
        None
    };

    let cfg = config::runtime_snapshot();
    if backend == ViewerBackend::ForwardServer {
        titlebar::load_toolbar_prefs_from_settings(&cfg);
    }
    titlebar::extend_dwm_frame(hwnd);
    win32::refresh_window_frame(hwnd);
    if backend == ViewerBackend::ForwardServer {
        win32::enable_file_drop(hwnd);
    }

    // Final cancellation check right before showing the window (P1-8)
    if backend == ViewerBackend::ForwardServer && inst.cancel_launch.load(Ordering::Acquire) {
        win32::destroy_window(hwnd);
        worker_stop.store(true, Ordering::SeqCst);
        if let Ok(mut st) = inst.video_worker.0.lock()
            && st.worker_gen == vgen
        {
            st.stop = true;
            st.target_hwnd = 0;
            inst.video_worker.1.notify_all();
        }
        if let Some(h) = pacer_handle {
            let _ = h.join();
        }
        if let Some(h) = decode_handle {
            let _ = h.join();
        }
        return;
    }

    update_title(hwnd);
    win32::set_timer(hwnd, TIMER_STATS, 500);
    win32::show_window(hwnd, win32::SW_SHOW);
    win32::bring_to_front(hwnd);
    inst.refresh_stream_fps(hwnd);

    match backend {
        ViewerBackend::ForwardServer => {
            // Focus & clipboard sync wait for verified OS WM_ACTIVATE / WM_SETFOCUS (P1-4).
            if connected
                && let Some(dev_id) = inst.forward_device_id()
                && !dev_id.is_empty()
            {
                let _ = server::request_screen_stream_for_device(
                    dev_id,
                    true,
                    inst.stream_fps(),
                    true,
                    inst.current_quality(),
                );
                if inst.is_audio_enabled() {
                    let _ = server::set_laptop_audio_for_device(dev_id, true);
                }
            }
        }
        ViewerBackend::ReverseClient => {
            let (is_act, newly_uipi) = sync_reverse_meta_from_client();
            if is_act {
                let mon = reverse_meta()
                    .lock()
                    .map(|m| m.monitor_index as u8)
                    .unwrap_or(0);
                let _ = client::send_reverse_screen_ctl(
                    true,
                    true,
                    REVERSE_QUALITY.load(Ordering::Acquire),
                    REVERSE_AUDIO_ENABLED.load(Ordering::Acquire),
                    inst.stream_fps(),
                    mon,
                );
                if newly_uipi {
                    show_uipi_warning_banner();
                }
            }
        }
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

    if backend == ViewerBackend::ReverseClient && REVERSE_VIEWER_GEN.load(Ordering::Acquire) == vgen
    {
        client::set_reverse_media_sink(None);
    }
    worker_stop.store(true, Ordering::SeqCst);
    if let Ok(mut st) = inst.video_worker.0.lock()
        && st.worker_gen == vgen
    {
        st.stop = true;
        st.target_hwnd = 0;
        st.vsync_tick = false;
        st.frames.clear();
        inst.video_worker.1.notify_all();
    } else {
        inst.video_worker.1.notify_all();
    }
    if let Some(h) = rev_media_handle {
        let _ = h.join();
    }
    if let Some(h) = pacer_handle {
        let _ = h.join();
    }
    if let Some(h) = decode_handle {
        let _ = h.join();
    }
    // Destroy any child HWND deferred after a detach timeout only AFTER worker exited (P1-9)
    let orphans = VIEWER_LOCAL.with(|c| std::mem::take(&mut c.borrow_mut().pending_orphan_children));
    for orphan in orphans {
        if orphan != 0 {
            win32::destroy_window(orphan);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stream_fps_matches_viewer_monitor_refresh() {
        assert_eq!(stream_fps_for_refresh(59), 60);
        assert_eq!(stream_fps_for_refresh(60), 60);
        assert_eq!(stream_fps_for_refresh(75), 75);
        assert_eq!(stream_fps_for_refresh(119), 120);
        assert_eq!(stream_fps_for_refresh(144), 120);
        assert_eq!(stream_fps_for_refresh(160), 120);
        assert_eq!(stream_fps_for_refresh(24), 30);
        let hz = win32::monitor_refresh_hz_for_window(0).expect("primary monitor refresh rate");
        assert!((24..=500).contains(&hz), "implausible refresh rate {hz}");
    }

    #[test]
    fn test_display_off_clears_decoder_and_sets_black_sleep_state() {
        let _guard = test_viewer_global_lock();
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);
        let inst = legacy_default_inst();
        {
            let mut st = inst.frame_state.lock().unwrap();
            st.connected = true;
            st.decoder.width = 64;
            st.decoder.height = 64;
            st.decoder.bgra = vec![255u8; 64 * 64 * 4];
            st.sleep_mode = SleepOverlayMode::Awake;
            st.sleep_since = None;
        }
        on_laptop_power_state(POWER_STATE_DISPLAY_OFF);
        {
            let st = inst.frame_state.lock().unwrap();
            assert_eq!(st.sleep_mode, SleepOverlayMode::DisplayOff);
            assert!(st.sleep_since.is_some());
            assert_eq!(st.decoder.width, 0);
            assert_eq!(st.decoder.height, 0);
            assert!(st.decoder.bgra.is_empty());
        }
        on_laptop_power_state(POWER_STATE_AWAKE);
        {
            let st = inst.frame_state.lock().unwrap();
            assert_eq!(st.sleep_mode, SleepOverlayMode::Awake);
            assert!(st.sleep_since.is_none());
        }
    }

    #[test]
    fn test_disconnect_while_awake_does_not_falsely_enter_sleeping_mode() {
        let _guard = test_viewer_global_lock();
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);
        let inst = legacy_default_inst();
        // Case 1: Laptop was Awake and disconnected unexpectedly -> must stay Awake (disconnected), NOT Sleeping!
        {
            let mut st = inst.frame_state.lock().unwrap();
            st.connected = true;
            st.sleep_mode = SleepOverlayMode::Awake;
            st.sleep_since = None;
        }
        on_client_connection_changed(false);
        {
            let st = inst.frame_state.lock().unwrap();
            assert!(!st.connected);
            assert_eq!(
                st.sleep_mode,
                SleepOverlayMode::Awake,
                "unexpected disconnect while awake must NOT masquerade as Sleeping"
            );
        }

        // Case 2: Laptop genuinely reported Sleeping before TCP closed -> must preserve Sleeping!
        {
            let mut st = inst.frame_state.lock().unwrap();
            st.connected = true;
            st.sleep_mode = SleepOverlayMode::Sleeping;
        }
        on_client_connection_changed(false);
        {
            let st = inst.frame_state.lock().unwrap();
            assert!(!st.connected);
            assert_eq!(st.sleep_mode, SleepOverlayMode::Sleeping);
        }

        // Reset clean state
        {
            let mut st = inst.frame_state.lock().unwrap();
            st.sleep_mode = SleepOverlayMode::Awake;
            st.sleep_since = None;
        }
    }

    #[test]
    fn test_video_child_surface_create_resize_and_teardown() {
        let bg = ensure_viewer_class_registered();
        let cls = "RustKvmViewerChildTestParent";
        let _ = win32::register_main_window_class(cls, video_child_wnd_proc, bg);
        let parent = win32::create_resizable_window(cls, "TestParent", 320, 240)
            .expect("parent test window should create");
        let child = win32::create_video_child_window_at(
            parent,
            VIDEO_CHILD_CLASS,
            video_child_wnd_proc,
            bg,
            36,
        )
        .expect("child video surface should create");
        assert_ne!(child, 0);
        win32::position_child_window(child, 0, 36, 640, 324);
        win32::destroy_window(child);
        win32::destroy_window(parent);
    }

    #[test]
    fn test_viewer_sleep_wake_attach_and_teardown_no_reentrancy_panic() {
        let _guard = test_viewer_global_lock();
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);
        let inst = legacy_default_inst();
        let bg = ensure_viewer_class_registered();
        let hwnd = win32::create_resizable_window(VIEWER_CLASS, "TestViewerReentrant", 400, 300)
            .expect("viewer test window should create");

        VIEWER_LOCAL.with(|c| {
            let mut ui = ViewerUiLocal::default();
            ui.video_bg_brush = bg;
            *c.borrow_mut() = ui;
        });
        if let Ok(mut st) = inst.video_worker.0.lock() {
            st.worker_gen = 999_001;
            st.target_hwnd = 0;
            st.resize_req = None;
            st.repaint_req = false;
            st.detach_waiters.clear();
            st.stop = false;
            st.frames.clear();
            st.awaiting_keyframe = true;
        }
        let test_stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&test_stop);
        let worker_inst = Arc::clone(&inst);
        let worker = thread::Builder::new()
            .name("test-viewer-hw-decode".into())
            .spawn(move || run_video_decode_worker(worker_inst, 999_001, worker_stop))
            .expect("spawn decode worker");

        // Rapidly cycle wake -> attach -> resize -> sleep/black-screen -> repaint -> wake -> destroy:
        // must never RefCell-borrow panic or deadlock!
        for _ in 0..3 {
            on_laptop_power_state(POWER_STATE_AWAKE);
            attach_video_child_on_ui(hwnd);
            unsafe {
                let _ = win32::SendMessageW(hwnd, win32::WM_SIZE, 0, (480 << 16) | 640);
            }
            enter_black_sleep_screen_on_ui(hwnd);
            unsafe {
                let _ = win32::SendMessageW(hwnd, win32::WM_PAINT, 0, 0);
            }
        }

        win32::destroy_window(hwnd);
        test_stop.store(true, Ordering::SeqCst);
        if let Ok(mut st) = inst.video_worker.0.lock() {
            st.stop = true;
            st.target_hwnd = 0;
            inst.video_worker.1.notify_all();
        }
        let _ = worker.join();
    }

    #[test]
    fn test_d2d_to_h264_transition_and_wake_wm_paint_preserves_queued_idr() {
        let _guard = test_viewer_global_lock();
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);
        let inst = legacy_default_inst();
        let bg = ensure_viewer_class_registered();
        let hwnd = win32::create_resizable_window(VIEWER_CLASS, "TestViewerWakeIdr", 400, 300)
            .expect("viewer test window should create");

        VIEWER_LOCAL.with(|c| {
            let mut ui = ViewerUiLocal::default();
            ui.video_bg_brush = bg;
            *c.borrow_mut() = ui;
        });
        {
            let mut fst = inst.frame_state.lock().unwrap();
            fst.connected = true;
            fst.video_mode = true;
            fst.sleep_mode = SleepOverlayMode::Awake;
            fst.sleep_since = None;
            fst.decoder.clear();
        }
        {
            let mut vq = inst.video_worker.0.lock().unwrap();
            vq.target_hwnd = 0;
            vq.frames.clear();
            vq.awaiting_keyframe = false;
            vq.frames.push_back(IncomingVideoFrame {
                width: 2560,
                height: 1440,
                codec: VIDEO_CODEC_H264,
                keyframe: true,
                data: vec![0, 0, 0, 1, 0x67, 0x42],
            });
        }

        // Case 1: WM_PAINT racing ahead of WM_APP_VIDEO_READY on wake (video_hwnd == 0)
        // MUST NOT create a throwaway D2D child or wipe the queued IDR keyframe!
        unsafe {
            let _ = win32::SendMessageW(hwnd, win32::WM_PAINT, 0, 0);
        }
        {
            let vq = inst.video_worker.0.lock().unwrap();
            assert_eq!(
                vq.frames.len(),
                1,
                "WM_PAINT before WM_APP_VIDEO_READY must NOT wipe queued IDR!"
            );
            assert!(vq.frames[0].keyframe);
        }

        // Case 2: Transitioning from D2D tile fallback (Lock Screen / UAC) back to H.264:
        // attach_video_child_on_ui MUST replace the old D2D child HWND while PRESERVING the queued IDR!
        let old_d2d_child = ensure_video_child_on_ui(hwnd);
        assert_ne!(old_d2d_child, 0);
        VIEWER_LOCAL.with(|c| {
            let mut ui = c.borrow_mut();
            ui.d2d = D2dViewerRenderer::new();
            ui.d2d_tried = true;
        });
        attach_video_child_on_ui(hwnd);
        let new_hw_child = VIEWER_LOCAL.with(|c| {
            let ui = c.borrow();
            assert!(ui.d2d.is_none(), "D2D renderer must be released on H.264 attach");
            ui.video_hwnd
        });
        assert_ne!(new_hw_child, 0);
        assert_ne!(new_hw_child, old_d2d_child);
        {
            let vq = inst.video_worker.0.lock().unwrap();
            assert_eq!(vq.target_hwnd, new_hw_child);
            assert_eq!(
                vq.frames.len(),
                1,
                "D2D -> H.264 transition must PRESERVE freshly-arrived IDR keyframe!"
            );
            assert!(vq.frames[0].keyframe);
        }

        // Case 3: destroy_video_child_on_ui MUST set awaiting_keyframe = true so future H.264
        // never feeds orphan P-frames to a freshly-created MFT!
        destroy_video_child_on_ui(&inst);
        {
            let vq = inst.video_worker.0.lock().unwrap();
            assert_eq!(vq.target_hwnd, 0);
            assert!(vq.frames.is_empty());
            assert!(vq.awaiting_keyframe);
        }

        win32::destroy_window(hwnd);
    }

    #[test]
    fn test_fullscreen_enter_and_exit_restores_window_and_video_child() {
        let _guard = test_viewer_global_lock();
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);
        clear_focused_forward_unconditional();
        let inst = legacy_default_inst();
        let bg = ensure_viewer_class_registered();
        let hwnd = win32::create_resizable_window(VIEWER_CLASS, "FullscreenTest", 960, 560)
            .expect("viewer test window must create");
        VIEWER_LOCAL.with(|c| {
            let mut ui = ViewerUiLocal::default();
            ui.video_bg_brush = bg;
            *c.borrow_mut() = ui;
        });
        if let Ok(mut st) = inst.frame_state.lock() {
            st.connected = true;
            st.video_mode = true;
            st.sleep_mode = SleepOverlayMode::Awake;
            st.sleep_since = None;
        }
        inst.hw_init_failed.store(false, Ordering::Release);
        titlebar::extend_dwm_frame(hwnd);
        win32::refresh_window_frame(hwnd);
        win32::show_window(hwnd, win32::SW_SHOW);

        let vchild = ensure_video_child_on_ui(hwnd);
        assert_ne!(vchild, 0);
        if let Ok(mut vq) = inst.video_worker.0.lock() {
            vq.target_hwnd = vchild;
        }
        sync_viewer_layout_after_mode_change(hwnd);
        let orig_rc = win32::get_window_rect(hwnd);
        let orig_w = orig_rc.right - orig_rc.left;
        let orig_h = orig_rc.bottom - orig_rc.top;
        assert!(orig_w >= 800 && orig_h >= 480, "unexpected initial rect {orig_rc:?}");

        // 1) Normal small window -> Fullscreen -> Back to exact small window
        set_fullscreen(hwnd, true);
        assert!(is_fullscreen());
        assert_eq!(top_inset(hwnd), 0);
        let mon = win32::get_monitor_rect_for_window(hwnd);
        let fs_rc = win32::get_window_rect(hwnd);
        assert_eq!(fs_rc.right - fs_rc.left, mon.right - mon.left);
        assert_eq!(fs_rc.bottom - fs_rc.top, mon.bottom - mon.top);
        let vc_fs = win32::get_window_rect(vchild);
        assert_eq!(vc_fs.top, fs_rc.top, "video child must sit at top=0 in fullscreen");

        set_fullscreen(hwnd, false);
        assert!(!is_fullscreen());
        let bar_h = top_inset(hwnd);
        assert!(bar_h > 0, "titlebar must reappear after exiting fullscreen");
        let rest_rc = win32::get_window_rect(hwnd);
        assert!(
            ((rest_rc.right - rest_rc.left) - orig_w).abs() <= 4
                && ((rest_rc.bottom - rest_rc.top) - orig_h).abs() <= 4,
            "normal window rect must restore: orig={orig_rc:?} rest={rest_rc:?}"
        );
        assert_ne!(
            win32::get_window_style(hwnd) & win32::WS_OVERLAPPEDWINDOW,
            0,
            "WS_OVERLAPPEDWINDOW must be restored"
        );
        let vc_rest = win32::get_window_rect(vchild);
        assert!(
            vc_rest.top >= rest_rc.top + bar_h - 2,
            "video child must sit strictly below custom titlebar ({bar_h}px): vc={vc_rest:?} win={rest_rc:?}"
        );

        // 2) Maximized -> Fullscreen -> Exit returns cleanly to maximized WITH titlebar + unmaximize works!
        win32::show_window(hwnd, win32::SW_MAXIMIZE);
        assert!(win32::is_window_maximized(hwnd));
        set_fullscreen(hwnd, true);
        assert!(is_fullscreen());
        assert_eq!(top_inset(hwnd), 0);

        set_fullscreen(hwnd, false);
        assert!(!is_fullscreen());
        assert!(top_inset(hwnd) > 0);
        assert!(
            win32::is_window_maximized(hwnd),
            "exiting fullscreen entered from maximized must restore maximized state with titlebar"
        );
        // Unmaximizing must shrink back to the saved small window (NOT stay full-monitor-sized!)
        win32::show_window(hwnd, win32::SW_RESTORE);
        assert!(!win32::is_window_maximized(hwnd));
        let unmax_rc = win32::get_window_rect(hwnd);
        assert!(
            (unmax_rc.right - unmax_rc.left) < (mon.right - mon.left) - 100,
            "unmaximizing after fullscreen must return to small window: {unmax_rc:?} vs mon={mon:?}"
        );

        titlebar::destroy_fullscreen_bar();
        destroy_video_child_on_ui(&inst);
        win32::destroy_window(hwnd);
    }

    fn test_viewer_global_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        let guard = LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let inst = legacy_default_inst();
        inst.closing.store(false, Ordering::Release);
        inst.cancel_launch.store(false, Ordering::Release);
        inst.hwnd.store(0, Ordering::Release);
        inst.bound_sid.store(0, Ordering::Release);
        inst.fullscreen_active.store(false, Ordering::Release);
        inst.hw_init_failed.store(false, Ordering::Release);
        inst.paint_pending.store(false, Ordering::Release);
        inst.video_posted.store(false, Ordering::Release);
        guard
    }

    #[test]
    fn test_viewer_backend_switch_quality_and_audio_isolation() {
        let _guard = test_viewer_global_lock();
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        clear_focused_forward_unconditional();
        let orig_fwd_q = DEFAULT_FORWARD_QUALITY.load(Ordering::Acquire);
        let orig_fwd_audio = DEFAULT_FORWARD_AUDIO.load(Ordering::Acquire);
        let inst = legacy_default_inst();

        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);
        DEFAULT_FORWARD_QUALITY.store(SCREEN_QUALITY_ORIGINAL, Ordering::Release);
        DEFAULT_FORWARD_AUDIO.store(true, Ordering::Release);
        assert!(!is_reverse_backend());
        assert_eq!(current_quality(), SCREEN_QUALITY_ORIGINAL);
        assert!(is_audio_enabled());

        // Switching to ReverseClient isolates reverse quality & audio from forward defaults
        ACTIVE_BACKEND.store(ViewerBackend::ReverseClient as u8, Ordering::Release);
        REVERSE_QUALITY.store(crate::protocol::SCREEN_QUALITY_2K, Ordering::Release);
        REVERSE_AUDIO_ENABLED.store(false, Ordering::Release);
        assert!(is_reverse_backend());
        assert_eq!(current_quality(), crate::protocol::SCREEN_QUALITY_2K);
        assert!(!is_audio_enabled());

        // Forward-only events MUST be ignored while ReverseClient backend is active
        {
            let mut st = inst.frame_state.lock().unwrap();
            st.sleep_mode = SleepOverlayMode::Awake;
        }
        on_laptop_power_state(POWER_STATE_DISPLAY_OFF);
        assert_eq!(inst.frame_state.lock().unwrap().sleep_mode, SleepOverlayMode::Awake);

        // Passive `close_reverse()` with no open window is idempotent and resets cleanly to ForwardServer
        close_reverse();
        assert!(!is_reverse_backend());
        assert_eq!(current_quality(), SCREEN_QUALITY_ORIGINAL);
        assert!(is_audio_enabled());

        // Restore original preferences
        DEFAULT_FORWARD_QUALITY.store(orig_fwd_q, Ordering::Release);
        DEFAULT_FORWARD_AUDIO.store(orig_fwd_audio, Ordering::Release);
    }

    #[test]
    fn test_reverse_host_meta_sync_and_v2_titlebar_layouts() {
        let _guard = test_viewer_global_lock();
        ACTIVE_BACKEND.store(ViewerBackend::ReverseClient as u8, Ordering::Release);
        {
            let mut m = reverse_meta().lock().unwrap();
            *m = ReverseViewerMeta::default();
            m.host_name = "RTX4090-PC".to_string();
            m.remaining_sec = Some(895);
        }

        // First UIPI warning triggers banner notification; duplicate does not re-trigger for same lease
        let first_uipi = apply_reverse_host_meta(0xABCD_1234, 1, HOST_META_SECURE_DESK | HOST_META_UIPI_WARN, 3);
        assert!(first_uipi);
        let dup_uipi = apply_reverse_host_meta(0xABCD_1234, 1, HOST_META_SECURE_DESK | HOST_META_UIPI_WARN, 3);
        assert!(!dup_uipi);

        let spec = build_reverse_bar_spec();
        assert_eq!(spec.host_name, "RTX4090-PC");
        assert_eq!(spec.monitor_index, 1);
        assert_eq!(spec.monitor_count, 3);
        assert!(spec.secure_desk);
        assert_eq!(spec.remaining_sec, Some(895));

        let rev_layout = titlebar::compute_reverse_layout(1280, 96, false, &spec);
        assert_eq!(rev_layout.theme, titlebar::TitleBarTheme::ReverseIndigo);
        assert!(rev_layout.rect_of(TitleBarAction::ReverseMonitor).is_some());
        assert!(rev_layout.rect_of(TitleBarAction::ReverseSendSas).is_some());
        assert!(rev_layout.rect_of(TitleBarAction::ReverseReturn).is_some());

        // Verify forward multi-laptop quick-switch pills fit wide windows and collapse cleanly when narrow
        let chips = vec![
            QuickDeviceChip {
                id: "dev-1".into(),
                display_name: "XPS-15".into(),
                is_wan: false,
                blanked: false,
                active: true,
                hotkey_slot: 1,
                rtt_ms: Some(2),
            },
            QuickDeviceChip {
                id: "dev-2".into(),
                display_name: "ThinkPad".into(),
                is_wan: true,
                blanked: false,
                active: false,
                hotkey_slot: 2,
                rtt_ms: Some(28),
            },
        ];
        let all_prefs = titlebar::ToolbarPrefs::from_mask(0x3F);
        let wide_fwd = titlebar::compute_forward_layout(
            1440,
            96,
            false,
            SCREEN_QUALITY_ORIGINAL,
            true,
            false,
            all_prefs,
            &chips,
        );
        assert!(
            wide_fwd
                .items
                .iter()
                .any(|i| matches!(i.action, TitleBarAction::QuickDevice(_)))
        );

        let narrow_fwd = titlebar::compute_forward_layout(
            920,
            96,
            false,
            SCREEN_QUALITY_ORIGINAL,
            true,
            false,
            all_prefs,
            &chips,
        );
        assert!(
            !narrow_fwd
                .items
                .iter()
                .any(|i| matches!(i.action, TitleBarAction::QuickDevice(_)))
        );
        assert!(narrow_fwd.rect_of(TitleBarAction::DevicePopup).is_some());

        // Clean reset
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);
        REVERSE_CLOSE_IN_PROGRESS.store(false, Ordering::Release);
    }

    #[test]
    fn test_reverse_viewer_window_sync_and_passive_close_no_reentrancy() {
        let _guard = test_viewer_global_lock();
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        if let Ok(mut hm) = hwnd_map().lock() {
            hm.clear();
        }
        clear_focused_forward_unconditional();
        legacy_default_inst().hwnd.store(0, Ordering::Release);

        let bg = ensure_viewer_class_registered();
        ACTIVE_BACKEND.store(ViewerBackend::ReverseClient as u8, Ordering::Release);
        REVERSE_CLOSE_IN_PROGRESS.store(false, Ordering::Release);

        let rev = ViewerInstance::new(ViewerKey::Reverse, 0, SCREEN_QUALITY_ORIGINAL, true, false);
        if let Ok(mut map) = viewers_map().lock() {
            map.insert(ViewerKey::Reverse, Arc::clone(&rev));
        }
        let hwnd = win32::create_resizable_window(VIEWER_CLASS, "ReverseTest", 900, 520)
            .expect("reverse viewer test window must create");
        register_hwnd_binding(hwnd, &rev);
        rev.hwnd.store(hwnd, Ordering::Release);
        VIEWER_LOCAL.with(|c| {
            let mut ui = ViewerUiLocal::default();
            ui.video_bg_brush = bg;
            *c.borrow_mut() = ui;
        });

        // Register a reverse media sink and verify sync + paint + passive WM_APP_REVERSE_CLOSE
        // cleanly tears down the window and detaches the sink without re-entrancy or deadlock!
        let (tx, _rx) = mpsc::sync_channel::<ReverseMediaEvent>(4);
        client::set_reverse_media_sink(Some(tx));
        unsafe {
            let _ = win32::SendMessageW(hwnd, WM_APP_REVERSE_SYNC, 0, 0);
            let _ = win32::SendMessageW(hwnd, win32::WM_PAINT, 0, 0);
            let _ = win32::SendMessageW(hwnd, WM_APP_REVERSE_CLOSE, 0, 0);
        }
        assert_eq!(current_hwnd(), 0);

        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        if let Ok(mut hm) = hwnd_map().lock() {
            hm.clear();
        }
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);
        REVERSE_CLOSE_IN_PROGRESS.store(false, Ordering::Release);
        client::set_reverse_media_sink(None);
    }

    #[test]
    fn test_is_forward_viewer_open_distinguishes_forward_and_reverse_backends() {
        let _guard = test_viewer_global_lock();
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        let inst = legacy_default_inst();
        inst.closing.store(false, Ordering::Release);
        inst.cancel_launch.store(false, Ordering::Release);
        inst.hwnd.store(0, Ordering::Release);
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);
        assert!(!is_forward_viewer_open());

        inst.hwnd.store(0x1234, Ordering::Release);
        assert!(is_forward_viewer_open());

        ACTIVE_BACKEND.store(ViewerBackend::ReverseClient as u8, Ordering::Release);
        assert!(!is_forward_viewer_open());

        inst.hwnd.store(0, Ordering::Release);
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);
    }

    #[test]
    fn test_reverse_close_gen_guard_ignores_stale_close_and_aborts_pending_launch() {
        let _guard = test_viewer_global_lock();
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        if let Ok(mut hm) = hwnd_map().lock() {
            hm.clear();
        }
        clear_focused_forward_unconditional();
        legacy_default_inst().hwnd.store(0, Ordering::Release);

        let bg = ensure_viewer_class_registered();
        ACTIVE_BACKEND.store(ViewerBackend::ReverseClient as u8, Ordering::Release);
        REVERSE_CLOSE_IN_PROGRESS.store(false, Ordering::Release);
        REVERSE_ABORT_LAUNCH.store(false, Ordering::Release);
        REVERSE_LAUNCHING.store(false, Ordering::Release);

        let stale_gen = REVERSE_VIEWER_GEN
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        let cur_gen = REVERSE_VIEWER_GEN
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        assert_ne!(stale_gen, 0);
        assert_ne!(stale_gen, cur_gen);
        let rev = ViewerInstance::new(
            ViewerKey::Reverse,
            cur_gen,
            SCREEN_QUALITY_ORIGINAL,
            true,
            false,
        );
        if let Ok(mut map) = viewers_map().lock() {
            map.insert(ViewerKey::Reverse, Arc::clone(&rev));
        }
        let hwnd = win32::create_resizable_window(VIEWER_CLASS, "ReverseGenGuard", 640, 400)
            .expect("reverse gen test window must create");
        register_hwnd_binding(hwnd, &rev);
        rev.hwnd.store(hwnd, Ordering::Release);
        VIEWER_LOCAL.with(|c| {
            let mut ui = ViewerUiLocal::default();
            ui.viewer_gen = cur_gen;
            ui.video_bg_brush = bg;
            *c.borrow_mut() = ui;
        });

        // Stale close message from an older generation MUST NOT close the new window!
        unsafe {
            let _ = win32::SendMessageW(hwnd, WM_APP_REVERSE_CLOSE, stale_gen as usize, 0);
        }
        assert_eq!(current_hwnd(), hwnd);

        // Exact generation cleanly closes the window
        unsafe {
            let _ = win32::SendMessageW(hwnd, WM_APP_REVERSE_CLOSE, cur_gen as usize, 0);
        }
        assert_eq!(current_hwnd(), 0);
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }

        // Cooperative launch abort: when `REVERSE_LAUNCHING == true && hwnd == 0`, `close_reverse()` sets
        // `REVERSE_ABORT_LAUNCH = true` WITHOUT clobbering `ACTIVE_BACKEND` underneath the launching thread!
        ACTIVE_BACKEND.store(ViewerBackend::ReverseClient as u8, Ordering::Release);
        REVERSE_LAUNCHING.store(true, Ordering::Release);
        REVERSE_ABORT_LAUNCH.store(false, Ordering::Release);
        close_reverse();
        assert!(REVERSE_ABORT_LAUNCH.load(Ordering::Acquire));
        assert!(is_reverse_backend());

        // `open_or_focus_reverse()` while `REVERSE_LAUNCHING == true` MUST return `false` safely
        assert!(!open_or_focus_reverse());

        // Restore clean state
        REVERSE_LAUNCHING.store(false, Ordering::Release);
        REVERSE_ABORT_LAUNCH.store(false, Ordering::Release);
        REVERSE_CLOSE_IN_PROGRESS.store(false, Ordering::Release);
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        if let Ok(mut hm) = hwnd_map().lock() {
            hm.clear();
        }
    }

    #[test]
    fn test_multi_window_per_device_isolation_and_focused_session_tracking() {
        let _guard = test_viewer_global_lock();
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        if let Ok(mut hm) = hwnd_map().lock() {
            hm.clear();
        }
        clear_focused_forward_unconditional();
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);

        let inst_a = ViewerInstance::new(
            ViewerKey::Forward("dev-a".to_string()),
            101,
            SCREEN_QUALITY_ORIGINAL,
            true,
            false,
        );
        let inst_b = ViewerInstance::new(
            ViewerKey::Forward("dev-b".to_string()),
            102,
            crate::protocol::SCREEN_QUALITY_2K,
            false,
            false,
        );
        inst_a.hwnd.store(0x1001, Ordering::Release);
        inst_b.hwnd.store(0x2002, Ordering::Release);
        {
            let mut map = viewers_map().lock().unwrap();
            map.insert(ViewerKey::Forward("dev-a".to_string()), Arc::clone(&inst_a));
            map.insert(ViewerKey::Forward("dev-b".to_string()), Arc::clone(&inst_b));
        }
        register_hwnd_binding(0x1001, &inst_a);
        register_hwnd_binding(0x2002, &inst_b);

        // 1. Concurrent presence check per device
        assert!(is_forward_viewer_open());
        assert!(is_forward_viewer_open_for("dev-a"));
        assert!(is_forward_viewer_open_for("dev-b"));
        assert!(!is_forward_viewer_open_for("dev-c"));
        assert_eq!(quality_for_device("dev-a"), SCREEN_QUALITY_ORIGINAL);
        assert_eq!(quality_for_device("dev-b"), crate::protocol::SCREEN_QUALITY_2K);

        // 2. Power state, privacy blanking & H.264 frames are strictly isolated per laptop window
        on_device_power_state("dev-a", POWER_STATE_DISPLAY_OFF);
        assert_eq!(inst_a.current_sleep_mode(), SleepOverlayMode::DisplayOff);
        assert_eq!(inst_b.current_sleep_mode(), SleepOverlayMode::Awake);

        on_device_blank_state("dev-b", true);
        assert!(!inst_a.laptop_blanked.load(Ordering::Acquire));
        assert!(inst_b.laptop_blanked.load(Ordering::Acquire));

        on_video_frame_for_device(
            "dev-b",
            1920,
            1080,
            VIDEO_CODEC_H264,
            true,
            vec![0, 0, 0, 1, 0x67, 0x42],
        );
        assert_eq!(inst_b.last_w.load(Ordering::Relaxed), 1920);
        assert_eq!(inst_b.last_h.load(Ordering::Relaxed), 1080);
        assert_eq!(inst_b.video_worker.0.lock().unwrap().frames.len(), 1);
        assert_eq!(inst_a.last_w.load(Ordering::Relaxed), 0);
        assert!(inst_a.video_worker.0.lock().unwrap().frames.is_empty());

        // 3. Lock-free seqlock focused tracker with (hwnd, vgen) guard against stale kill-focus races
        sync_focused_forward_atoms(&inst_a, 0x1001, true);
        let snap_a = focused_forward_snapshot().expect("snapshot A");
        assert_eq!(snap_a.hwnd, 0x1001);
        assert!(snap_a.named);
        assert_eq!(snap_a.vgen, 101);
        assert_eq!(snap_a.session_id, 0); // offline named window MUST report sid = 0 (P0-1)

        sync_focused_forward_atoms(&inst_b, 0x2002, true);
        assert_eq!(focused_forward_hwnd_and_session().map(|(h, _)| h), Some(0x2002));
        // Late kill-focus from window A MUST NOT clear window B's focus!
        sync_focused_forward_atoms(&inst_a, 0x1001, false);
        assert_eq!(focused_forward_hwnd_and_session().map(|(h, _)| h), Some(0x2002));
        sync_focused_forward_atoms(&inst_b, 0x2002, false);
        assert_eq!(focused_forward_hwnd_and_session(), None);

        // Clean up global registry
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        if let Ok(mut hm) = hwnd_map().lock() {
            hm.clear();
        }
        clear_focused_forward_unconditional();
    }

    #[test]
    fn test_multi_window_single_source_audio_prevents_mixing() {
        let _guard = test_viewer_global_lock();
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        if let Ok(mut owner) = desktop_audio_owner().lock() {
            *owner = None;
        }
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);

        let inst_a = ViewerInstance::new(
            ViewerKey::Forward("dev-a".to_string()),
            201,
            SCREEN_QUALITY_ORIGINAL,
            true,
            false,
        );
        let inst_b = ViewerInstance::new(
            ViewerKey::Forward("dev-b".to_string()),
            202,
            SCREEN_QUALITY_ORIGINAL,
            false,
            false,
        );
        inst_a.hwnd.store(0x3001, Ordering::Release);
        inst_b.hwnd.store(0x3002, Ordering::Release);
        {
            let mut map = viewers_map().lock().unwrap();
            map.insert(ViewerKey::Forward("dev-a".to_string()), Arc::clone(&inst_a));
            map.insert(ViewerKey::Forward("dev-b".to_string()), Arc::clone(&inst_b));
        }

        assert!(inst_a.is_audio_enabled());
        assert!(!inst_b.is_audio_enabled());

        // Enabling audio on Window B MUST mute Window A automatically so audio never mixes
        set_audio_enabled_for_inst(&inst_b, true, false);
        assert!(!inst_a.is_audio_enabled());
        assert!(inst_b.is_audio_enabled());
        assert_eq!(
            desktop_audio_owner().lock().unwrap().as_deref(),
            Some("dev-b")
        );

        // Switching back to Window A mutes Window B
        set_audio_enabled_for_inst(&inst_a, true, false);
        assert!(inst_a.is_audio_enabled());
        assert!(!inst_b.is_audio_enabled());
        assert_eq!(
            desktop_audio_owner().lock().unwrap().as_deref(),
            Some("dev-a")
        );

        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        if let Ok(mut owner) = desktop_audio_owner().lock() {
            *owner = None;
        }
    }

    #[test]
    fn test_codex_seqlock_session_filter_cancel_launch_and_default_quality() {
        let _guard = test_viewer_global_lock();
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        if let Ok(mut hm) = hwnd_map().lock() {
            hm.clear();
        }
        clear_focused_forward_unconditional();
        CASCADE_SLOTS_MASK.store(0, Ordering::Release);
        let orig_default_q = DEFAULT_FORWARD_QUALITY.load(Ordering::Acquire);
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);

        let inst_a = ViewerInstance::new(
            ViewerKey::Forward("dev-a".to_string()),
            301,
            crate::protocol::SCREEN_QUALITY_2K,
            false,
            false,
        );
        inst_a.hwnd.store(0x4001, Ordering::Release);
        {
            let mut map = viewers_map().lock().unwrap();
            map.insert(ViewerKey::Forward("dev-a".to_string()), Arc::clone(&inst_a));
        }
        register_hwnd_binding(0x4001, &inst_a);

        // 1. Seqlock focus tracks fullscreen & per-session reconnect/disconnect atomically (P0-2 / P1-6 / P1-13)
        sync_focused_forward_atoms(&inst_a, 0x4001, true);
        update_focused_fullscreen_if(0x4001, 301, true);
        assert!(is_fullscreen_hwnd(0x4001));
        on_device_connection_changed_session("dev-a", 10, true);
        assert_eq!(focused_forward_snapshot().unwrap().session_id, 10);

        // Late disconnect & stale DisplayOff from superseded session 5 MUST be ignored! (P1-13)
        on_device_connection_changed_session("dev-a", 5, false);
        assert_eq!(focused_forward_snapshot().unwrap().session_id, 10);
        assert!(inst_a.frame_state.lock().unwrap().connected);
        on_device_power_state_session("dev-a", 5, POWER_STATE_DISPLAY_OFF);
        assert_eq!(inst_a.current_sleep_mode(), SleepOverlayMode::Awake);

        // Exact disconnect for session 10 immediately revokes focused sid = 0!
        on_device_connection_changed_session("dev-a", 10, false);
        assert_eq!(focused_forward_snapshot().unwrap().session_id, 0);
        assert!(!inst_a.frame_state.lock().unwrap().connected);

        // 2. `set_default_quality` updates ONLY global default, preserving open window's 2K override (P1-18)
        set_default_quality(crate::protocol::SCREEN_QUALITY_1K);
        assert_eq!(DEFAULT_FORWARD_QUALITY.load(Ordering::Acquire), crate::protocol::SCREEN_QUALITY_1K);
        assert_eq!(quality_for_device("dev-a"), crate::protocol::SCREEN_QUALITY_2K);

        // 3. `close_forward_viewer_for_device` marks cancel_launch + closing immediately so
        // `is_forward_viewer_open_for` returns false before WM_DESTROY finishes (P1-8 / P1-12)
        close_forward_viewer_for_device("dev-a");
        assert!(inst_a.cancel_launch.load(Ordering::Acquire));
        assert!(inst_a.closing.load(Ordering::Acquire));
        assert!(!is_forward_viewer_open_for("dev-a"));
        assert_eq!(focused_forward_snapshot(), None);

        // 4. Free cascade-slot allocator reuses released slots without overlapping (P2-1)
        let s0 = alloc_cascade_slot();
        let s1 = alloc_cascade_slot();
        let s2 = alloc_cascade_slot();
        assert_eq!((s0, s1, s2), (0, 1, 2));
        release_cascade_slot(s1);
        assert_eq!(alloc_cascade_slot(), 1);
        CASCADE_SLOTS_MASK.store(0, Ordering::Release);

        // 5. Forward `VIEWER_GEN` increments NEVER disturb `REVERSE_VIEWER_GEN` (P0-4)
        let rev_before = REVERSE_VIEWER_GEN.load(Ordering::Acquire);
        let _ = VIEWER_GEN.fetch_add(5, Ordering::AcqRel);
        assert_eq!(REVERSE_VIEWER_GEN.load(Ordering::Acquire), rev_before);

        // Clean up
        DEFAULT_FORWARD_QUALITY.store(orig_default_q, Ordering::Release);
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        if let Ok(mut hm) = hwnd_map().lock() {
            hm.clear();
        }
        clear_focused_forward_unconditional();
    }

    #[test]
    fn test_codex_reentrant_detach_waiters_and_stale_frame_ready_gen_guard() {
        let _guard = test_viewer_global_lock();
        if let Ok(mut map) = viewers_map().lock() {
            map.clear();
        }
        if let Ok(mut hm) = hwnd_map().lock() {
            hm.clear();
        }
        ACTIVE_BACKEND.store(ViewerBackend::ForwardServer as u8, Ordering::Release);

        let inst = ViewerInstance::new(
            ViewerKey::Forward("dev-guard".to_string()),
            401,
            SCREEN_QUALITY_ORIGINAL,
            false,
            false,
        );
        // 1. Multiple reentrant detach waiters are ALL notified (never overwritten, P1-9)
        {
            let mut st = inst.video_worker.0.lock().unwrap();
            st.worker_gen = 401;
            st.stop = false;
            st.detach_waiters.clear();
        }
        let stop = Arc::new(AtomicBool::new(false));
        let worker_inst = Arc::clone(&inst);
        let worker_stop = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("test-reentrant-detach".into())
            .spawn(move || run_video_decode_worker(worker_inst, 401, worker_stop))
            .expect("spawn decode worker");
        // Wait briefly for worker_running == true
        let start = Instant::now();
        while !inst.video_worker_running.load(Ordering::Acquire)
            && start.elapsed() < Duration::from_millis(500)
        {
            thread::sleep(Duration::from_millis(2));
        }
        let (tx1, rx1) = mpsc::channel();
        let (tx2, rx2) = mpsc::channel();
        {
            let mut st = inst.video_worker.0.lock().unwrap();
            st.detach_waiters.push(tx1);
            st.detach_waiters.push(tx2);
            inst.video_worker.1.notify_all();
        }
        assert!(rx1.recv_timeout(Duration::from_millis(500)).is_ok());
        assert!(rx2.recv_timeout(Duration::from_millis(500)).is_ok());
        stop.store(true, Ordering::SeqCst);
        {
            let mut st = inst.video_worker.0.lock().unwrap();
            st.stop = true;
            inst.video_worker.1.notify_all();
        }
        let _ = handle.join();

        // 2. Stale `WM_APP_FRAME_READY` from an older `render_mode_gen` MUST NOT tear down
        // a newly-arrived H.264 IDR frame or child surface (P1-11)!
        let bg = ensure_viewer_class_registered();
        let hwnd = win32::create_resizable_window(VIEWER_CLASS, "TestStaleFrameReady", 400, 300)
            .expect("create window");
        register_hwnd_binding(hwnd, &inst);
        inst.hwnd.store(hwnd, Ordering::Release);
        VIEWER_LOCAL.with(|c| {
            let mut ui = ViewerUiLocal::default();
            ui.video_bg_brush = bg;
            *c.borrow_mut() = ui;
        });
        let stale_tile_gen = inst.render_mode_gen.load(Ordering::Acquire);
        on_video_frame_for_inst(
            &inst,
            1920,
            1080,
            VIDEO_CODEC_H264,
            true,
            vec![0, 0, 0, 1, 0x67, 0x42],
        );
        let new_video_gen = inst.render_mode_gen.load(Ordering::Acquire);
        assert_ne!(new_video_gen, stale_tile_gen);
        unsafe {
            let _ = win32::SendMessageW(hwnd, WM_APP_FRAME_READY, stale_tile_gen as usize, 0);
        }
        assert_eq!(
            inst.video_worker.0.lock().unwrap().frames.len(),
            1,
            "stale WM_APP_FRAME_READY MUST NOT wipe newly queued H.264 IDR!"
        );
        win32::destroy_window(hwnd);
        unregister_hwnd_binding(hwnd);
    }
}
