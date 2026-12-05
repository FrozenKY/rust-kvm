//! Process-wide singleton desktop video & audio sharing hub (`DesktopCaptureHub` / `DesktopAudioHub`).
//!
//! Eliminates same-process DXGI 1.2 `DuplicateOutput` contention when multiple consumers
//! (Mobile WebSocket/Android portal + Reverse-Control laptop desktop viewer) watch the host
//! desktop concurrently:
//! - Strictly at most ONE `HwH264Streamer` (or ONE `SystemCaptureStream` fallback on Secure Desktop)
//!   per `monitor_idx` across the entire process.
//! - Zero-copy `Arc<Vec<u8>>` fan-out to all subscribers watching the same monitor.
//! - Out-of-lock encoder rebuild when `EffectiveProfile` changes, resetting every subscriber's
//!   `awaiting_idr = true` and requesting an immediate IDR so decoders never show artifacts.
//! - Automatic NVENC-busy fallback to zero-NVENC pure-CPU `screen::TileEncoder` for laptop
//!   reverse-control subscribers while surfacing an explicit fallback state to Mobile consumers.
//! - Demand-driven lifecycle: 0 subscribers immediately tears down the capture worker and releases
//!   all GPU/DXGI/WASAPI handles.

#![cfg(windows)]
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::audio;
use crate::config::RemoteQuality;
use crate::hw_enc::{EncodedVideoPacket, HwCaptureStep, HwH264Streamer, enumerate_dxgi_outputs};
use crate::protocol::{
    POWER_STATE_AWAKE, SCREEN_QUALITY_1K, SCREEN_QUALITY_2K, SCREEN_QUALITY_ORIGINAL,
    SCREEN_QUALITY_WAN_720P, SCREEN_QUALITY_WAN_1080P, SCREEN_QUALITY_WAN_1440P,
};
use crate::screen::TileEncoder;
use crate::service::SystemCaptureStream;
use crate::win32::{self, ScreenCapturer, VirtualScreen};

/// Subscriber consumer class controlling quality negotiation and payload compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsumerKind {
    /// Mobile Portal / Android client (H.264 only, WAN-capped, no 4:4:4 sharp tiles).
    Mobile,
    /// Reverse-control laptop on LAN (H.264 + optional 4:4:4 sharp tiles + CPU TileEncoder fallback).
    ReverseLan,
    /// Reverse-control laptop on WAN (H.264 + CPU TileEncoder fallback, WAN-capped, no 4:4:4 tiles).
    ReverseWan,
}

/// Per-subscriber capture request parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubscriptionConfig {
    pub monitor_idx: u32,
    pub quality: u8,
    pub max_fps: u32,
    pub consumer: ConsumerKind,
}

impl SubscriptionConfig {
    pub fn mobile(monitor_idx: u32, quality: u8, max_fps: u32) -> Self {
        Self {
            monitor_idx,
            quality,
            max_fps,
            consumer: ConsumerKind::Mobile,
        }
    }

    pub fn reverse_lan(monitor_idx: u32, quality: u8, max_fps: u32) -> Self {
        Self {
            monitor_idx,
            quality,
            max_fps,
            consumer: ConsumerKind::ReverseLan,
        }
    }

    pub fn reverse_wan(monitor_idx: u32, quality: u8, max_fps: u32) -> Self {
        Self {
            monitor_idx,
            quality,
            max_fps,
            consumer: ConsumerKind::ReverseWan,
        }
    }
}

/// Negotiated single-producer encoding profile for a `monitor_idx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveProfile {
    pub quality: u8,
    pub max_fps: u32,
    pub allow_sharp_patches: bool,
    pub allow_cpu_fallback: bool,
}

/// Encoded video payload representation carried inside `HubVideoFrame`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoPayloadKind {
    /// Annex-B H.264 access unit (`VIDEO_CODEC_H264`).
    H264,
    /// Lossless 4:4:4 BGRA static text refinement tiles (`VIDEO_CODEC_LOSSLESS_TILES`).
    LosslessTiles,
    /// Pure-CPU `TileEncoder` fallback frame (`TcpMessage::ScreenFrame`, tag 21).
    CpuTiles,
}

/// Zero-copy encoded desktop video frame distributed to subscribers.
#[derive(Debug, Clone)]
pub struct HubVideoFrame {
    pub monitor_idx: u32,
    pub width: u16,
    pub height: u16,
    pub keyframe: bool,
    pub kind: VideoPayloadKind,
    pub seq: u32,
    pub output_rect: VirtualScreen,
    pub data: Arc<Vec<u8>>,
}

/// Runtime backend state of a monitor producer (observable without locks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CaptureBackendState {
    Idle = 0,
    GpuH264 = 1,
    SystemSecureDesktop = 2,
    CpuTileFallback = 3,
    NvencBusyForMobile = 4,
}

impl CaptureBackendState {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::GpuH264,
            2 => Self::SystemSecureDesktop,
            3 => Self::CpuTileFallback,
            4 => Self::NvencBusyForMobile,
            _ => Self::Idle,
        }
    }
}

/// Map any wire quality preset onto a WAN-safe tier (`<= SCREEN_QUALITY_WAN_1440P`).
fn clamp_quality_to_wan(q: u8) -> u8 {
    match q {
        SCREEN_QUALITY_WAN_720P => SCREEN_QUALITY_WAN_720P,
        SCREEN_QUALITY_WAN_1080P | SCREEN_QUALITY_1K => SCREEN_QUALITY_WAN_1080P,
        SCREEN_QUALITY_WAN_1440P | SCREEN_QUALITY_2K | SCREEN_QUALITY_ORIGINAL => {
            SCREEN_QUALITY_WAN_1440P
        }
        _ => SCREEN_QUALITY_WAN_1080P,
    }
}

/// Resolution/bandwidth rank for WAN-tier conservative min selection.
fn wan_tier_rank(q: u8) -> u8 {
    match clamp_quality_to_wan(q) {
        SCREEN_QUALITY_WAN_720P => 0,
        SCREEN_QUALITY_WAN_1080P => 1,
        _ => 2, // SCREEN_QUALITY_WAN_1440P
    }
}

/// Resolution/bandwidth rank for LAN-tier conservative min selection.
fn lan_tier_rank(q: u8) -> u8 {
    match q {
        SCREEN_QUALITY_1K => 0,
        SCREEN_QUALITY_2K => 1,
        _ => 2, // SCREEN_QUALITY_ORIGINAL
    }
}

/// Compute the shared `EffectiveProfile` for all subscribers currently watching a monitor.
///
/// Rules (spec §4.5):
/// - Single subscriber uses its own `(quality, max_fps)` (clamped to WAN tier for Mobile/ReverseWan).
/// - Multiple subscribers sharing one monitor pick the conservative compatible profile:
///   if any subscriber is Mobile/ReverseWan (or requests a WAN tier), cap to `<= WAN_1440P @ 60fps`
///   and disable LAN 4:4:4 static patches.
pub fn compute_effective_profile(configs: &[SubscriptionConfig]) -> Option<EffectiveProfile> {
    if configs.is_empty() {
        return None;
    }
    let allow_cpu_fallback = configs.iter().any(|c| c.consumer != ConsumerKind::Mobile);

    if configs.len() == 1 {
        let c = configs[0];
        let is_wan_consumer = c.consumer != ConsumerKind::ReverseLan;
        let quality = if is_wan_consumer {
            clamp_quality_to_wan(c.quality)
        } else {
            c.quality
        };
        let max_fps = if is_wan_consumer || RemoteQuality::is_wan(quality) {
            c.max_fps.clamp(5, 60)
        } else {
            c.max_fps.clamp(5, 120)
        };
        let allow_sharp_patches =
            c.consumer == ConsumerKind::ReverseLan && !RemoteQuality::is_wan(quality);
        return Some(EffectiveProfile {
            quality,
            max_fps,
            allow_sharp_patches,
            allow_cpu_fallback,
        });
    }

    let any_wan = configs
        .iter()
        .any(|c| c.consumer != ConsumerKind::ReverseLan || RemoteQuality::is_wan(c.quality));

    if any_wan {
        let mut min_rank = u8::MAX;
        let mut chosen_q = SCREEN_QUALITY_WAN_1440P;
        let mut min_fps = 60u32;
        for c in configs {
            let wq = clamp_quality_to_wan(c.quality);
            let r = wan_tier_rank(wq);
            if r < min_rank {
                min_rank = r;
                chosen_q = wq;
            }
            min_fps = min_fps.min(c.max_fps.clamp(5, 60));
        }
        Some(EffectiveProfile {
            quality: chosen_q,
            max_fps: min_fps.clamp(5, 60),
            allow_sharp_patches: false,
            allow_cpu_fallback,
        })
    } else {
        let mut min_rank = u8::MAX;
        let mut chosen_q = SCREEN_QUALITY_ORIGINAL;
        let mut min_fps = 120u32;
        for c in configs {
            let r = lan_tier_rank(c.quality);
            if r < min_rank {
                min_rank = r;
                chosen_q = match r {
                    0 => SCREEN_QUALITY_1K,
                    1 => SCREEN_QUALITY_2K,
                    _ => SCREEN_QUALITY_ORIGINAL,
                };
            }
            min_fps = min_fps.min(c.max_fps.clamp(5, 120));
        }
        Some(EffectiveProfile {
            quality: chosen_q,
            max_fps: min_fps.clamp(5, 120),
            allow_sharp_patches: true,
            allow_cpu_fallback,
        })
    }
}

/// Shared exit completion barrier for worker handoff & draining without holding hub locks.
struct WorkerExitSignal {
    done: Mutex<bool>,
    cv: Condvar,
}

impl WorkerExitSignal {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            done: Mutex::new(false),
            cv: Condvar::new(),
        })
    }

    fn signal(&self) {
        if let Ok(mut g) = self.done.lock() {
            *g = true;
            self.cv.notify_all();
        }
    }

    fn wait(&self) {
        if let Ok(mut g) = self.done.lock() {
            while !*g {
                g = match self.cv.wait(g) {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
            }
        }
    }

    fn is_done(&self) -> bool {
        self.done.lock().map(|g| *g).unwrap_or(true)
    }
}

/// RAII guard guaranteeing `WorkerExitSignal::signal` fires even on panic or early return.
struct ExitSignalGuard(Arc<WorkerExitSignal>);

impl Drop for ExitSignalGuard {
    fn drop(&mut self) {
        self.0.signal();
    }
}

struct SubscriberEntry {
    id: u64,
    config: SubscriptionConfig,
    tx: mpsc::SyncSender<(u64, HubVideoFrame)>,
    awaiting_idr: Arc<AtomicBool>,
    idr_epoch: Arc<AtomicU64>,
    dropped_frames: Arc<AtomicU64>,
}

struct MonitorSlot {
    monitor_idx: u32,
    stop: AtomicBool,
    force_kf: AtomicBool,
    profile_dirty: AtomicBool,
    backend_state: Arc<AtomicU8>,
    output_rect: Arc<Mutex<VirtualScreen>>,
    subscribers: Mutex<Vec<SubscriberEntry>>,
    seq: AtomicU32,
    last_overflow_kf: Mutex<Instant>,
}

impl MonitorSlot {
    fn new(monitor_idx: u32, initial_rect: VirtualScreen) -> Self {
        Self {
            monitor_idx,
            stop: AtomicBool::new(false),
            force_kf: AtomicBool::new(true),
            profile_dirty: AtomicBool::new(true),
            backend_state: Arc::new(AtomicU8::new(CaptureBackendState::Idle as u8)),
            output_rect: Arc::new(Mutex::new(initial_rect)),
            subscribers: Mutex::new(Vec::new()),
            seq: AtomicU32::new(1),
            last_overflow_kf: Mutex::new(
                Instant::now()
                    .checked_sub(Duration::from_secs(5))
                    .unwrap_or_else(Instant::now),
            ),
        }
    }

    fn current_effective_profile(&self) -> Option<EffectiveProfile> {
        let subs = self.subscribers.lock().ok()?;
        let configs: Vec<SubscriptionConfig> = subs.iter().map(|s| s.config).collect();
        compute_effective_profile(&configs)
    }

    fn reset_all_awaiting_idr(&self) {
        if let Ok(subs) = self.subscribers.lock() {
            for sub in subs.iter() {
                sub.idr_epoch.fetch_add(1, Ordering::AcqRel);
                sub.awaiting_idr.store(true, Ordering::Release);
            }
        }
        self.force_kf.store(true, Ordering::Release);
    }

    fn current_rect(&self) -> VirtualScreen {
        self.output_rect
            .lock()
            .map(|g| *g)
            .unwrap_or(VirtualScreen {
                left: 0,
                top: 0,
                width: 0,
                height: 0,
            })
    }

    fn set_rect(&self, rect: VirtualScreen) {
        if let Ok(mut g) = self.output_rect.lock() {
            *g = rect;
        }
    }

    fn set_backend_state(&self, state: CaptureBackendState) {
        self.backend_state.store(state as u8, Ordering::Release);
    }

    fn next_seq(&self) -> u32 {
        let s = self.seq.fetch_add(1, Ordering::AcqRel);
        if s == 0 {
            self.seq.fetch_add(1, Ordering::AcqRel)
        } else {
            s
        }
    }

    /// Zero-copy `Arc` fan-out with per-subscriber `awaiting_idr` + `idr_epoch` gating,
    /// LosslessTiles suppression while awaiting a base keyframe, and throttled overflow KF recovery.
    fn dispatch_frame(&self, frame: HubVideoFrame) {
        let Ok(subs) = self.subscribers.lock() else {
            return;
        };
        if subs.is_empty() {
            return;
        }
        let mut need_kf_recovery = false;
        for sub in subs.iter() {
            match frame.kind {
                VideoPayloadKind::CpuTiles => {
                    if sub.config.consumer == ConsumerKind::Mobile {
                        continue;
                    }
                }
                VideoPayloadKind::LosslessTiles => {
                    if sub.config.consumer != ConsumerKind::ReverseLan {
                        continue;
                    }
                }
                VideoPayloadKind::H264 => {}
            }

            let awaiting = sub.awaiting_idr.load(Ordering::Acquire);
            match frame.kind {
                VideoPayloadKind::LosslessTiles => {
                    // Static 4:4:4 refinement tiles depend on an established base frame.
                    if awaiting {
                        continue;
                    }
                }
                VideoPayloadKind::H264 | VideoPayloadKind::CpuTiles => {
                    if awaiting && !frame.keyframe {
                        continue;
                    }
                }
            }

            let epoch = sub.idr_epoch.load(Ordering::Acquire);
            match sub.tx.try_send((epoch, frame.clone())) {
                Ok(()) => {
                    // Only clear awaiting_idr AFTER the base keyframe is actually enqueued.
                    if frame.keyframe
                        && matches!(
                            frame.kind,
                            VideoPayloadKind::H264 | VideoPayloadKind::CpuTiles
                        )
                    {
                        sub.awaiting_idr.store(false, Ordering::Release);
                    }
                }
                Err(mpsc::TrySendError::Full(_)) => {
                    sub.dropped_frames.fetch_add(1, Ordering::Relaxed);
                    sub.idr_epoch.fetch_add(1, Ordering::AcqRel);
                    sub.awaiting_idr.store(true, Ordering::Release);
                    need_kf_recovery = true;
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {}
            }
        }
        drop(subs);
        if need_kf_recovery {
            // Coalesce/rate-limit shared overflow keyframe requests so one slow subscriber cannot
            // storm every co-subscriber with continuous IDRs.
            let allow_kf = if let Ok(mut last) = self.last_overflow_kf.lock() {
                if last.elapsed() >= Duration::from_millis(250) {
                    *last = Instant::now();
                    true
                } else {
                    false
                }
            } else {
                true
            };
            if allow_kf {
                self.force_kf.store(true, Ordering::Release);
            }
        }
    }
}

fn resolve_monitor_rect(monitor_idx: u32) -> Option<VirtualScreen> {
    let outputs = enumerate_dxgi_outputs();
    outputs
        .into_iter()
        .find(|o| o.index == monitor_idx)
        .map(|o| o.rect)
}

type SysCapCfg = Arc<Mutex<Option<Arc<(u16, String)>>>>;

type WorkerStarter = Arc<
    dyn Fn(
            Arc<MonitorSlot>,
            SysCapCfg,
            Option<Arc<WorkerExitSignal>>,
            Arc<WorkerExitSignal>,
        ) -> Result<(), String>
        + Send
        + Sync,
>;

fn default_monitor_worker_starter() -> WorkerStarter {
    Arc::new(
        |slot: Arc<MonitorSlot>,
         sys_cap_cfg: SysCapCfg,
         prev_exit: Option<Arc<WorkerExitSignal>>,
         my_exit: Arc<WorkerExitSignal>| {
            let mon_idx = slot.monitor_idx;
            thread::Builder::new()
                .name(format!("desk-hub-mon{mon_idx}"))
                .spawn(move || {
                    let _exit_guard = ExitSignalGuard(my_exit);
                    // Wait for any previous worker on the same monitor_idx to drop its DXGI
                    // duplication before opening a new one, preventing transient ACCESS_DENIED.
                    if let Some(prev) = prev_exit {
                        prev.wait();
                    }
                    if !slot.stop.load(Ordering::Acquire) {
                        run_real_monitor_worker(slot, sys_cap_cfg);
                    }
                })
                .map(|_| ())
                .map_err(|e| format!("failed to spawn desktop capture worker mon{mon_idx}: {e}"))
        },
    )
}

fn wait_until_capture_deadline(slot: &MonitorSlot, deadline: Instant) {
    while !slot.stop.load(Ordering::Acquire)
        && !slot.force_kf.load(Ordering::Acquire)
        && !slot.profile_dirty.load(Ordering::Acquire)
    {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline.saturating_duration_since(now);
        thread::sleep(rem.min(Duration::from_millis(15)));
    }
}

fn run_real_monitor_worker(slot: Arc<MonitorSlot>, sys_cap_cfg: SysCapCfg) {
    let mon_idx = slot.monitor_idx;
    let mut active_profile: Option<EffectiveProfile> = None;
    let mut active_hw: Option<HwH264Streamer> = None;
    let mut sys_cap: Option<SystemCaptureStream> = None;
    let mut gdi_capturer = ScreenCapturer::new();
    let mut tile_encoder = TileEncoder::new();
    let mut hw_fail_count: u32 = 0;
    let mut hw_no_output_count: u32 = 0;
    let mut was_secure_desk = false;
    let cb_gen = Arc::new(AtomicU64::new(1));
    let mut last_hw_retry = Instant::now()
        .checked_sub(Duration::from_secs(10))
        .unwrap_or_else(Instant::now);
    let mut last_sys_cap_try = Instant::now()
        .checked_sub(Duration::from_secs(10))
        .unwrap_or_else(Instant::now);
    let mut last_sys_kf_sent = Instant::now()
        .checked_sub(Duration::from_secs(5))
        .unwrap_or_else(Instant::now);
    let mut next_cap_deadline = Instant::now();
    let mut cached_cpu_rect: Option<VirtualScreen> = None;
    let mut last_rect_refresh = Instant::now()
        .checked_sub(Duration::from_secs(10))
        .unwrap_or_else(Instant::now);

    while !slot.stop.load(Ordering::Acquire) {
        // 1. Re-evaluate negotiated profile out of any hub lock.
        if active_profile.is_none() || slot.profile_dirty.swap(false, Ordering::AcqRel) {
            let Some(desired) = slot.current_effective_profile() else {
                break;
            };
            if active_profile != Some(desired) {
                // Invalidate any in-flight HW callback, tear down old encoder out of lock,
                // and reset every subscriber's IDR gate.
                cb_gen.fetch_add(1, Ordering::AcqRel);
                drop(active_hw.take());
                drop(sys_cap.take());
                tile_encoder.reset();
                hw_fail_count = 0;
                hw_no_output_count = 0;
                active_profile = Some(desired);
                slot.set_backend_state(CaptureBackendState::Idle);
                slot.reset_all_awaiting_idr();
                last_hw_retry = Instant::now()
                    .checked_sub(Duration::from_secs(10))
                    .unwrap_or_else(Instant::now);
                last_sys_cap_try = Instant::now()
                    .checked_sub(Duration::from_secs(10))
                    .unwrap_or_else(Instant::now);
                next_cap_deadline = Instant::now();
            }
        }

        let Some(prof) = active_profile else {
            break;
        };

        // 2. Explicit Secure Desktop transition handling:
        //    - Entering Secure Desktop: tear down user-session HW encoder & invalidate callbacks first.
        //    - Leaving Secure Desktop: drop SYSTEM stream before recreating HW encoder to avoid DXGI contention.
        let is_secure_desk = win32::is_secure_desktop_fail_closed(false);
        if is_secure_desk {
            if active_hw.is_some() || !was_secure_desk {
                cb_gen.fetch_add(1, Ordering::AcqRel);
                drop(active_hw.take());
                tile_encoder.reset();
                hw_no_output_count = 0;
                slot.set_backend_state(CaptureBackendState::Idle);
                slot.reset_all_awaiting_idr();
            }
        } else if was_secure_desk {
            // Returning to normal interactive desktop: release SYSTEM capture first so HW can acquire output cleanly.
            drop(sys_cap.take());
            slot.set_backend_state(CaptureBackendState::Idle);
            slot.reset_all_awaiting_idr();
            last_hw_retry = Instant::now()
                .checked_sub(Duration::from_secs(10))
                .unwrap_or_else(Instant::now);
        }
        was_secure_desk = is_secure_desk;

        // 3. Acquire GPU H.264 encoder when on normal desktop.
        if active_hw.is_none() && !is_secure_desk {
            let retry_gap = if sys_cap.is_some() {
                Duration::from_millis(1200)
            } else if hw_fail_count >= 2 {
                Duration::from_millis(3000)
            } else {
                Duration::from_millis(400)
            };
            if last_hw_retry.elapsed() >= retry_gap {
                last_hw_retry = Instant::now();
                // Always drop any lingering SYSTEM capture stream BEFORE opening DXGI on normal desktop.
                if sys_cap.is_some() {
                    drop(sys_cap.take());
                    slot.set_backend_state(CaptureBackendState::Idle);
                }
                win32::wake_display_now();
                let my_cb_gen = cb_gen.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
                let cb_gen_c = Arc::clone(&cb_gen);
                let slot_cb = Arc::clone(&slot);
                let on_pkt = Arc::new(move |pkt: EncodedVideoPacket, _enc_us: u64| {
                    if cb_gen_c.load(Ordering::Acquire) != my_cb_gen
                        || slot_cb.stop.load(Ordering::Acquire)
                    {
                        return;
                    }
                    let is_kf = pkt.keyframe;
                    let seq = slot_cb.next_seq();
                    let rect = slot_cb.current_rect();
                    slot_cb.dispatch_frame(HubVideoFrame {
                        monitor_idx: slot_cb.monitor_idx,
                        width: pkt.width,
                        height: pkt.height,
                        keyframe: is_kf,
                        kind: VideoPayloadKind::H264,
                        seq,
                        output_rect: rect,
                        data: Arc::new(pkt.data),
                    });
                    // Clear force_kf ONLY after an actual H.264 IDR keyframe was produced.
                    if is_kf {
                        slot_cb.force_kf.store(false, Ordering::Release);
                    }
                });
                active_hw =
                    HwH264Streamer::new_for_output(mon_idx, prof.max_fps, prof.quality, on_pkt);
                if let Some(ref hw) = active_hw {
                    tile_encoder.reset();
                    hw_fail_count = 0;
                    hw_no_output_count = 0;
                    slot.set_rect(hw.output_rect);
                    slot.set_backend_state(CaptureBackendState::GpuH264);
                    slot.reset_all_awaiting_idr();
                    next_cap_deadline = Instant::now();
                } else {
                    hw_fail_count = hw_fail_count.saturating_add(1);
                }
            }
        }

        // 3A. Primary path: Pure-GPU zero-copy H.264 streamer.
        if let Some(ref mut hw) = active_hw {
            let need_kf = slot.force_kf.load(Ordering::Acquire);
            let min_gap = if prof.max_fps < 120 {
                Duration::from_micros(1_000_000 / prof.max_fps.max(1) as u64)
                    .saturating_sub(Duration::from_micros(300))
            } else {
                Duration::ZERO
            };
            if !need_kf && !min_gap.is_zero() {
                wait_until_capture_deadline(&slot, next_cap_deadline);
                if slot.stop.load(Ordering::Acquire) || slot.profile_dirty.load(Ordering::Acquire) {
                    continue;
                }
            }
            let need_kf = slot.force_kf.load(Ordering::Acquire);
            let wait_ms = if need_kf { 25 } else { 12 };
            let attempt_at = Instant::now();
            next_cap_deadline = attempt_at + min_gap;
            match hw.capture_and_submit(wait_ms, need_kf) {
                HwCaptureStep::Submitted => {
                    hw_no_output_count = 0;
                }
                HwCaptureStep::SharpPatch { pkt, .. } => {
                    hw_no_output_count = 0;
                    // SharpPatch does NOT satisfy a pending H.264 IDR request (keep force_kf).
                    if prof.allow_sharp_patches {
                        let seq = slot.next_seq();
                        let rect = slot.current_rect();
                        slot.dispatch_frame(HubVideoFrame {
                            monitor_idx: mon_idx,
                            width: pkt.width,
                            height: pkt.height,
                            keyframe: pkt.keyframe,
                            kind: VideoPayloadKind::LosslessTiles,
                            seq,
                            output_rect: rect,
                            data: Arc::new(pkt.data),
                        });
                    }
                }
                HwCaptureStep::NoOutput => {
                    hw_no_output_count = hw_no_output_count.saturating_add(1);
                    if hw_no_output_count >= 2 {
                        cb_gen.fetch_add(1, Ordering::AcqRel);
                        drop(active_hw.take());
                        hw_no_output_count = 0;
                        hw_fail_count = hw_fail_count.saturating_add(2);
                        last_hw_retry = Instant::now();
                        tile_encoder.reset();
                        slot.set_backend_state(CaptureBackendState::Idle);
                        slot.reset_all_awaiting_idr();
                    }
                }
                HwCaptureStep::Timeout | HwCaptureStep::NoPixelChange => {
                    if !need_kf
                        && prof.allow_sharp_patches
                        && mon_idx == 0
                        && !win32::is_secure_desktop_fail_closed(false)
                        && let Some((pkt, _tiles, _enc_us)) =
                            hw.poll_static_refinement(&mut gdi_capturer)
                    {
                        let seq = slot.next_seq();
                        let rect = slot.current_rect();
                        slot.dispatch_frame(HubVideoFrame {
                            monitor_idx: mon_idx,
                            width: pkt.width,
                            height: pkt.height,
                            keyframe: pkt.keyframe,
                            kind: VideoPayloadKind::LosslessTiles,
                            seq,
                            output_rect: rect,
                            data: Arc::new(pkt.data),
                        });
                    }
                    thread::sleep(Duration::from_millis(8));
                }
                HwCaptureStep::AccessLost => {
                    cb_gen.fetch_add(1, Ordering::AcqRel);
                    drop(active_hw.take());
                    hw_no_output_count = 0;
                    last_hw_retry = Instant::now();
                    slot.set_backend_state(CaptureBackendState::Idle);
                    slot.reset_all_awaiting_idr();
                    thread::sleep(Duration::from_millis(60));
                }
            }
            continue;
        }

        // 3B. Secure Desktop fallback via Session-1 SYSTEM `SysMonitorHub` (`127.0.0.1:24813`).
        let sys_cfg = sys_cap_cfg.lock().ok().and_then(|g| g.clone());
        if (is_secure_desk || !prof.allow_cpu_fallback) && sys_cfg.is_some() {
            if sys_cap.is_none() && last_sys_cap_try.elapsed() >= Duration::from_millis(500) {
                last_sys_cap_try = Instant::now();
                if let Some(ref cfg_pair) = sys_cfg {
                    sys_cap = SystemCaptureStream::connect(
                        cfg_pair.0,
                        &cfg_pair.1,
                        mon_idx,
                        prof.quality,
                    );
                    if sys_cap.is_some() {
                        slot.set_backend_state(CaptureBackendState::SystemSecureDesktop);
                        slot.reset_all_awaiting_idr();
                        last_sys_kf_sent = Instant::now()
                            .checked_sub(Duration::from_secs(5))
                            .unwrap_or_else(Instant::now);
                    }
                }
            }
            if let Some(ref mut sc) = sys_cap {
                if slot.force_kf.load(Ordering::Acquire)
                    && last_sys_kf_sent.elapsed() >= Duration::from_millis(250)
                {
                    last_sys_kf_sent = Instant::now();
                    if sc.request_keyframe().is_err() {
                        sys_cap = None;
                        slot.set_backend_state(CaptureBackendState::Idle);
                        slot.reset_all_awaiting_idr();
                        continue;
                    }
                }
                match sc.read_frame() {
                    Ok(Some((w, h, kf, data))) => {
                        let seq = slot.next_seq();
                        let rect = slot.current_rect();
                        slot.dispatch_frame(HubVideoFrame {
                            monitor_idx: mon_idx,
                            width: w,
                            height: h,
                            keyframe: kf,
                            kind: VideoPayloadKind::H264,
                            seq,
                            output_rect: rect,
                            data: Arc::new(data),
                        });
                        if kf {
                            slot.force_kf.store(false, Ordering::Release);
                        }
                    }
                    Ok(None) => {}
                    Err(_) => {
                        sys_cap = None;
                        slot.set_backend_state(CaptureBackendState::Idle);
                        slot.reset_all_awaiting_idr();
                    }
                }
                continue;
            }
        }

        // 3C. Pure-CPU `TileEncoder` fallback when NVENC sessions are exhausted (non-Secure Desktop).
        if !is_secure_desk && prof.allow_cpu_fallback {
            if cached_cpu_rect.is_none() || last_rect_refresh.elapsed() >= Duration::from_secs(1) {
                last_rect_refresh = Instant::now();
                cached_cpu_rect = resolve_monitor_rect(mon_idx);
            }
            let Some(rect) = cached_cpu_rect else {
                // Target monitor is unavailable/unplugged: NEVER fall back to primary monitor!
                slot.set_backend_state(CaptureBackendState::Idle);
                thread::sleep(Duration::from_millis(120));
                continue;
            };
            slot.set_backend_state(CaptureBackendState::CpuTileFallback);
            slot.set_rect(rect);
            let cpu_fps = prof.max_fps.clamp(5, 30);
            let min_gap = Duration::from_millis((1000 / cpu_fps).max(16) as u64);
            wait_until_capture_deadline(&slot, next_cap_deadline);
            if slot.stop.load(Ordering::Acquire) || slot.profile_dirty.load(Ordering::Acquire) {
                continue;
            }
            next_cap_deadline = Instant::now() + min_gap;
            if win32::current_power_state().0 == POWER_STATE_AWAKE
                && let Some((bgra, w, h)) = gdi_capturer.capture_rect(rect)
            {
                let want_kf = slot.force_kf.load(Ordering::Acquire);
                let encoded = tile_encoder
                    .encode(bgra, w, h, want_kf)
                    .or_else(|| tile_encoder.encode_pending_refinement());
                if let Some(frame) = encoded {
                    let is_kf = frame.keyframe;
                    let seq = slot.next_seq();
                    slot.dispatch_frame(HubVideoFrame {
                        monitor_idx: mon_idx,
                        width: frame.width,
                        height: frame.height,
                        keyframe: is_kf,
                        kind: VideoPayloadKind::CpuTiles,
                        seq,
                        output_rect: rect,
                        data: Arc::new(frame.data),
                    });
                    // Only clear force_kf when a true CpuTiles keyframe was emitted.
                    if is_kf {
                        slot.force_kf.store(false, Ordering::Release);
                    }
                }
            } else {
                thread::sleep(Duration::from_millis(40));
            }
        } else {
            // Mobile-only consumer with unavailable HW encoder and no SYSTEM capture stream
            if !is_secure_desk {
                slot.set_backend_state(CaptureBackendState::NvencBusyForMobile);
            } else {
                slot.set_backend_state(CaptureBackendState::Idle);
            }
            thread::sleep(Duration::from_millis(80));
        }
    }

    cb_gen.fetch_add(1, Ordering::AcqRel);
    drop(active_hw);
    drop(sys_cap);
    slot.set_backend_state(CaptureBackendState::Idle);
}

struct MonitorEntry {
    slot: Arc<MonitorSlot>,
    exit_signal: Arc<WorkerExitSignal>,
}

struct HubState {
    next_sub_id: u64,
    monitors: HashMap<u32, MonitorEntry>,
    sub_to_mon: HashMap<u64, u32>,
    exiting: HashMap<u32, Arc<WorkerExitSignal>>,
}

struct HubInner {
    state: Mutex<HubState>,
    sys_cap_cfg: SysCapCfg,
    worker_starter: WorkerStarter,
}

/// Process-wide shared desktop video capture hub.
pub struct DesktopCaptureHub {
    inner: Arc<HubInner>,
}

static GLOBAL_CAPTURE_HUB: OnceLock<DesktopCaptureHub> = OnceLock::new();

/// Access the process-wide `DesktopCaptureHub` singleton.
pub fn capture_hub() -> &'static DesktopCaptureHub {
    GLOBAL_CAPTURE_HUB.get_or_init(DesktopCaptureHub::new_isolated)
}

impl DesktopCaptureHub {
    /// Access the process-wide singleton.
    pub fn global() -> &'static Self {
        capture_hub()
    }

    /// Create an isolated hub instance (useful for deterministic unit tests).
    pub fn new_isolated() -> Self {
        Self::with_worker_starter(default_monitor_worker_starter())
    }

    fn with_worker_starter(worker_starter: WorkerStarter) -> Self {
        Self {
            inner: Arc::new(HubInner {
                state: Mutex::new(HubState {
                    next_sub_id: 1,
                    monitors: HashMap::new(),
                    sub_to_mon: HashMap::new(),
                    exiting: HashMap::new(),
                }),
                sys_cap_cfg: Arc::new(Mutex::new(None)),
                worker_starter,
            }),
        }
    }

    /// Configure the Session-1 `NT AUTHORITY\SYSTEM` loopback capture port and pairing secret
    /// used automatically whenever the desktop enters UAC Secure Desktop or Lock Screen.
    pub fn configure_system_capture(&self, port: u16, secret: String) {
        if let Ok(mut g) = self.inner.sys_cap_cfg.lock() {
            *g = Some(Arc::new((port, secret)));
        }
    }

    /// Fallible version of `subscribe_video`: returns `Err` and rolls back completely if
    /// spawning the monitor worker fails.
    pub fn try_subscribe_video(
        &self,
        config: SubscriptionConfig,
    ) -> Result<VideoSubscription, String> {
        let (sub_id, rx, awaiting_idr, idr_epoch, dropped_frames, backend_state, output_rect) =
            attach_subscriber(&self.inner, None, config)?;
        Ok(VideoSubscription {
            inner: Arc::clone(&self.inner),
            sub_id,
            monitor_idx: config.monitor_idx,
            rx,
            awaiting_idr,
            idr_epoch,
            dropped_frames,
            backend_state,
            output_rect,
        })
    }

    /// Subscribe to encoded desktop video for `config.monitor_idx`.
    /// Starts the monitor producer on demand and stops it automatically when the last
    /// `VideoSubscription` for that monitor is dropped.
    pub fn subscribe_video(&self, config: SubscriptionConfig) -> VideoSubscription {
        match self.try_subscribe_video(config) {
            Ok(sub) => sub,
            Err(_) => {
                let (_tx, rx) = mpsc::sync_channel::<(u64, HubVideoFrame)>(1);
                VideoSubscription {
                    inner: Arc::clone(&self.inner),
                    sub_id: 0,
                    monitor_idx: config.monitor_idx,
                    rx,
                    awaiting_idr: Arc::new(AtomicBool::new(true)),
                    idr_epoch: Arc::new(AtomicU64::new(1)),
                    dropped_frames: Arc::new(AtomicU64::new(0)),
                    backend_state: Arc::new(AtomicU8::new(CaptureBackendState::Idle as u8)),
                    output_rect: Arc::new(Mutex::new(VirtualScreen {
                        left: 0,
                        top: 0,
                        width: 0,
                        height: 0,
                    })),
                }
            }
        }
    }

    /// Request an immediate H.264 IDR / full CPU Tile keyframe on `monitor_idx`.
    pub fn request_keyframe(&self, monitor_idx: u32) {
        if let Ok(state) = self.inner.state.lock()
            && let Some(entry) = state.monitors.get(&monitor_idx)
        {
            entry.slot.force_kf.store(true, Ordering::Release);
        }
    }

    /// Fallible update of an active subscription's quality/fps or monitor assignment.
    /// Rejects subscriptions belonging to a different `DesktopCaptureHub` instance.
    pub fn try_update_subscription_quality_or_monitor(
        &self,
        sub: &mut VideoSubscription,
        new_config: SubscriptionConfig,
    ) -> Result<(), String> {
        if !Arc::ptr_eq(&self.inner, &sub.inner) {
            return Err("VideoSubscription belongs to a different DesktopCaptureHub".into());
        }
        update_subscription_inner(&self.inner, sub, new_config)
    }

    /// Update an active subscription's quality/fps or seamlessly move it to another `monitor_idx`.
    ///
    /// - Validates ownership via `Arc::ptr_eq(&self.inner, &sub.inner)` to prevent cross-hub corruption.
    /// - Same monitor: updates subscriber config in place and marks `profile_dirty`, triggering an
    ///   out-of-lock encoder rebuild (if the negotiated `EffectiveProfile` changed) that resets
    ///   `awaiting_idr` and bumps `idr_epoch` on all subscribers of that monitor.
    /// - Different monitor: detaches from the old monitor (auto-stopping it if 0 subscribers remain)
    ///   and attaches to the new monitor, replacing `sub`'s channel and metadata atomically.
    pub fn update_subscription_quality_or_monitor(
        &self,
        sub: &mut VideoSubscription,
        new_config: SubscriptionConfig,
    ) {
        let _ = self.try_update_subscription_quality_or_monitor(sub, new_config);
    }

    /// Number of monitors currently running an active capture worker.
    pub fn active_monitor_count(&self) -> usize {
        self.inner
            .state
            .lock()
            .map(|s| s.monitors.len())
            .unwrap_or(0)
    }

    /// Number of active subscribers currently attached to `monitor_idx`.
    pub fn subscriber_count(&self, monitor_idx: u32) -> usize {
        let Ok(state) = self.inner.state.lock() else {
            return 0;
        };
        let Some(entry) = state.monitors.get(&monitor_idx) else {
            return 0;
        };
        entry.slot.subscribers.lock().map(|v| v.len()).unwrap_or(0)
    }

    /// Wait for any exiting capture workers to finish releasing resources without creating a
    /// visibility gap for concurrent subscribers.
    pub fn drain_stopped_workers(&self) {
        let signals: Vec<Arc<WorkerExitSignal>> = {
            let Ok(mut state) = self.inner.state.lock() else {
                return;
            };
            state.exiting.retain(|_, sig| !sig.is_done());
            state.exiting.values().cloned().collect()
        };
        for sig in signals {
            sig.wait();
        }
        if let Ok(mut state) = self.inner.state.lock() {
            state.exiting.retain(|_, sig| !sig.is_done());
        }
    }
}

fn update_subscription_inner(
    inner: &Arc<HubInner>,
    sub: &mut VideoSubscription,
    new_config: SubscriptionConfig,
) -> Result<(), String> {
    if sub.sub_id == 0 {
        let (sub_id, rx, awaiting_idr, idr_epoch, dropped_frames, backend_state, output_rect) =
            attach_subscriber(inner, None, new_config)?;
        sub.sub_id = sub_id;
        sub.monitor_idx = new_config.monitor_idx;
        sub.rx = rx;
        sub.awaiting_idr = awaiting_idr;
        sub.idr_epoch = idr_epoch;
        sub.dropped_frames = dropped_frames;
        sub.backend_state = backend_state;
        sub.output_rect = output_rect;
        return Ok(());
    }

    if sub.monitor_idx == new_config.monitor_idx {
        if let Ok(state) = inner.state.lock()
            && let Some(entry) = state.monitors.get(&sub.monitor_idx)
        {
            let mut changed = false;
            if let Ok(mut subs) = entry.slot.subscribers.lock()
                && let Some(item) = subs.iter_mut().find(|s| s.id == sub.sub_id)
            {
                if item.config != new_config {
                    item.config = new_config;
                    changed = true;
                }
            }
            if changed {
                entry.slot.profile_dirty.store(true, Ordering::Release);
                entry.slot.force_kf.store(true, Ordering::Release);
            }
        }
        return Ok(());
    }

    // Cross-monitor switch: detach from old monitor first, then attach to new monitor.
    let old_id = sub.sub_id;
    detach_subscriber(inner, old_id);
    match attach_subscriber(inner, Some(old_id), new_config) {
        Ok((_, rx, awaiting_idr, idr_epoch, dropped_frames, backend_state, output_rect)) => {
            sub.monitor_idx = new_config.monitor_idx;
            sub.rx = rx;
            sub.awaiting_idr = awaiting_idr;
            sub.idr_epoch = idr_epoch;
            sub.dropped_frames = dropped_frames;
            sub.backend_state = backend_state;
            sub.output_rect = output_rect;
            Ok(())
        }
        Err(e) => {
            // Detached cleanly; clear sub_id so Drop will not attempt a redundant detach.
            sub.sub_id = 0;
            Err(e)
        }
    }
}

fn attach_subscriber(
    inner: &Arc<HubInner>,
    reuse_id: Option<u64>,
    config: SubscriptionConfig,
) -> Result<
    (
        u64,
        mpsc::Receiver<(u64, HubVideoFrame)>,
        Arc<AtomicBool>,
        Arc<AtomicU64>,
        Arc<AtomicU64>,
        Arc<AtomicU8>,
        Arc<Mutex<VirtualScreen>>,
    ),
    String,
> {
    let mon_idx = config.monitor_idx;

    // Resolve monitor rectangle OUTSIDE the global hub state lock so slow DXGI driver enumeration
    // never blocks unrelated monitors or unsubscribes.
    let need_enum = inner
        .state
        .lock()
        .map(|s| !s.monitors.contains_key(&mon_idx))
        .unwrap_or(true);
    let initial_rect = if need_enum {
        resolve_monitor_rect(mon_idx).unwrap_or(VirtualScreen {
            left: 0,
            top: 0,
            width: 0,
            height: 0,
        })
    } else {
        VirtualScreen {
            left: 0,
            top: 0,
            width: 0,
            height: 0,
        }
    };

    let (tx, rx) = mpsc::sync_channel::<(u64, HubVideoFrame)>(6);
    let awaiting_idr = Arc::new(AtomicBool::new(true));
    let idr_epoch = Arc::new(AtomicU64::new(1));
    let dropped_frames = Arc::new(AtomicU64::new(0));

    let mut state = inner.state.lock().expect("desktop_hub state lock poisoned");
    state.exiting.retain(|_, sig| !sig.is_done());

    let sub_id = reuse_id.unwrap_or_else(|| {
        let id = state.next_sub_id;
        state.next_sub_id = state.next_sub_id.saturating_add(1).max(1);
        id
    });

    let (slot, spawn_ctx) = if let Some(entry) = state.monitors.get(&mon_idx) {
        (Arc::clone(&entry.slot), None)
    } else {
        let slot = Arc::new(MonitorSlot::new(mon_idx, initial_rect));
        // Clone (do NOT remove) previous exit barrier so drain/failure never loses handoff ordering.
        let prev_exit = state.exiting.get(&mon_idx).cloned();
        let my_exit = WorkerExitSignal::new();
        (slot, Some((prev_exit, my_exit)))
    };

    if let Ok(mut subs) = slot.subscribers.lock() {
        subs.push(SubscriberEntry {
            id: sub_id,
            config,
            tx,
            awaiting_idr: Arc::clone(&awaiting_idr),
            idr_epoch: Arc::clone(&idr_epoch),
            dropped_frames: Arc::clone(&dropped_frames),
        });
    }
    slot.profile_dirty.store(true, Ordering::Release);
    slot.force_kf.store(true, Ordering::Release);

    if let Some((prev_exit, my_exit)) = spawn_ctx {
        if let Err(e) = (inner.worker_starter)(
            Arc::clone(&slot),
            Arc::clone(&inner.sys_cap_cfg),
            prev_exit,
            Arc::clone(&my_exit),
        ) {
            // Roll back subscriber completely without disturbing existing `exiting` barriers.
            if let Ok(mut subs) = slot.subscribers.lock() {
                subs.retain(|s| s.id != sub_id);
            }
            slot.stop.store(true, Ordering::Release);
            return Err(e);
        }
        state.monitors.insert(
            mon_idx,
            MonitorEntry {
                slot: Arc::clone(&slot),
                exit_signal: my_exit,
            },
        );
    }

    state.sub_to_mon.insert(sub_id, mon_idx);
    let backend_state = Arc::clone(&slot.backend_state);
    let output_rect = Arc::clone(&slot.output_rect);

    Ok((
        sub_id,
        rx,
        awaiting_idr,
        idr_epoch,
        dropped_frames,
        backend_state,
        output_rect,
    ))
}

fn detach_subscriber(inner: &Arc<HubInner>, sub_id: u64) {
    if sub_id == 0 {
        return;
    }
    let mut state = match inner.state.lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    let Some(mon_idx) = state.sub_to_mon.remove(&sub_id) else {
        return;
    };
    let remove_monitor = if let Some(entry) = state.monitors.get(&mon_idx) {
        let empty = if let Ok(mut subs) = entry.slot.subscribers.lock() {
            subs.retain(|s| s.id != sub_id);
            subs.is_empty()
        } else {
            false
        };
        if empty {
            entry.slot.stop.store(true, Ordering::Release);
            true
        } else {
            entry.slot.profile_dirty.store(true, Ordering::Release);
            entry.slot.force_kf.store(true, Ordering::Release);
            false
        }
    } else {
        false
    };

    if remove_monitor && let Some(entry) = state.monitors.remove(&mon_idx) {
        // Record shared exit barrier so both concurrent re-subscribers and drain_stopped_workers
        // wait on the exact same signal without blocking Drop.
        state.exiting.insert(mon_idx, entry.exit_signal);
    }
    state.exiting.retain(|_, sig| !sig.is_done());
}

/// RAII subscription handle to `DesktopCaptureHub`. Dropping automatically unsubscribes and
/// tears down the monitor capture worker once 0 subscribers remain.
pub struct VideoSubscription {
    inner: Arc<HubInner>,
    sub_id: u64,
    monitor_idx: u32,
    rx: mpsc::Receiver<(u64, HubVideoFrame)>,
    awaiting_idr: Arc<AtomicBool>,
    idr_epoch: Arc<AtomicU64>,
    dropped_frames: Arc<AtomicU64>,
    backend_state: Arc<AtomicU8>,
    output_rect: Arc<Mutex<VirtualScreen>>,
}

impl VideoSubscription {
    pub fn recv_timeout(&self, timeout: Duration) -> Result<HubVideoFrame, mpsc::RecvTimeoutError> {
        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            let (epoch, frame) = self.rx.recv_timeout(rem)?;
            if epoch == self.idr_epoch.load(Ordering::Acquire) {
                return Ok(frame);
            }
            if Instant::now() >= deadline {
                return Err(mpsc::RecvTimeoutError::Timeout);
            }
        }
    }

    pub fn try_recv(&self) -> Result<HubVideoFrame, mpsc::TryRecvError> {
        loop {
            let (epoch, frame) = self.rx.try_recv()?;
            if epoch == self.idr_epoch.load(Ordering::Acquire) {
                return Ok(frame);
            }
        }
    }

    /// Update this subscription's config directly on its owning hub.
    pub fn update(&mut self, new_config: SubscriptionConfig) -> Result<(), String> {
        let inner = Arc::clone(&self.inner);
        update_subscription_inner(&inner, self, new_config)
    }

    pub fn monitor_idx(&self) -> u32 {
        self.monitor_idx
    }

    pub fn backend_state(&self) -> CaptureBackendState {
        CaptureBackendState::from_u8(self.backend_state.load(Ordering::Acquire))
    }

    pub fn output_rect(&self) -> VirtualScreen {
        self.output_rect
            .lock()
            .map(|g| *g)
            .unwrap_or(VirtualScreen {
                left: 0,
                top: 0,
                width: 0,
                height: 0,
            })
    }

    pub fn is_awaiting_idr(&self) -> bool {
        self.awaiting_idr.load(Ordering::Acquire)
    }

    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames.load(Ordering::Relaxed)
    }

    /// Force an IDR keyframe on the subscribed monitor.
    pub fn request_keyframe(&self) {
        if let Ok(state) = self.inner.state.lock()
            && let Some(entry) = state.monitors.get(&self.monitor_idx)
        {
            entry.slot.force_kf.store(true, Ordering::Release);
        }
    }

    /// Mark this subscriber as awaiting a fresh IDR (e.g. after downstream socket overflow),
    /// advance its `idr_epoch` so already-queued stale deltas are skipped on dequeue, and
    /// request a keyframe from the shared producer.
    pub fn mark_awaiting_idr(&self) {
        self.idr_epoch.fetch_add(1, Ordering::AcqRel);
        self.awaiting_idr.store(true, Ordering::Release);
        self.request_keyframe();
    }
}

impl Drop for VideoSubscription {
    fn drop(&mut self) {
        detach_subscriber(&self.inner, self.sub_id);
    }
}

// ======================= Shared Desktop Audio Hub (WASAPI Loopback) =======================

/// Audio wire format requested by a `DesktopAudioHub` subscriber.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioFormat {
    /// Native 48 kHz 16-bit Stereo PCM (5 ms = 960 bytes per chunk; for Reverse Control laptop).
    Pcm48kStereo,
    /// Downsampled 24 kHz 16-bit Mono PCM (20 ms = 480 samples = 960 bytes; for Mobile WebAudio).
    Pcm24kMono,
}

/// Zero-copy shared desktop audio chunk distributed to subscribers.
#[derive(Debug, Clone)]
pub struct HubAudioChunk {
    pub seq: u32,
    pub sample_rate: u32,
    pub channels: u8,
    pub data: Arc<Vec<u8>>,
}

/// Downsample 48 kHz 16-bit stereo PCM (4 bytes/frame) -> 24 kHz 16-bit mono PCM (2 bytes/sample),
/// cutting mobile cellular audio bandwidth by 4x while keeping speech crisp.
pub fn downsample_48k_stereo_to_24k_mono(pcm: &[u8], out: &mut Vec<u8>) {
    for chunk in pcm.chunks_exact(8) {
        let l0 = i16::from_le_bytes([chunk[0], chunk[1]]) as i32;
        let r0 = i16::from_le_bytes([chunk[2], chunk[3]]) as i32;
        let l1 = i16::from_le_bytes([chunk[4], chunk[5]]) as i32;
        let r1 = i16::from_le_bytes([chunk[6], chunk[7]]) as i32;
        let avg = ((l0 + r0 + l1 + r1) >> 2).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        out.extend_from_slice(&avg.to_le_bytes());
    }
}

/// Streaming variant preserving `< 8`-byte stereo remainder across variable-length WASAPI buffers.
fn downsample_48k_stereo_to_24k_mono_streaming(
    pcm: &[u8],
    stereo_rem: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    if stereo_rem.is_empty() {
        let full = (pcm.len() / 8) * 8;
        downsample_48k_stereo_to_24k_mono(&pcm[..full], out);
        if full < pcm.len() {
            stereo_rem.extend_from_slice(&pcm[full..]);
        }
        return;
    }
    let need = 8usize.saturating_sub(stereo_rem.len());
    if pcm.len() < need {
        stereo_rem.extend_from_slice(pcm);
        return;
    }
    let mut joined = [0u8; 8];
    let head_len = stereo_rem.len();
    joined[..head_len].copy_from_slice(stereo_rem);
    joined[head_len..].copy_from_slice(&pcm[..need]);
    stereo_rem.clear();
    downsample_48k_stereo_to_24k_mono(&joined, out);
    let rest = &pcm[need..];
    let full = (rest.len() / 8) * 8;
    downsample_48k_stereo_to_24k_mono(&rest[..full], out);
    if full < rest.len() {
        stereo_rem.extend_from_slice(&rest[full..]);
    }
}

struct AudioSubEntry {
    id: u64,
    format: AudioFormat,
    tx: mpsc::SyncSender<HubAudioChunk>,
}

struct AudioWorkerCtl {
    worker_gen: u64,
    subscribers: Arc<Mutex<Vec<AudioSubEntry>>>,
    enabled: Arc<AtomicBool>,
    alive: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    exit_signal: Arc<WorkerExitSignal>,
}

struct AudioHubState {
    next_id: u64,
    next_gen: u64,
    worker: Option<AudioWorkerCtl>,
    exiting: Option<Arc<WorkerExitSignal>>,
}

type AudioWorkerStarter = Arc<
    dyn Fn(
            u64,
            Arc<Mutex<Vec<AudioSubEntry>>>,
            Arc<AtomicBool>,
            Arc<AtomicBool>,
            Arc<AtomicBool>,
            Option<Arc<WorkerExitSignal>>,
            Arc<WorkerExitSignal>,
        ) -> Result<(), String>
        + Send
        + Sync,
>;

struct AudioHubInner {
    state: Mutex<AudioHubState>,
    capturing: Arc<AtomicBool>,
    active_gen: Arc<AtomicU64>,
    starter: AudioWorkerStarter,
}

fn fanout_pcm48k_chunk(
    subscribers: &Mutex<Vec<AudioSubEntry>>,
    seq: u32,
    pcm_48k_stereo: &[u8],
    stereo_rem: &mut Vec<u8>,
    mono_accum: &mut Vec<u8>,
    mono_seq: &mut u32,
) {
    let Ok(subs) = subscribers.lock() else {
        return;
    };
    if subs.is_empty() {
        stereo_rem.clear();
        mono_accum.clear();
        return;
    }
    let has_stereo = subs.iter().any(|s| s.format == AudioFormat::Pcm48kStereo);
    let has_mono = subs.iter().any(|s| s.format == AudioFormat::Pcm24kMono);

    if has_stereo {
        let shared = Arc::new(pcm_48k_stereo.to_vec());
        for sub in subs.iter() {
            if sub.format == AudioFormat::Pcm48kStereo {
                let _ = sub.tx.try_send(HubAudioChunk {
                    seq,
                    sample_rate: 48_000,
                    channels: 2,
                    data: Arc::clone(&shared),
                });
            }
        }
    }

    if has_mono {
        downsample_48k_stereo_to_24k_mono_streaming(pcm_48k_stereo, stereo_rem, mono_accum);
        // Ship strictly 20 ms chunks (480 mono samples = 960 bytes) and preserve any tail remainder.
        while mono_accum.len() >= 960 {
            let chunk: Vec<u8> = mono_accum.drain(..960).collect();
            let shared = Arc::new(chunk);
            *mono_seq = mono_seq.wrapping_add(1);
            let mseq = *mono_seq;
            for sub in subs.iter() {
                if sub.format == AudioFormat::Pcm24kMono {
                    let _ = sub.tx.try_send(HubAudioChunk {
                        seq: mseq,
                        sample_rate: 24_000,
                        channels: 1,
                        data: Arc::clone(&shared),
                    });
                }
            }
        }
    } else {
        if !stereo_rem.is_empty() {
            stereo_rem.clear();
        }
        if !mono_accum.is_empty() {
            mono_accum.clear();
        }
    }
}

fn default_audio_worker_starter(
    capturing: Arc<AtomicBool>,
    active_gen: Arc<AtomicU64>,
) -> AudioWorkerStarter {
    Arc::new(
        move |worker_gen: u64,
              subscribers: Arc<Mutex<Vec<AudioSubEntry>>>,
              enabled: Arc<AtomicBool>,
              alive: Arc<AtomicBool>,
              shutdown: Arc<AtomicBool>,
              prev_exit: Option<Arc<WorkerExitSignal>>,
              my_exit: Arc<WorkerExitSignal>| {
            let cap_flag = Arc::clone(&capturing);
            let gen_flag = Arc::clone(&active_gen);
            thread::Builder::new()
                .name("desk-audio-hub".into())
                .spawn(move || {
                    let _exit_guard = ExitSignalGuard(my_exit);
                    if let Some(prev) = prev_exit {
                        prev.wait();
                    }
                    if !alive.load(Ordering::Acquire) || shutdown.load(Ordering::Acquire) {
                        return;
                    }
                    gen_flag.store(worker_gen, Ordering::Release);
                    let mute_local = Arc::new(AtomicBool::new(false));
                    let mut stereo_rem = Vec::with_capacity(8);
                    let mut mono_accum = Vec::with_capacity(2048);
                    let mut mono_seq = 0u32;
                    let cap_on_cb = Arc::clone(&cap_flag);
                    let gen_on_cb = Arc::clone(&gen_flag);
                    audio::run_loopback_capture_loop(
                        enabled,
                        mute_local,
                        alive,
                        shutdown,
                        move |seq, pcm| {
                            if gen_on_cb.load(Ordering::Acquire) == worker_gen {
                                cap_on_cb.store(true, Ordering::Release);
                            }
                            fanout_pcm48k_chunk(
                                &subscribers,
                                seq,
                                pcm,
                                &mut stereo_rem,
                                &mut mono_accum,
                                &mut mono_seq,
                            );
                        },
                        |_log| {},
                    );
                    if gen_flag.load(Ordering::Acquire) == worker_gen {
                        cap_flag.store(false, Ordering::Release);
                    }
                })
                .map(|_| ())
                .map_err(|e| format!("failed to spawn desktop audio worker: {e}"))
        },
    )
}

/// Process-wide singleton desktop WASAPI loopback audio sharing hub.
pub struct DesktopAudioHub {
    inner: Arc<AudioHubInner>,
}

static GLOBAL_AUDIO_HUB: OnceLock<DesktopAudioHub> = OnceLock::new();

/// Access the process-wide `DesktopAudioHub` singleton.
pub fn audio_hub() -> &'static DesktopAudioHub {
    GLOBAL_AUDIO_HUB.get_or_init(DesktopAudioHub::new_isolated)
}

impl DesktopAudioHub {
    pub fn global() -> &'static Self {
        audio_hub()
    }

    pub fn new_isolated() -> Self {
        let capturing = Arc::new(AtomicBool::new(false));
        let active_gen = Arc::new(AtomicU64::new(0));
        let starter = default_audio_worker_starter(Arc::clone(&capturing), Arc::clone(&active_gen));
        Self::with_starter(capturing, active_gen, starter)
    }

    fn with_starter(
        capturing: Arc<AtomicBool>,
        active_gen: Arc<AtomicU64>,
        starter: AudioWorkerStarter,
    ) -> Self {
        Self {
            inner: Arc::new(AudioHubInner {
                state: Mutex::new(AudioHubState {
                    next_id: 1,
                    next_gen: 1,
                    worker: None,
                    exiting: None,
                }),
                capturing,
                active_gen,
                starter,
            }),
        }
    }

    /// Fallible version of `subscribe_audio`: returns `Err` and rolls back cleanly if spawning
    /// the audio capture worker fails.
    pub fn try_subscribe_audio(&self, format: AudioFormat) -> Result<AudioSubscription, String> {
        let (tx, rx) = mpsc::sync_channel::<HubAudioChunk>(24);
        let mut state = self
            .inner
            .state
            .lock()
            .expect("desktop_audio_hub state lock poisoned");
        if state.exiting.as_ref().is_some_and(|s| s.is_done()) {
            state.exiting = None;
        }
        let id = state.next_id;
        state.next_id = state.next_id.saturating_add(1).max(1);

        if let Some(ref ctl) = state.worker {
            if let Ok(mut subs) = ctl.subscribers.lock() {
                subs.push(AudioSubEntry { id, format, tx });
            }
            return Ok(AudioSubscription {
                inner: Arc::clone(&self.inner),
                id,
                worker_gen: ctl.worker_gen,
                subscribers: Arc::clone(&ctl.subscribers),
                format,
                rx,
            });
        }

        // Per-generation isolated subscriber list prevents a draining previous worker from ever
        // delivering stale pre-unsubscribe PCM into newly attached subscribers.
        let worker_gen = state.next_gen;
        state.next_gen = state.next_gen.saturating_add(1).max(1);
        let worker_subs = Arc::new(Mutex::new(vec![AudioSubEntry { id, format, tx }]));
        let enabled = Arc::new(AtomicBool::new(true));
        let alive = Arc::new(AtomicBool::new(true));
        let shutdown = Arc::new(AtomicBool::new(false));
        let prev_exit = state.exiting.clone();
        let my_exit = WorkerExitSignal::new();

        (self.inner.starter)(
            worker_gen,
            Arc::clone(&worker_subs),
            Arc::clone(&enabled),
            Arc::clone(&alive),
            Arc::clone(&shutdown),
            prev_exit,
            Arc::clone(&my_exit),
        )?;

        state.worker = Some(AudioWorkerCtl {
            worker_gen,
            subscribers: Arc::clone(&worker_subs),
            enabled,
            alive,
            shutdown,
            exit_signal: my_exit,
        });

        Ok(AudioSubscription {
            inner: Arc::clone(&self.inner),
            id,
            worker_gen,
            subscribers: worker_subs,
            format,
            rx,
        })
    }

    /// Subscribe to shared desktop loopback audio in either 48 kHz Stereo or 24 kHz Mono PCM.
    /// Starts WASAPI capture on demand (0 -> 1) and stops automatically when the last handle drops.
    pub fn subscribe_audio(&self, format: AudioFormat) -> AudioSubscription {
        match self.try_subscribe_audio(format) {
            Ok(sub) => sub,
            Err(_) => {
                let (_tx, rx) = mpsc::sync_channel::<HubAudioChunk>(1);
                AudioSubscription {
                    inner: Arc::clone(&self.inner),
                    id: 0,
                    worker_gen: 0,
                    subscribers: Arc::new(Mutex::new(Vec::new())),
                    format,
                    rx,
                }
            }
        }
    }

    pub fn subscriber_count(&self) -> usize {
        let Ok(state) = self.inner.state.lock() else {
            return 0;
        };
        let Some(ref ctl) = state.worker else {
            return 0;
        };
        ctl.subscribers.lock().map(|v| v.len()).unwrap_or(0)
    }

    pub fn is_capturing(&self) -> bool {
        self.inner.capturing.load(Ordering::Acquire)
    }

    pub fn drain_stopped_worker(&self) {
        let sig = self
            .inner
            .state
            .lock()
            .ok()
            .and_then(|s| s.exiting.clone());
        if let Some(s) = sig {
            s.wait();
        }
        if let Ok(mut state) = self.inner.state.lock()
            && state.exiting.as_ref().is_some_and(|s| s.is_done())
        {
            state.exiting = None;
        }
    }
}

/// RAII subscription handle to `DesktopAudioHub`. Dropping automatically unsubscribes and
/// stops WASAPI capture once 0 subscribers remain.
pub struct AudioSubscription {
    inner: Arc<AudioHubInner>,
    id: u64,
    worker_gen: u64,
    subscribers: Arc<Mutex<Vec<AudioSubEntry>>>,
    format: AudioFormat,
    rx: mpsc::Receiver<HubAudioChunk>,
}

impl AudioSubscription {
    pub fn recv_timeout(&self, timeout: Duration) -> Result<HubAudioChunk, mpsc::RecvTimeoutError> {
        self.rx.recv_timeout(timeout)
    }

    pub fn try_recv(&self) -> Result<HubAudioChunk, mpsc::TryRecvError> {
        self.rx.try_recv()
    }

    pub fn format(&self) -> AudioFormat {
        self.format
    }
}

impl Drop for AudioSubscription {
    fn drop(&mut self) {
        if self.id == 0 {
            return;
        }
        let Ok(mut state) = self.inner.state.lock() else {
            return;
        };
        let empty = if let Ok(mut subs) = self.subscribers.lock() {
            subs.retain(|s| s.id != self.id);
            subs.is_empty()
        } else {
            false
        };
        if empty
            && state
                .worker
                .as_ref()
                .is_some_and(|w| w.worker_gen == self.worker_gen)
            && let Some(ctl) = state.worker.take()
        {
            ctl.enabled.store(false, Ordering::Release);
            ctl.alive.store(false, Ordering::Release);
            ctl.shutdown.store(true, Ordering::Release);
            state.exiting = Some(ctl.exit_signal);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn test_effective_profile_negotiation() {
        assert_eq!(compute_effective_profile(&[]), None);

        // Single LAN reverse subscriber gets full LAN quality + 4:4:4 sharp patches
        let lan_4k = SubscriptionConfig::reverse_lan(0, SCREEN_QUALITY_ORIGINAL, 120);
        assert_eq!(
            compute_effective_profile(&[lan_4k]),
            Some(EffectiveProfile {
                quality: SCREEN_QUALITY_ORIGINAL,
                max_fps: 120,
                allow_sharp_patches: true,
                allow_cpu_fallback: true,
            })
        );

        // Single Mobile subscriber is WAN-clamped (<=60fps, no sharp patches, no CPU tiles)
        let mob_1080 = SubscriptionConfig::mobile(0, SCREEN_QUALITY_WAN_1080P, 60);
        assert_eq!(
            compute_effective_profile(&[mob_1080]),
            Some(EffectiveProfile {
                quality: SCREEN_QUALITY_WAN_1080P,
                max_fps: 60,
                allow_sharp_patches: false,
                allow_cpu_fallback: false,
            })
        );

        // Mixed LAN 4K + Mobile 1440p sharing one monitor -> caps to WAN_1440P @ 60fps, disables sharp
        let mob_1440 = SubscriptionConfig::mobile(0, SCREEN_QUALITY_WAN_1440P, 60);
        assert_eq!(
            compute_effective_profile(&[lan_4k, mob_1440]),
            Some(EffectiveProfile {
                quality: SCREEN_QUALITY_WAN_1440P,
                max_fps: 60,
                allow_sharp_patches: false,
                allow_cpu_fallback: true,
            })
        );

        // Mixed Mobile 720p + LAN 4K -> conservative WAN_720P @ 30fps
        let mob_720 = SubscriptionConfig::mobile(0, SCREEN_QUALITY_WAN_720P, 30);
        assert_eq!(
            compute_effective_profile(&[lan_4k, mob_720]),
            Some(EffectiveProfile {
                quality: SCREEN_QUALITY_WAN_720P,
                max_fps: 30,
                allow_sharp_patches: false,
                allow_cpu_fallback: true,
            })
        );

        // Two LAN subscribers pick min LAN tier & min fps while preserving sharp patches
        let lan_2k = SubscriptionConfig::reverse_lan(0, SCREEN_QUALITY_2K, 60);
        assert_eq!(
            compute_effective_profile(&[lan_4k, lan_2k]),
            Some(EffectiveProfile {
                quality: SCREEN_QUALITY_2K,
                max_fps: 60,
                allow_sharp_patches: true,
                allow_cpu_fallback: true,
            })
        );
    }

    #[test]
    fn test_capture_hub_shared_producer_zero_copy_and_autostop() {
        let producer_starts = Arc::new(AtomicUsize::new(0));
        let producer_stops = Arc::new(AtomicUsize::new(0));
        let starts_c = Arc::clone(&producer_starts);
        let stops_c = Arc::clone(&producer_stops);

        let hub = DesktopCaptureHub::with_worker_starter(Arc::new(
            move |slot, _cfg, prev, my_exit| {
                let s = Arc::clone(&starts_c);
                let e = Arc::clone(&stops_c);
                thread::Builder::new()
                    .spawn(move || {
                        let _guard = ExitSignalGuard(my_exit);
                        if let Some(p) = prev {
                            p.wait();
                        }
                        s.fetch_add(1, Ordering::SeqCst);
                        slot.set_backend_state(CaptureBackendState::GpuH264);
                        let mut sent = 0u32;
                        while !slot.stop.load(Ordering::Acquire) {
                            let kf = slot.force_kf.swap(false, Ordering::AcqRel) || sent == 0;
                            let seq = slot.next_seq();
                            slot.dispatch_frame(HubVideoFrame {
                                monitor_idx: slot.monitor_idx,
                                width: 1920,
                                height: 1080,
                                keyframe: kf,
                                kind: VideoPayloadKind::H264,
                                seq,
                                output_rect: VirtualScreen {
                                    left: 0,
                                    top: 0,
                                    width: 1920,
                                    height: 1080,
                                },
                                data: Arc::new(vec![
                                    0,
                                    0,
                                    0,
                                    1,
                                    if kf { 0x65 } else { 0x41 },
                                    sent as u8,
                                ]),
                            });
                            sent = sent.wrapping_add(1);
                            thread::sleep(Duration::from_millis(8));
                        }
                        slot.set_backend_state(CaptureBackendState::Idle);
                        e.fetch_add(1, Ordering::SeqCst);
                    })
                    .map(|_| ())
                    .map_err(|err| err.to_string())
            },
        ));

        let sub1 = hub.subscribe_video(SubscriptionConfig::mobile(0, SCREEN_QUALITY_WAN_1080P, 60));
        let sub2 = hub.subscribe_video(SubscriptionConfig::reverse_lan(0, SCREEN_QUALITY_ORIGINAL, 120));
        assert_eq!(hub.active_monitor_count(), 1);
        assert_eq!(hub.subscriber_count(0), 2);

        // Both subscribers share a single producer and receive zero-copy Arc pointers
        let mut seen1: HashMap<u32, Arc<Vec<u8>>> = HashMap::new();
        let mut seen2: HashMap<u32, Arc<Vec<u8>>> = HashMap::new();
        let mut got_shared = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !got_shared {
            if let Ok(f1) = sub1.recv_timeout(Duration::from_millis(40)) {
                if let Some(d2) = seen2.get(&f1.seq) {
                    assert!(Arc::ptr_eq(&f1.data, d2), "fan-out must be zero-copy Arc");
                    got_shared = true;
                    break;
                }
                seen1.insert(f1.seq, f1.data);
            }
            if let Ok(f2) = sub2.recv_timeout(Duration::from_millis(40)) {
                if let Some(d1) = seen1.get(&f2.seq) {
                    assert!(Arc::ptr_eq(d1, &f2.data), "fan-out must be zero-copy Arc");
                    got_shared = true;
                    break;
                }
                seen2.insert(f2.seq, f2.data);
            }
        }
        assert!(got_shared, "expected both subscribers to receive matching Arc frame");
        assert_eq!(producer_starts.load(Ordering::SeqCst), 1);

        // Drop first subscriber: producer stays alive
        drop(sub1);
        assert_eq!(hub.active_monitor_count(), 1);
        assert_eq!(hub.subscriber_count(0), 1);
        assert_eq!(producer_stops.load(Ordering::SeqCst), 0);

        // Drop last subscriber: auto-stops producer and releases monitor slot
        drop(sub2);
        assert_eq!(hub.active_monitor_count(), 0);
        assert_eq!(hub.subscriber_count(0), 0);
        hub.drain_stopped_workers();
        assert_eq!(producer_stops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_capture_hub_profile_rebuild_resets_awaiting_idr_and_filters_orphan_pframes() {
        let rebuilds = Arc::new(AtomicUsize::new(0));
        let rebuilds_c = Arc::clone(&rebuilds);

        let hub = DesktopCaptureHub::with_worker_starter(Arc::new(
            move |slot, _cfg, prev, my_exit| {
                let rb = Arc::clone(&rebuilds_c);
                thread::Builder::new()
                    .spawn(move || {
                        let _guard = ExitSignalGuard(my_exit);
                        if let Some(p) = prev {
                            p.wait();
                        }
                        let mut cur_prof: Option<EffectiveProfile> = None;
                        let mut post_rebuild_step = 0u32;
                        while !slot.stop.load(Ordering::Acquire) {
                            if cur_prof.is_none() || slot.profile_dirty.swap(false, Ordering::AcqRel)
                            {
                                let Some(next) = slot.current_effective_profile() else {
                                    break;
                                };
                                if cur_prof != Some(next) {
                                    cur_prof = Some(next);
                                    rb.fetch_add(1, Ordering::SeqCst);
                                    slot.reset_all_awaiting_idr();
                                    post_rebuild_step = 0;
                                }
                            }
                            // Emit 2 orphan P-frames before an IDR to verify awaiting_idr gating!
                            let is_kf = post_rebuild_step >= 2;
                            let q_tag = cur_prof.map(|p| p.quality).unwrap_or(0);
                            let seq = slot.next_seq();
                            slot.dispatch_frame(HubVideoFrame {
                                monitor_idx: slot.monitor_idx,
                                width: 1280,
                                height: 720,
                                keyframe: is_kf,
                                kind: VideoPayloadKind::H264,
                                seq,
                                output_rect: VirtualScreen {
                                    left: 0,
                                    top: 0,
                                    width: 1280,
                                    height: 720,
                                },
                                data: Arc::new(vec![q_tag, u8::from(is_kf), post_rebuild_step as u8]),
                            });
                            post_rebuild_step = post_rebuild_step.saturating_add(1);
                            thread::sleep(Duration::from_millis(6));
                        }
                    })
                    .map(|_| ())
                    .map_err(|err| err.to_string())
            },
        ));

        let mut sub_lan =
            hub.subscribe_video(SubscriptionConfig::reverse_lan(0, SCREEN_QUALITY_ORIGINAL, 120));
        let first = sub_lan
            .recv_timeout(Duration::from_secs(1))
            .expect("first IDR");
        assert!(first.keyframe, "first frame delivered after subscribe must be IDR");
        assert_eq!(first.data[0], SCREEN_QUALITY_ORIGINAL);

        // Live-switch quality on the same monitor -> must rebuild and gate orphan P-frames until IDR
        hub.update_subscription_quality_or_monitor(
            &mut sub_lan,
            SubscriptionConfig::reverse_lan(0, SCREEN_QUALITY_1K, 60),
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut saw_new_idr = false;
        while Instant::now() < deadline {
            if let Ok(f) = sub_lan.recv_timeout(Duration::from_millis(100)) {
                if f.data[0] == SCREEN_QUALITY_1K {
                    assert!(
                        f.keyframe,
                        "first frame after profile rebuild must be IDR (orphan P-frames must be gated)"
                    );
                    saw_new_idr = true;
                    break;
                }
            }
        }
        assert!(saw_new_idr, "expected IDR frame for rebuilt 1K profile");
        assert!(rebuilds.load(Ordering::SeqCst) >= 2);
        drop(sub_lan);
        hub.drain_stopped_workers();
    }

    #[test]
    fn test_capture_hub_monitor_switch_and_cpu_tile_fallback_skips_mobile() {
        let hub = DesktopCaptureHub::with_worker_starter(Arc::new(
            move |slot, _cfg, prev, my_exit| {
                thread::Builder::new()
                    .spawn(move || {
                        let _guard = ExitSignalGuard(my_exit);
                        if let Some(p) = prev {
                            p.wait();
                        }
                        // Monitor 1 simulates NVENC busy -> CPU Tile fallback
                        if slot.monitor_idx == 1 {
                            slot.set_backend_state(CaptureBackendState::CpuTileFallback);
                        } else {
                            slot.set_backend_state(CaptureBackendState::GpuH264);
                        }
                        while !slot.stop.load(Ordering::Acquire) {
                            let kind = if slot.monitor_idx == 1 {
                                VideoPayloadKind::CpuTiles
                            } else {
                                VideoPayloadKind::H264
                            };
                            let seq = slot.next_seq();
                            slot.dispatch_frame(HubVideoFrame {
                                monitor_idx: slot.monitor_idx,
                                width: 1920,
                                height: 1080,
                                keyframe: true,
                                kind,
                                seq,
                                output_rect: VirtualScreen {
                                    left: 0,
                                    top: 0,
                                    width: 1920,
                                    height: 1080,
                                },
                                data: Arc::new(vec![slot.monitor_idx as u8]),
                            });
                            thread::sleep(Duration::from_millis(8));
                        }
                    })
                    .map(|_| ())
                    .map_err(|err| err.to_string())
            },
        ));

        let mut sub_rev =
            hub.subscribe_video(SubscriptionConfig::reverse_lan(0, SCREEN_QUALITY_ORIGINAL, 60));
        let f0 = sub_rev.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(f0.monitor_idx, 0);
        assert_eq!(f0.kind, VideoPayloadKind::H264);

        // Switch sub_rev from monitor 0 -> monitor 1: monitor 0 must auto-stop
        hub.update_subscription_quality_or_monitor(
            &mut sub_rev,
            SubscriptionConfig::reverse_lan(1, SCREEN_QUALITY_ORIGINAL, 60),
        );
        assert_eq!(sub_rev.monitor_idx(), 1);
        assert_eq!(hub.subscriber_count(0), 0);
        assert_eq!(hub.subscriber_count(1), 1);

        let f1 = sub_rev.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(f1.monitor_idx, 1);
        assert_eq!(f1.kind, VideoPayloadKind::CpuTiles);
        assert_eq!(sub_rev.backend_state(), CaptureBackendState::CpuTileFallback);

        // Mobile subscriber on monitor 1 must NOT receive CpuTiles payload and observes fallback state
        let sub_mob = hub.subscribe_video(SubscriptionConfig::mobile(1, SCREEN_QUALITY_WAN_1080P, 60));
        assert!(
            sub_mob.recv_timeout(Duration::from_millis(50)).is_err(),
            "Mobile subscriber must not receive incompatible CpuTiles frames"
        );
        assert_eq!(sub_mob.backend_state(), CaptureBackendState::CpuTileFallback);

        drop(sub_mob);
        drop(sub_rev);
        assert_eq!(hub.active_monitor_count(), 0);
        hub.drain_stopped_workers();
    }

    #[test]
    fn test_audio_hub_shared_24k_mono_and_48k_stereo_autostop() {
        // Verify exact downsample math: 2 stereo frames (8B) -> 1 mono sample (2B)
        let mut stereo_in = Vec::new();
        for _ in 0..240 {
            // 5ms of 48kHz stereo: L=1000, R=3000 -> mono avg = 2000
            stereo_in.extend_from_slice(&1000i16.to_le_bytes());
            stereo_in.extend_from_slice(&3000i16.to_le_bytes());
        }
        let mut mono_out = Vec::new();
        downsample_48k_stereo_to_24k_mono(&stereo_in, &mut mono_out);
        assert_eq!(mono_out.len(), 240); // 120 mono samples * 2 bytes
        for pair in mono_out.chunks_exact(2) {
            assert_eq!(i16::from_le_bytes([pair[0], pair[1]]), 2000);
        }

        let capturing = Arc::new(AtomicBool::new(false));
        let active_gen = Arc::new(AtomicU64::new(0));
        let cap_c = Arc::clone(&capturing);
        let gen_c = Arc::clone(&active_gen);
        let starts = Arc::new(AtomicUsize::new(0));
        let starts_c = Arc::clone(&starts);

        let hub = DesktopAudioHub::with_starter(
            Arc::clone(&capturing),
            Arc::clone(&active_gen),
            Arc::new(
                move |worker_gen, subs, _en, alive, shutdown, prev, my_exit| {
                    let cap = Arc::clone(&cap_c);
                    let gf = Arc::clone(&gen_c);
                    let st = Arc::clone(&starts_c);
                    let chunk = stereo_in.clone();
                    thread::Builder::new()
                        .spawn(move || {
                            let _guard = ExitSignalGuard(my_exit);
                            if let Some(p) = prev {
                                p.wait();
                            }
                            if !alive.load(Ordering::Acquire) || shutdown.load(Ordering::Acquire) {
                                return;
                            }
                            gf.store(worker_gen, Ordering::Release);
                            st.fetch_add(1, Ordering::SeqCst);
                            cap.store(true, Ordering::Release);
                            let mut seq = 1u32;
                            let mut stereo_rem = Vec::with_capacity(8);
                            let mut mono_accum = Vec::with_capacity(2048);
                            let mut mono_seq = 0u32;
                            while alive.load(Ordering::Acquire) && !shutdown.load(Ordering::Acquire)
                            {
                                fanout_pcm48k_chunk(
                                    &subs,
                                    seq,
                                    &chunk,
                                    &mut stereo_rem,
                                    &mut mono_accum,
                                    &mut mono_seq,
                                );
                                seq = seq.wrapping_add(1);
                                thread::sleep(Duration::from_millis(4));
                            }
                            if gf.load(Ordering::Acquire) == worker_gen {
                                cap.store(false, Ordering::Release);
                            }
                        })
                        .map(|_| ())
                        .map_err(|err| err.to_string())
                },
            ),
        );

        let s_stereo = hub.subscribe_audio(AudioFormat::Pcm48kStereo);
        let s_mono1 = hub.subscribe_audio(AudioFormat::Pcm24kMono);
        let s_mono2 = hub.subscribe_audio(AudioFormat::Pcm24kMono);
        assert_eq!(hub.subscriber_count(), 3);

        let c_st = s_stereo.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(c_st.sample_rate, 48_000);
        assert_eq!(c_st.channels, 2);
        assert_eq!(c_st.data.len(), 960);

        let mut seen_m1: HashMap<u32, Arc<Vec<u8>>> = HashMap::new();
        let mut seen_m2: HashMap<u32, Arc<Vec<u8>>> = HashMap::new();
        let mut shared_mono_verified = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !shared_mono_verified {
            if let Ok(c_m1) = s_mono1.recv_timeout(Duration::from_millis(40)) {
                assert_eq!(c_m1.sample_rate, 24_000);
                assert_eq!(c_m1.channels, 1);
                assert_eq!(c_m1.data.len(), 960);
                if let Some(d2) = seen_m2.get(&c_m1.seq) {
                    assert!(Arc::ptr_eq(&c_m1.data, d2), "24k mono fan-out must share Arc");
                    shared_mono_verified = true;
                    break;
                }
                seen_m1.insert(c_m1.seq, c_m1.data);
            }
            if let Ok(c_m2) = s_mono2.recv_timeout(Duration::from_millis(40)) {
                assert_eq!(c_m2.sample_rate, 24_000);
                assert_eq!(c_m2.channels, 1);
                assert_eq!(c_m2.data.len(), 960);
                if let Some(d1) = seen_m1.get(&c_m2.seq) {
                    assert!(Arc::ptr_eq(d1, &c_m2.data), "24k mono fan-out must share Arc");
                    shared_mono_verified = true;
                    break;
                }
                seen_m2.insert(c_m2.seq, c_m2.data);
            }
        }
        assert!(shared_mono_verified, "expected both 24k mono subscribers to share Arc chunk");

        drop(s_stereo);
        drop(s_mono1);
        assert_eq!(hub.subscriber_count(), 1);
        assert!(hub.is_capturing());

        drop(s_mono2);
        assert_eq!(hub.subscriber_count(), 0);
        hub.drain_stopped_worker();
        assert!(!hub.is_capturing());
    }

    #[test]
    fn test_cross_hub_update_rejected_and_starter_failure_rolls_back() {
        // 1. Starter returning Err must leave 0 monitors / 0 subscribers (no zombie slot)
        let fail_hub =
            DesktopCaptureHub::with_worker_starter(Arc::new(|_slot, _cfg, _prev, _exit| {
                Err("simulated spawn failure".into())
            }));
        assert!(
            fail_hub
                .try_subscribe_video(SubscriptionConfig::mobile(0, SCREEN_QUALITY_WAN_1080P, 60))
                .is_err()
        );
        assert_eq!(fail_hub.active_monitor_count(), 0);
        assert_eq!(fail_hub.subscriber_count(0), 0);

        // 2. Cross-hub update MUST be rejected via Arc::ptr_eq without corrupting either hub
        let make_ok_hub = || {
            DesktopCaptureHub::with_worker_starter(Arc::new(|slot, _cfg, prev, my_exit| {
                thread::Builder::new()
                    .spawn(move || {
                        let _guard = ExitSignalGuard(my_exit);
                        if let Some(p) = prev {
                            p.wait();
                        }
                        while !slot.stop.load(Ordering::Acquire) {
                            thread::sleep(Duration::from_millis(5));
                        }
                    })
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }))
        };
        let hub_a = make_ok_hub();
        let hub_b = make_ok_hub();
        let mut sub_a =
            hub_a.subscribe_video(SubscriptionConfig::mobile(0, SCREEN_QUALITY_WAN_1080P, 60));
        let sub_b =
            hub_b.subscribe_video(SubscriptionConfig::mobile(0, SCREEN_QUALITY_WAN_1080P, 60));
        assert!(
            hub_b
                .try_update_subscription_quality_or_monitor(
                    &mut sub_a,
                    SubscriptionConfig::mobile(1, SCREEN_QUALITY_WAN_720P, 30),
                )
                .is_err()
        );
        assert_eq!(sub_a.monitor_idx(), 0);
        assert_eq!(hub_a.subscriber_count(0), 1);
        assert_eq!(hub_b.subscriber_count(0), 1);
        assert_eq!(hub_b.subscriber_count(1), 0);
        drop(sub_a);
        drop(sub_b);
        hub_a.drain_stopped_workers();
        hub_b.drain_stopped_workers();
    }

    #[test]
    fn test_lossless_tiles_suppressed_while_awaiting_idr_and_stale_epoch_dropped() {
        let slot = Arc::new(MonitorSlot::new(
            0,
            VirtualScreen {
                left: 0,
                top: 0,
                width: 1920,
                height: 1080,
            },
        ));
        let (tx, rx) = mpsc::sync_channel::<(u64, HubVideoFrame)>(6);
        let awaiting_idr = Arc::new(AtomicBool::new(true));
        let idr_epoch = Arc::new(AtomicU64::new(1));
        let dropped_frames = Arc::new(AtomicU64::new(0));
        slot.subscribers.lock().unwrap().push(SubscriberEntry {
            id: 1,
            config: SubscriptionConfig::reverse_lan(0, SCREEN_QUALITY_ORIGINAL, 60),
            tx,
            awaiting_idr: Arc::clone(&awaiting_idr),
            idr_epoch: Arc::clone(&idr_epoch),
            dropped_frames: Arc::clone(&dropped_frames),
        });

        let make_frame = |kind: VideoPayloadKind, keyframe: bool, seq: u32| HubVideoFrame {
            monitor_idx: 0,
            width: 1920,
            height: 1080,
            keyframe,
            kind,
            seq,
            output_rect: VirtualScreen {
                left: 0,
                top: 0,
                width: 1920,
                height: 1080,
            },
            data: Arc::new(vec![seq as u8]),
        };

        // While awaiting IDR, both P-frames and LosslessTiles must be suppressed
        slot.dispatch_frame(make_frame(VideoPayloadKind::H264, false, 1));
        slot.dispatch_frame(make_frame(VideoPayloadKind::LosslessTiles, false, 2));
        assert!(rx.try_recv().is_err());

        // Delivering IDR clears awaiting_idr; subsequent LosslessTiles is then allowed
        slot.dispatch_frame(make_frame(VideoPayloadKind::H264, true, 3));
        slot.dispatch_frame(make_frame(VideoPayloadKind::LosslessTiles, false, 4));
        assert!(!awaiting_idr.load(Ordering::Acquire));

        // Bumping idr_epoch (as mark_awaiting_idr does) invalidates already-queued frames
        let old_epoch = idr_epoch.fetch_add(1, Ordering::AcqRel);
        awaiting_idr.store(true, Ordering::Release);
        let (e1, f1) = rx.try_recv().unwrap();
        let (e2, f2) = rx.try_recv().unwrap();
        assert_eq!(e1, old_epoch);
        assert_eq!(f1.seq, 3);
        assert_eq!(e2, old_epoch);
        assert_eq!(f2.seq, 4);
        assert_ne!(e1, idr_epoch.load(Ordering::Acquire));
    }

    #[test]
    fn test_streaming_downsample_remainder_and_strict_960b_chunks() {
        // Feed non-8B-aligned variable-sized stereo blocks whose total yields > 2 full 960B mono chunks
        // 48kHz stereo -> 24kHz mono is 4:1 bytes: 960B mono = 3840B stereo.
        // Feed 3840 * 2 + 400 = 8080 bytes split into awkward odd sizes (13, 1003, 2829, 4235).
        let mut all_stereo = Vec::with_capacity(8080);
        for _ in 0..(8080 / 4) {
            all_stereo.extend_from_slice(&400i16.to_le_bytes());
            all_stereo.extend_from_slice(&800i16.to_le_bytes());
        }
        let (tx, rx) = mpsc::sync_channel::<HubAudioChunk>(8);
        let subs = Mutex::new(vec![AudioSubEntry {
            id: 1,
            format: AudioFormat::Pcm24kMono,
            tx,
        }]);
        let mut stereo_rem = Vec::new();
        let mut mono_accum = Vec::new();
        let mut mono_seq = 0u32;

        let cuts = [13usize, 1016, 3845, 8080];
        let mut prev = 0usize;
        for (i, &end) in cuts.iter().enumerate() {
            fanout_pcm48k_chunk(
                &subs,
                i as u32 + 1,
                &all_stereo[prev..end],
                &mut stereo_rem,
                &mut mono_accum,
                &mut mono_seq,
            );
            prev = end;
        }
        let mut chunks = Vec::new();
        while let Ok(c) = rx.try_recv() {
            assert_eq!(c.data.len(), 960, "every emitted mono chunk must be strictly 960 bytes");
            for pair in c.data.chunks_exact(2) {
                assert_eq!(i16::from_le_bytes([pair[0], pair[1]]), 600);
            }
            chunks.push(c);
        }
        assert_eq!(chunks.len(), 2);
        assert_eq!(mono_accum.len(), 100); // 400 stereo bytes / 4 = 100 mono bytes preserved
        assert!(stereo_rem.is_empty());
    }
}
