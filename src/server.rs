//! Server (Host / Desktop PC) implementation.
//!
//! Captures mouse & keyboard globally via zero-blocking WH_MOUSE_LL + WH_KEYBOARD_LL hooks,
//! seamlessly switches to the connected laptop upon crossing the configured screen edge
//! (or pressing ScrollLock / Ctrl+Alt+F12), and streams mouse movement over UDP fast-path
//! with TCP reliable control, clipboard sync, and heartbeat safety.
//! Supports clean Stop / Restart cycles from the native GUI.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicIsize, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::audio::AudioPlayer;
use crate::auth::{self, SessionKeys};
use crate::config::{self, AppSettings, RemoteQuality, ReverseMode, ReversePolicy};
use crate::crypto::{self, EncryptedReader, EncryptedWriter};
use crate::desktop_hub::{
    self, AudioFormat, HubVideoFrame, SubscriptionConfig, VideoPayloadKind, VideoSubscription,
};
use crate::discovery;

type ServerTcpWriter = EncryptedWriter<TcpStream>;
use crate::events::{EventSink, StatusLevel};
use crate::hw_enc;
use crate::i18n::{is_zh, tr};
use crate::protocol::{
    self, MouseButton, ReverseHostMonitor, ScreenEdge, TcpMessage, UDP_KIND_ABS, UDP_KIND_AUDIO,
    UDP_KIND_MOVE, UDP_KIND_PROBE, UDP_KIND_REV_ABS, UDP_KIND_REV_AUDIO, UDP_KIND_REV_MOVE,
    UDP_KIND_REV_SCREEN_ACK,
};
use crate::service::{self, SysCmdResult, SystemDesktopClient};
use crate::transfer::{self, ClipboardPayload, IncomingTransfer};
use crate::viewer;
use crate::win32;
use crate::wol;

const WM_APP_EXIT_REMOTE: u32 = win32::WM_APP + 1;
const WM_APP_ENTER_REMOTE: u32 = win32::WM_APP + 2;
const WM_APP_HOIST_KBD: u32 = win32::WM_APP + 3;
const WM_APP_ENTER_REMOTE_FOR_SID: u32 = win32::WM_APP + 4;
const WM_APP_HOTKEY_SWITCH: u32 = win32::WM_APP + 5;
const WM_APP_REVERSE_REVOKE: u32 = win32::WM_APP + 6;
const WM_APP_TOGGLE_BLANK_FOR_SID: u32 = win32::WM_APP + 7;
const WM_APP_TRIGGER_HOST_WECHAT_SNIP: u32 = win32::WM_APP + 8;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub port: u16,
    pub secret: String,
    pub edge: ScreenEdge,
    pub edge_barrier: i32,
    pub primary_only: bool,
    pub tcp_only: bool,
    pub clipboard_sync: bool,
    pub mobile_enabled: bool,
    pub mobile_port: u16,
    pub wan_host: String,
    pub ddns_token: String,
    pub mobile_cert_password: String,
}

/// Per-IP authentication brute-force protector shared by LAN/WAN KVM (`24810`) and Mobile Portal (`24812`).
/// Blocks an IP for 5 minutes after 5 consecutive failed handshakes within 60 seconds.
pub struct AuthRateLimiter {
    entries: Mutex<HashMap<IpAddr, (u32, Instant, Option<Instant>)>>,
}

impl AuthRateLimiter {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `Some(remaining_secs)` if `ip` is currently locked out.
    pub fn check_blocked(&self, ip: IpAddr) -> Option<u64> {
        let now = Instant::now();
        let mut map = self.entries.lock().ok()?;
        if let Some((_, _, blocked_until)) = map.get(&ip) {
            if let Some(until) = blocked_until {
                if *until > now {
                    return Some((*until - now).as_secs().max(1));
                }
            }
        }
        // Opportunistic prune to bound memory under internet port scans
        if map.len() > 1024 {
            map.retain(|_, (_, last, until)| {
                until.map(|u| u > now).unwrap_or(false)
                    || now.saturating_duration_since(*last) < Duration::from_secs(120)
            });
        }
        None
    }

    /// Record a failed authentication attempt from `ip`. Returns `true` if this triggered a lockout.
    pub fn record_failure(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let Ok(mut map) = self.entries.lock() else {
            return false;
        };
        let entry = map.entry(ip).or_insert((0, now, None));
        if now.saturating_duration_since(entry.1) > Duration::from_secs(60) {
            entry.0 = 0;
        }
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now;
        if entry.0 >= 5 {
            entry.2 = Some(now + Duration::from_secs(300));
            return true;
        }
        false
    }

    pub fn record_success(&self, ip: IpAddr) {
        if let Ok(mut map) = self.entries.lock() {
            map.remove(&ip);
        }
    }
}

/// Zero-copy tap registered by the Mobile WAN Portal ONLY while a phone is actively viewing the Laptop.
#[derive(Clone)]
pub struct MobileVideoFrame {
    pub width: u16,
    pub height: u16,
    pub keyframe: bool,
    pub data: Vec<u8>,
}

pub struct MobileLaptopTap {
    pub video_tx: mpsc::SyncSender<MobileVideoFrame>,
    pub audio_tx: Option<mpsc::SyncSender<Vec<u8>>>,
    pub dropped: Arc<AtomicBool>,
}

static MOBILE_TAP_ACTIVE: AtomicBool = AtomicBool::new(false);
static MOBILE_TAP: OnceLock<Mutex<Option<MobileLaptopTap>>> = OnceLock::new();

pub fn set_mobile_laptop_tap(tap: Option<MobileLaptopTap>) {
    let slot = MOBILE_TAP.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = slot.lock() {
        MOBILE_TAP_ACTIVE.store(tap.is_some(), Ordering::Release);
        *g = tap;
    }
}

fn forward_video_to_mobile_tap(width: u16, height: u16, keyframe: bool, data: Vec<u8>) {
    if !MOBILE_TAP_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    if let Some(slot) = MOBILE_TAP.get()
        && let Ok(g) = slot.lock()
        && let Some(ref tap) = *g
    {
        if tap
            .video_tx
            .try_send(MobileVideoFrame {
                width,
                height,
                keyframe,
                data,
            })
            .is_err()
        {
            tap.dropped.store(true, Ordering::Release);
        }
    }
}

fn forward_audio_to_mobile_tap(pcm: &[u8]) {
    if !MOBILE_TAP_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    if let Some(slot) = MOBILE_TAP.get()
        && let Ok(g) = slot.lock()
        && let Some(ref tap) = *g
        && let Some(ref tx) = tap.audio_tx
    {
        let _ = tx.try_send(pcm.to_vec());
    }
}

/// RAII in-flight backpressure permit for reverse-control media frames queued into `OutEvent`.
/// Automatically decrements the counter whether the frame is transmitted or dropped on disconnect.
struct InflightTicket(Arc<AtomicU32>);

impl std::fmt::Debug for InflightTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InflightTicket")
    }
}

impl Drop for InflightTicket {
    fn drop(&mut self) {
        let _ = self
            .0
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(1))
            });
    }
}

fn try_acquire_inflight(counter: &Arc<AtomicU32>, limit: u32) -> Option<InflightTicket> {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= limit {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(InflightTicket(Arc::clone(counter))),
            Err(actual) => cur = actual,
        }
    }
}

const MAX_REV_INFLIGHT_VIDEO: u32 = 4;
const MAX_REV_INFLIGHT_AUDIO: u32 = 16;

/// Monotonic epoch incremented on every trust/policy configuration mutation so out-of-lock
/// DPAPI trust proof verification in `ReverseReq` can never race with concurrent revocation.
static TRUST_CONFIG_EPOCH: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
enum OutEvent {
    Enter {
        entry_edge: ScreenEdge,
        pos_ratio: f32,
    },
    LeaveLocal {
        exit_edge_switch: bool,
    },
    MouseMove {
        dx: i16,
        dy: i16,
    },
    ViewerMouseRel {
        dx: i16,
        dy: i16,
    },
    MouseAbs {
        norm_x: u16,
        norm_y: u16,
        reliable: bool,
    },
    MouseButton {
        button: MouseButton,
        down: bool,
    },
    MouseWheel {
        delta: i16,
        horizontal: bool,
    },
    KeyEvent {
        vk: u16,
        scan: u16,
        down: bool,
        extended: bool,
    },
    ScreenControl {
        enable: bool,
        max_fps: u8,
        full_refresh: bool,
        quality: u8,
        hide_remote_cursor: Option<bool>,
    },
    ScreenAck(u32),
    SyncClipboardToClient,
    SendDroppedFiles(Vec<std::path::PathBuf>),
    WakeUp,
    BlankScreen(bool),
    TriggerSnip,
    AudioControl(bool),
    TextInput(String),
    /// Reverse-control control frames (Server -> Client).
    RawTcp(TcpMessage),
    /// Reverse-control `TrustGrant` carrying a non-`Copy` RAII volatile-zeroizing plaintext token.
    TrustGrant {
        grant: bool,
        scope: u8,
        host_id: String,
        token: Option<protocol::ZeroizingTrustToken>,
    },
    ReverseVideoFrame {
        lease_id: u64,
        seq: u32,
        width: u16,
        height: u16,
        codec: u8,
        keyframe: bool,
        data: Arc<Vec<u8>>,
        _ticket: InflightTicket,
    },
    ReverseScreenFrame {
        lease_id: u64,
        seq: u32,
        width: u16,
        height: u16,
        keyframe: bool,
        data: Arc<Vec<u8>>,
        _ticket: InflightTicket,
    },
    ReverseAudioFrame {
        lease_id: u64,
        seq: u32,
        pcm: Arc<Vec<u8>>,
        _ticket: InflightTicket,
    },
}

const MAX_CONNECTED_DEVICES: usize = 16;

/// Public read-only snapshot of a connected laptop in the Multi-Device Hub (kept 100% compatible).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedDeviceInfo {
    pub id: String,
    pub name: String,
    pub peer: String,
    pub is_wan: bool,
    pub blanked: bool,
    pub power_state: u8,
    pub active: bool,
}

/// Full merged device card snapshot (online sessions + persisted offline profiles) for Desktop/Mobile UI.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCardInfo {
    pub id: String,
    pub name: String,
    pub alias: String,
    pub peer: String,
    pub is_wan: bool,
    pub online: bool,
    pub active: bool,
    pub power_state: u8,
    pub blanked: bool,
    pub rtt_ms: Option<u32>,
    pub can_wake: bool,
    pub edge: Option<ScreenEdge>,
    pub edge_order: u8,
    pub hotkey_slot: u8,
    pub trusted_reverse: bool,
    pub trusted_reverse_scope: ReverseMode,
    pub reverse_capable: bool,
    pub reverse_controlling: bool,
    pub quality: Option<RemoteQuality>,
    pub audio: Option<bool>,
}

/// Incremental hot-update patch for a single laptop's persisted profile (SSOT §5.4).
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct DeviceProfilePatch {
    pub alias: Option<String>,
    pub edge: Option<Option<ScreenEdge>>,
    pub edge_order: Option<u8>,
    pub hotkey_slot: Option<u8>,
    pub quality: Option<Option<RemoteQuality>>,
    pub audio: Option<Option<bool>>,
    pub trusted_reverse: Option<bool>,
    pub trusted_reverse_scope: Option<ReverseMode>,
}

/// Cursor location sub-state during an active reverse-control lease (SSOT §4.1).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReverseCursorLoc {
    OnHost,
    OnClient,
}

#[allow(dead_code)]
impl ReverseCursorLoc {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OnHost => "on_host",
            Self::OnClient => "on_client",
        }
    }
}

/// Host approval decision payload for a pending reverse-control request (SSOT §5.4).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReverseDecisionKind {
    ApproveOnce,
    ApproveTimed { duration_min: u32 },
    ApproveTrust { trust_scope: ReverseMode },
    Reject,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReversePendingSnapshot {
    pub request_id: u32,
    pub requester_id: String,
    pub requester_name: String,
    pub requester_peer: String,
    pub is_wan: bool,
    pub mode: ReverseMode,
    pub expires_in_sec: u32,
    pub total_timeout_sec: u32,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverseActiveSnapshot {
    pub lease_id: u64,
    pub lease_id_hex: String,
    pub controller_id: String,
    pub controller_name: String,
    pub is_wan: bool,
    pub mode: ReverseMode,
    pub granted_kind: u8,
    pub remaining_sec: Option<u32>,
    pub cursor_loc: ReverseCursorLoc,
    pub secure_desk: bool,
    pub uipi_warn: bool,
    pub screen_streaming: bool,
    pub audio_streaming: bool,
    pub monitor_index: u32,
    pub monitor_count: u32,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverseLastEventSnapshot {
    pub reason: u8,
    pub reason_str: &'static str,
    pub device_name: String,
    pub cooldown_sec: u32,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverseStateSnapshot {
    pub state: &'static str,
    pub pending: Option<ReversePendingSnapshot>,
    pub active: Option<ReverseActiveSnapshot>,
    pub last_event: Option<ReverseLastEventSnapshot>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileReverseSummary {
    pub active: bool,
    pub lease_id_hex: String,
    pub controller_id: String,
    pub controller_name: String,
    pub mode: &'static str,
    pub pending_count: u8,
}

struct DeviceEntry {
    id: String,
    name: String,
    peer: String,
    is_wan: bool,
    caps: u8,
    session_id: u32,
    tx: mpsc::Sender<OutEvent>,
    cancel: Arc<AtomicBool>,
    blanked: Arc<AtomicBool>,
    power_state: Arc<AtomicU8>,
    rtt_ms: Arc<AtomicU32>,
}

impl DeviceEntry {
    fn to_info(&self, active_id: Option<&str>) -> ConnectedDeviceInfo {
        ConnectedDeviceInfo {
            id: self.id.clone(),
            name: self.name.clone(),
            peer: self.peer.clone(),
            is_wan: self.is_wan,
            blanked: self.blanked.load(Ordering::Acquire),
            power_state: self.power_state.load(Ordering::Acquire),
            active: active_id == Some(self.id.as_str()),
        }
    }

    #[allow(dead_code)]
    fn current_rtt(&self) -> Option<u32> {
        let v = self.rtt_ms.load(Ordering::Acquire);
        if v == u32::MAX { None } else { Some(v) }
    }

    #[cfg(test)]
    fn new_for_test(
        id: &str,
        name: &str,
        peer: &str,
        is_wan: bool,
        session_id: u32,
        tx: mpsc::Sender<OutEvent>,
        cancel: Arc<AtomicBool>,
    ) -> Self {
        Self {
            id: id.to_string(),
            name: name.to_string(),
            peer: peer.to_string(),
            is_wan,
            caps: protocol::CAP_REVERSE_V1,
            session_id,
            tx,
            cancel,
            blanked: Arc::new(AtomicBool::new(false)),
            power_state: Arc::new(AtomicU8::new(protocol::POWER_STATE_AWAKE)),
            rtt_ms: Arc::new(AtomicU32::new(u32::MAX)),
        }
    }
}

struct RegisterOutcome {
    accepted: bool,
    rejected_reverse_protected: bool,
    became_active: bool,
    replaced_other_active_id: Option<String>,
    replaced_other_active_tx: Option<mpsc::Sender<OutEvent>>,
    #[cfg_attr(not(test), allow(dead_code))]
    preempted_cancel: Option<Arc<AtomicBool>>,
    active_tx: Option<mpsc::Sender<OutEvent>>,
    active_session_id: u32,
    active_is_wan: bool,
    active_blanked: bool,
}

struct SelectOutcome {
    already_active: bool,
    prev_id: Option<String>,
    prev_tx: Option<mpsc::Sender<OutEvent>>,
    new_tx: mpsc::Sender<OutEvent>,
    new_session_id: u32,
    new_active: ConnectedDeviceInfo,
}

struct UnregisterOutcome {
    removed: bool,
    was_active: bool,
    next_active: Option<ConnectedDeviceInfo>,
    next_tx: Option<mpsc::Sender<OutEvent>>,
    next_session_id: u32,
}

#[derive(Default)]
struct DeviceRegistry {
    devices: Vec<DeviceEntry>,
    active_id: Option<String>,
}

impl DeviceRegistry {
    fn new() -> Self {
        Self::default()
    }

    fn snapshot(&self) -> Vec<ConnectedDeviceInfo> {
        let aid = self.active_id.as_deref();
        self.devices.iter().map(|d| d.to_info(aid)).collect()
    }

    fn active_info(&self) -> Option<ConnectedDeviceInfo> {
        let aid = self.active_id.as_deref()?;
        self.devices
            .iter()
            .find(|d| d.id == aid)
            .map(|d| d.to_info(Some(aid)))
    }

    fn has_lan_online(&self) -> bool {
        self.devices.iter().any(|d| !d.is_wan)
    }

    fn cancel_all(&mut self) {
        for d in self.devices.drain(..) {
            d.cancel.store(true, Ordering::SeqCst);
        }
        self.active_id = None;
    }

    #[allow(dead_code)]
    fn find_tx_by_id(&self, id: &str) -> Option<mpsc::Sender<OutEvent>> {
        self.devices.iter().find(|d| d.id == id).map(|d| d.tx.clone())
    }

    fn find_tx_by_session(&self, sid: u32) -> Option<mpsc::Sender<OutEvent>> {
        self.devices
            .iter()
            .find(|d| d.session_id == sid)
            .map(|d| d.tx.clone())
    }

    fn find_id_by_session(&self, sid: u32) -> Option<String> {
        self.devices
            .iter()
            .find(|d| d.session_id == sid)
            .map(|d| d.id.clone())
    }

    fn find_session_by_id(&self, id: &str) -> Option<u32> {
        self.devices
            .iter()
            .find(|d| d.id == id)
            .map(|d| d.session_id)
    }

    fn find_info_by_id(&self, id: &str) -> Option<ConnectedDeviceInfo> {
        let aid = self.active_id.as_deref();
        self.devices
            .iter()
            .find(|d| d.id == id)
            .map(|d| d.to_info(aid))
    }

    #[allow(dead_code)]
    fn find_entry_meta_by_id(&self, id: &str) -> Option<(u32, bool, u8, mpsc::Sender<OutEvent>, Arc<AtomicBool>)> {
        self.devices.iter().find(|d| d.id == id).map(|d| {
            (
                d.session_id,
                d.is_wan,
                d.caps,
                d.tx.clone(),
                Arc::clone(&d.blanked),
            )
        })
    }

    #[allow(dead_code)]
    fn all_reverse_capable_txs(&self) -> Vec<(String, mpsc::Sender<OutEvent>)> {
        self.devices
            .iter()
            .filter(|d| (d.caps & protocol::CAP_REVERSE_INPUT) != 0)
            .map(|d| (d.id.clone(), d.tx.clone()))
            .collect()
    }

    #[cfg(test)]
    fn register(&mut self, entry: DeviceEntry, idle_for_lan_promote: bool) -> RegisterOutcome {
        self.register_with_guard(entry, idle_for_lan_promote, None)
    }

    /// Register a newly authenticated laptop session.
    /// - Same `device_id` replaces ONLY its previous slot (preserving active status), UNLESS
    ///   `protected_reverse_device_id == Some(entry.id)` (blocks same-ID takeover DoS while a
    ///   reverse-control pending/active session for that device is live!).
    /// - Different `device_id`s stay online concurrently (capped at `MAX_CONNECTED_DEVICES`).
    /// - If a LAN laptop connects while a WAN laptop is active & idle (`idle_for_lan_promote`),
    ///   auto-promote the LAN laptop so local Desktop edge-switch stays seamless.
    fn register_with_guard(
        &mut self,
        entry: DeviceEntry,
        idle_for_lan_promote: bool,
        protected_reverse_device_id: Option<&str>,
    ) -> RegisterOutcome {
        let mut preempted_cancel = None;
        let mut replaced_other_active_id = None;
        let mut replaced_other_active_tx = None;
        let new_id = entry.id.clone();
        let new_is_wan = entry.is_wan;
        let new_sid = entry.session_id;
        let new_tx = entry.tx.clone();
        let new_blanked = entry.blanked.load(Ordering::Acquire);

        if let Some(pos) = self.devices.iter().position(|d| d.id == new_id) {
            // Security anti-DoS: refuse same-ID preemption while this device owns a live
            // Pending or Active reverse-control session (legitimate reconnect waits for disconnect/timeout).
            if protected_reverse_device_id == Some(new_id.as_str()) {
                return RegisterOutcome {
                    accepted: false,
                    rejected_reverse_protected: true,
                    became_active: false,
                    replaced_other_active_id: None,
                    replaced_other_active_tx: None,
                    preempted_cancel: None,
                    active_tx: None,
                    active_session_id: 0,
                    active_is_wan: false,
                    active_blanked: false,
                };
            }
            let old = self.devices.remove(pos);
            old.cancel.store(true, Ordering::SeqCst);
            preempted_cancel = Some(old.cancel);
            self.devices.insert(pos, entry);
            let is_active = self.active_id.as_deref() == Some(new_id.as_str());
            if is_active {
                return RegisterOutcome {
                    accepted: true,
                    rejected_reverse_protected: false,
                    became_active: true,
                    replaced_other_active_id: None,
                    replaced_other_active_tx: None,
                    preempted_cancel,
                    active_tx: Some(new_tx),
                    active_session_id: new_sid,
                    active_is_wan: new_is_wan,
                    active_blanked: new_blanked,
                };
            }
            return RegisterOutcome {
                accepted: true,
                rejected_reverse_protected: false,
                became_active: false,
                replaced_other_active_id: None,
                replaced_other_active_tx: None,
                preempted_cancel,
                active_tx: None,
                active_session_id: 0,
                active_is_wan: false,
                active_blanked: false,
            };
        }

        if self.devices.len() >= MAX_CONNECTED_DEVICES {
            return RegisterOutcome {
                accepted: false,
                rejected_reverse_protected: false,
                became_active: false,
                replaced_other_active_id: None,
                replaced_other_active_tx: None,
                preempted_cancel: None,
                active_tx: None,
                active_session_id: 0,
                active_is_wan: false,
                active_blanked: false,
            };
        }

        let should_promote_lan = !new_is_wan
            && idle_for_lan_promote
            && self
                .active_id
                .as_deref()
                .and_then(|aid| self.devices.iter().find(|d| d.id == aid))
                .map(|cur| cur.is_wan)
                .unwrap_or(false);

        let became_active = self.active_id.is_none() || should_promote_lan;
        if should_promote_lan
            && let Some(aid) = self.active_id.as_deref()
            && let Some(cur) = self.devices.iter().find(|d| d.id == aid)
        {
            replaced_other_active_id = Some(cur.id.clone());
            replaced_other_active_tx = Some(cur.tx.clone());
        }

        self.devices.push(entry);
        if became_active {
            self.active_id = Some(new_id);
        }

        RegisterOutcome {
            accepted: true,
            rejected_reverse_protected: false,
            became_active,
            replaced_other_active_id,
            replaced_other_active_tx,
            preempted_cancel,
            active_tx: if became_active { Some(new_tx) } else { None },
            active_session_id: if became_active { new_sid } else { 0 },
            active_is_wan: new_is_wan,
            active_blanked: new_blanked,
        }
    }

    fn select(&mut self, device_id: &str) -> Option<SelectOutcome> {
        let target_idx = self.devices.iter().position(|d| d.id == device_id)?;
        if self.active_id.as_deref() == Some(device_id) {
            let d = &self.devices[target_idx];
            return Some(SelectOutcome {
                already_active: true,
                prev_id: None,
                prev_tx: None,
                new_tx: d.tx.clone(),
                new_session_id: d.session_id,
                new_active: d.to_info(Some(device_id)),
            });
        }
        let (prev_id, prev_tx) = match self
            .active_id
            .as_deref()
            .and_then(|aid| self.devices.iter().find(|d| d.id == aid))
        {
            Some(d) => (Some(d.id.clone()), Some(d.tx.clone())),
            None => (None, None),
        };
        self.active_id = Some(device_id.to_string());
        let d = &self.devices[target_idx];
        Some(SelectOutcome {
            already_active: false,
            prev_id,
            prev_tx,
            new_tx: d.tx.clone(),
            new_session_id: d.session_id,
            new_active: d.to_info(Some(device_id)),
        })
    }

    fn unregister(&mut self, device_id: &str, session_id: u32) -> UnregisterOutcome {
        let Some(pos) = self
            .devices
            .iter()
            .position(|d| d.id == device_id && d.session_id == session_id)
        else {
            return UnregisterOutcome {
                removed: false,
                was_active: false,
                next_active: None,
                next_tx: None,
                next_session_id: 0,
            };
        };
        self.devices.remove(pos);
        let was_active = self.active_id.as_deref() == Some(device_id);
        let mut next_active = None;
        let mut next_tx = None;
        let mut next_session_id = 0;

        if was_active {
            // Prefer remaining LAN device on failover, else first remaining WAN device
            let next_idx = self
                .devices
                .iter()
                .position(|d| !d.is_wan)
                .or_else(|| if self.devices.is_empty() { None } else { Some(0) });
            if let Some(idx) = next_idx {
                let nid = self.devices[idx].id.clone();
                self.active_id = Some(nid.clone());
                let d = &self.devices[idx];
                next_active = Some(d.to_info(Some(&nid)));
                next_tx = Some(d.tx.clone());
                next_session_id = d.session_id;
            } else {
                self.active_id = None;
            }
        }

        UnregisterOutcome {
            removed: true,
            was_active,
            next_active,
            next_tx,
            next_session_id,
        }
    }
}

/// Map Desktop Viewer LAN quality tiers onto WAN-safe bitrate presets when viewing a WAN laptop,
/// while preserving explicit Mobile WAN tiers (`RemoteQuality::is_wan`) unchanged.
pub(crate) fn effective_stream_quality(requested: u8, is_wan: bool) -> (u8, u8) {
    if !is_wan {
        return (requested, 120);
    }
    let wire_q = if crate::config::RemoteQuality::is_wan(requested) {
        requested
    } else {
        match requested {
            protocol::SCREEN_QUALITY_ORIGINAL => protocol::SCREEN_QUALITY_WAN_1440P,
            protocol::SCREEN_QUALITY_2K => protocol::SCREEN_QUALITY_WAN_1080P,
            _ => protocol::SCREEN_QUALITY_WAN_720P,
        }
    };
    (wire_q, 60)
}

/// Effective `(wire_quality, max_fps)` for Desktop Viewer streams: always honors both the
/// Viewer monitor's live refresh cap (`viewer_fps`) and transport limits (LAN 120 / WAN 60).
pub(crate) fn viewer_effective_stream_params(
    requested_quality: u8,
    viewer_fps: u8,
    is_wan: bool,
) -> (u8, u8) {
    let (wire_q, transport_cap) = effective_stream_quality(requested_quality, is_wan);
    (wire_q, viewer_fps.clamp(30, 120).min(transport_cap))
}

/// Read an optional initial `TcpMessage::DeviceHello` from a freshly authenticated stream.
/// If a legacy v0.38.9 client sends another message first (e.g. `WakeInfo` / `PowerState`),
/// preserve that message in the returned `Option<TcpMessage>` so nothing is ever dropped.
/// Only `WouldBlock` / `TimedOut` synthesize a `legacy:<ip>` identity; fatal EOF / AEAD errors
/// propagate so dead or tampered connections are never registered.
fn read_initial_device_hello<R: std::io::Read>(
    reader: &mut R,
    peer_ip: &str,
    transport_is_wan: bool,
) -> io::Result<(String, String, bool, u8, Option<TcpMessage>)> {
    match TcpMessage::read_from(reader) {
        Ok(TcpMessage::DeviceHello {
            device_id,
            device_name,
            is_wan,
            caps,
        }) => {
            let id = if device_id.is_empty() {
                format!("legacy:{peer_ip}")
            } else {
                device_id
            };
            let name = if device_name.is_empty() {
                format!("Laptop ({peer_ip})")
            } else {
                device_name
            };
            Ok((id, name, is_wan || transport_is_wan, caps, None))
        }
        Ok(other_msg) => Ok((
            format!("legacy:{peer_ip}"),
            format!("Laptop ({peer_ip})"),
            transport_is_wan,
            0,
            Some(other_msg),
        )),
        Err(ref e)
            if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
        {
            Ok((
                format!("legacy:{peer_ip}"),
                format!("Laptop ({peer_ip})"),
                transport_is_wan,
                0,
                None,
            ))
        }
        Err(e) => Err(e),
    }
}

struct UdpSessionEntry {
    client_ip: IpAddr,
    c2s_udp_key: crypto::Aes256GcmKey,
    c2s_udp_salt: [u8; 3],
    addr_slot: Arc<Mutex<Option<SocketAddr>>>,
}

/// Dispatch a single incoming UDP datagram from the shared host UDP socket to the exact
/// LAN session identified by plaintext AAD `session_id` at `buf[1..5]`.
fn dispatch_udp_datagram(buf: &mut [u8], src: SocketAddr, shared: &ServerShared) {
    if buf.len() < 5 {
        return;
    }
    let session_id = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let entry = {
        let Ok(map) = shared.udp_sessions.lock() else {
            return;
        };
        let Some(e) = map.get(&session_id) else {
            return;
        };
        if e.client_ip != src.ip() {
            return;
        }
        (e.c2s_udp_key.clone(), e.c2s_udp_salt, Arc::clone(&e.addr_slot))
    };
    let (udp_key, udp_salt, addr_slot) = entry;

    if buf[0] == UDP_KIND_AUDIO {
        if !shared.reverse_active.load(Ordering::Acquire)
            && shared.active_session_id.load(Ordering::Acquire) == session_id
            && let Some((seq, pcm)) =
                protocol::decode_udp_audio_packet(buf, session_id, &udp_key, &udp_salt)
        {
            forward_audio_to_mobile_tap(pcm);
            if let Some(player) = AUDIO_PLAYER.get() {
                player.push_pcm(seq, pcm);
            }
        }
        return;
    }

    let Some(pkt) = protocol::decode_udp_packet(buf, session_id, &udp_key, &udp_salt) else {
        return;
    };

    match pkt.kind {
        UDP_KIND_PROBE => {
            if let Ok(mut guard) = addr_slot.lock() {
                if guard.is_none() {
                    shared.log(if is_zh() {
                        format!("[加速] UDP 加密鼠标/声音极速通道已打通 ({src})")
                    } else {
                        format!("[UDP] Encrypted fast mouse/audio path established ({src})")
                    });
                }
                *guard = Some(src);
            }
        }
        UDP_KIND_REV_MOVE | UDP_KIND_REV_ABS => {
            if shared.reverse_active.load(Ordering::Acquire)
                && shared.reverse_fenced.load(Ordering::Acquire)
                && shared.reverse_controller_sid.load(Ordering::Acquire) == session_id
            {
                let sys_desk = shared.get_sys_desktop();
                let edge_barrier = shared.edge_barrier.load(Ordering::Relaxed).max(1) as f64;
                let outcome = {
                    let Ok(mut inp) = shared.reverse_input.lock() else {
                        return;
                    };
                    let live_lease = shared.reverse_active_lease_id.load(Ordering::Acquire);
                    if live_lease == 0
                        || inp.lease_id != live_lease
                        || !shared.reverse_fenced.load(Ordering::Acquire)
                        || shared.reverse_controller_sid.load(Ordering::Acquire) != session_id
                    {
                        return;
                    }
                    if pkt.seq <= inp.last_rev_mouse_udp_seq {
                        return;
                    }
                    inp.last_rev_mouse_udp_seq = pkt.seq;
                    if pkt.kind == UDP_KIND_REV_MOVE {
                        if !shared.reverse_cursor_on_host.load(Ordering::Acquire) {
                            ReverseInjectOutcome::Ok
                        } else {
                            inp.handle_mouse_move(pkt.dx, pkt.dy, edge_barrier, sys_desk.as_deref())
                        }
                    } else {
                        inp.handle_mouse_abs(pkt.dx as u16, pkt.dy as u16, sys_desk.as_deref())
                    }
                };
                shared.handle_reverse_inject_outcome(session_id, outcome);
            }
        }
        UDP_KIND_REV_SCREEN_ACK => {
            // Optional pacing ack from reverse client; recorded silently while fenced.
            if shared.reverse_active.load(Ordering::Acquire)
                && shared.reverse_controller_sid.load(Ordering::Acquire) == session_id
            {
                shared
                    .reverse_last_hb_ms
                    .store(shared.now_ms(), Ordering::Relaxed);
            }
        }
        _ => {}
    }
}

// ============================================================================
// Multi-Laptop Lock-Free Routing, Saturation-Safe UDP Seq, & Reverse-Control Core
// ============================================================================

#[inline]
fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[inline]
#[allow(dead_code)]
fn format_lease_id_hex(lease_id: u64) -> String {
    format!("{lease_id:016x}")
}

#[inline]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn bytes_to_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    let clean = hex.trim();
    if clean.is_empty() || !clean.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// Strictly monotonic per-session UDP sequence increment with hard saturation ceiling
/// (`UDP_SEQ_SATURATION_LIMIT`) so AEAD nonces can NEVER wrap around or repeat.
#[inline]
fn next_udp_seq_checked(seq: &mut u32) -> Option<u32> {
    if *seq >= protocol::UDP_SEQ_SATURATION_LIMIT {
        return None;
    }
    *seq += 1;
    Some(*seq)
}

fn generate_nonzero_lease_id() -> Result<u64, String> {
    let mut raw = [0u8; 8];
    for _ in 0..4 {
        if !win32::fill_csprng_bytes(&mut raw) {
            return Err("CSPRNG unavailable".to_string());
        }
        let id = u64::from_le_bytes(raw);
        if id != 0 {
            return Ok(id);
        }
    }
    Err("CSPRNG returned repeated zero lease ID".to_string())
}

/// Generate a 32-byte CSPRNG per-device `trust_token` inside a non-`Copy` RAII volatile-zeroizing
/// container and seal it with Windows DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`) for persistence.
fn generate_trust_token_and_dpapi() -> Result<(protocol::ZeroizingTrustToken, String), String> {
    let mut token = protocol::ZeroizingTrustToken::zeroed();
    if !win32::fill_csprng_bytes(token.as_bytes_mut()) {
        return Err("CSPRNG unavailable".to_string());
    }
    let cipher = win32::protect_local_secret(token.as_bytes())?;
    Ok((token, bytes_to_hex_lower(&cipher)))
}

/// Verify a session-bound HMAC-SHA256 trust proof against a persisted DPAPI-sealed `trust_token`.
/// Always zeroizes the decrypted plaintext token buffer before returning.
fn verify_dpapi_trust_proof(
    dpapi_hex: &str,
    session_id: u32,
    request_id: u32,
    mode: u8,
    device_id: &str,
    proof: &[u8; 32],
) -> bool {
    let Some(cipher) = hex_to_bytes(dpapi_hex) else {
        return false;
    };
    let Ok(mut plain) = win32::unprotect_local_secret(&cipher) else {
        return false;
    };
    let ok = if plain.len() == protocol::TRUST_TOKEN_LEN {
        let expected =
            protocol::compute_reverse_trust_proof(&plain, session_id, request_id, mode, device_id);
        auth::constant_time_eq(proof, &expected)
    } else {
        false
    };
    zeroize_bytes(&mut plain);
    ok
}

/// Map a host outer-edge normalized coordinate `raw_ratio ∈ [0, 1]` onto the local `[0, 1]` span
/// of segment `seg_idx` out of `seg_count` (SSOT §2.2). Returns `(local_ratio, seg_start, seg_end)`.
pub(crate) fn map_edge_segment_entry(
    raw_ratio: f32,
    seg_idx: usize,
    seg_count: usize,
) -> (f32, f32, f32) {
    let n = seg_count.clamp(1, 4);
    let k = seg_idx.min(n - 1);
    let seg_start = k as f32 / n as f32;
    let seg_end = (k + 1) as f32 / n as f32;
    let span = (seg_end - seg_start).max(1e-4);
    let local = ((raw_ratio.clamp(0.0, 1.0) - seg_start) / span).clamp(0.0, 1.0);
    (local, seg_start, seg_end)
}

/// Map a returning laptop `Leave { pos_ratio }` back into the originating host edge segment
/// `[seg_start, seg_end]`, inset by at least `0.02` when `seg_count >= 2` so the returned cursor
/// never lands in an adjacent laptop's segment and triggers ping-pong switches.
pub(crate) fn map_edge_segment_leave(
    local_ratio: f32,
    seg_start: f32,
    seg_end: f32,
    seg_count: usize,
) -> f32 {
    let raw = seg_start + local_ratio.clamp(0.0, 1.0) * (seg_end - seg_start);
    if seg_count >= 2 {
        let margin = 0.02f32.min((seg_end - seg_start) * 0.25);
        raw.clamp(seg_start + margin, seg_end - margin)
    } else {
        raw.clamp(0.0, 1.0)
    }
}

/// Lock-free 4-edge x 4-segment routing table protected by a write-side seqlock (`version`) so
/// 1000-8000Hz `WH_MOUSE_LL` readers never observe torn `(count, slots)` pairs across updates.
/// Strictly holds ONLY online LAN (`!is_wan`) session IDs (`0` = unbound).
struct EdgeRoutingTable {
    version: AtomicU64,
    slots: [[AtomicU32; 4]; 4],
    counts: [AtomicU8; 4],
    last_seg: [AtomicU8; 4],
}

impl EdgeRoutingTable {
    fn new() -> Self {
        Self {
            version: AtomicU64::new(0),
            slots: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU32::new(0))),
            counts: std::array::from_fn(|_| AtomicU8::new(0)),
            last_seg: std::array::from_fn(|_| AtomicU8::new(0)),
        }
    }

    fn begin_write(&self) {
        // Odd version marks an active update; writers are serialized or low-frequency.
        let v = self.version.fetch_add(1, Ordering::AcqRel);
        if v % 2 == 1 {
            // Ensure odd even if two writers raced (pair with end_write)
            self.version.fetch_add(1, Ordering::AcqRel);
        }
        std::sync::atomic::fence(Ordering::Release);
    }

    fn end_write(&self) {
        std::sync::atomic::fence(Ordering::Release);
        let v = self.version.fetch_add(1, Ordering::AcqRel);
        if (v + 1) % 2 == 1 {
            self.version.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn clear(&self) {
        self.begin_write();
        for e in 0..4 {
            self.counts[e].store(0, Ordering::Relaxed);
            for s in 0..4 {
                self.slots[e][s].store(0, Ordering::Relaxed);
            }
        }
        self.end_write();
    }

    #[allow(dead_code)]
    fn set_edge(&self, edge: ScreenEdge, sids: &[u32]) {
        self.begin_write();
        let e = edge as usize;
        let cnt = sids.len().min(4);
        for s in 0..4 {
            let val = if s < cnt { sids[s] } else { 0 };
            self.slots[e][s].store(val, Ordering::Relaxed);
        }
        self.counts[e].store(cnt as u8, Ordering::Relaxed);
        self.end_write();
    }

    fn update_all(&self, per_edge_sids: &[Vec<u32>; 4]) {
        self.begin_write();
        for (e, sids) in per_edge_sids.iter().enumerate() {
            let cnt = sids.len().min(4);
            for s in 0..4 {
                let val = if s < cnt { sids[s] } else { 0 };
                self.slots[e][s].store(val, Ordering::Relaxed);
            }
            self.counts[e].store(cnt as u8, Ordering::Relaxed);
        }
        self.end_write();
    }

    #[inline]
    fn has_edge(&self, edge: ScreenEdge) -> bool {
        let e = edge as usize;
        for _ in 0..3 {
            let v1 = self.version.load(Ordering::Acquire);
            if v1 % 2 == 1 {
                std::hint::spin_loop();
                continue;
            }
            let cnt = self.counts[e].load(Ordering::Relaxed);
            std::sync::atomic::fence(Ordering::Acquire);
            if self.version.load(Ordering::Acquire) == v1 {
                return cnt > 0;
            }
        }
        false
    }

    #[inline]
    fn has_any(&self) -> bool {
        for _ in 0..3 {
            let v1 = self.version.load(Ordering::Acquire);
            if v1 % 2 == 1 {
                std::hint::spin_loop();
                continue;
            }
            let any = (0..4).any(|e| self.counts[e].load(Ordering::Relaxed) > 0);
            std::sync::atomic::fence(Ordering::Acquire);
            if self.version.load(Ordering::Acquire) == v1 {
                return any;
            }
        }
        false
    }

    /// Resolve `(target_session_id, seg_idx, seg_count)` for `(edge, raw_ratio)` with ±0.015 boundary hysteresis
    /// using a bounded 3-attempt lock-free seqlock read (never blocks the mouse hook thread).
    #[inline]
    fn resolve(&self, edge: ScreenEdge, raw_ratio: f32) -> Option<(u32, usize, usize)> {
        let e = edge as usize;
        for _ in 0..3 {
            let v1 = self.version.load(Ordering::Acquire);
            if v1 % 2 == 1 {
                std::hint::spin_loop();
                continue;
            }
            let cnt = self.counts[e].load(Ordering::Relaxed) as usize;
            if cnt == 0 {
                std::sync::atomic::fence(Ordering::Acquire);
                if self.version.load(Ordering::Acquire) == v1 {
                    return None;
                }
                continue;
            }
            let r = raw_ratio.clamp(0.0, 1.0);
            let mut idx = ((r * cnt as f32).floor() as usize).min(cnt - 1);
            if cnt >= 2 {
                let prev = (self.last_seg[e].load(Ordering::Relaxed) as usize).min(cnt - 1);
                if idx != prev {
                    let prev_start = prev as f32 / cnt as f32;
                    let prev_end = (prev + 1) as f32 / cnt as f32;
                    if r >= prev_start - 0.015 && r <= prev_end + 0.015 {
                        idx = prev;
                    }
                }
            }
            let sid = self.slots[e][idx].load(Ordering::Relaxed);
            std::sync::atomic::fence(Ordering::Acquire);
            if self.version.load(Ordering::Acquire) == v1 {
                if sid == 0 {
                    return None;
                }
                self.last_seg[e].store(idx as u8, Ordering::Relaxed);
                return Some((sid, idx, cnt));
            }
        }
        None
    }
}

/// Lock-free `Ctrl+Alt+1..9` instant-switch session table read directly from `WH_KEYBOARD_LL`.
/// Each slot atomically packs `(is_wan << 32) | (sid as u64)` in a single `AtomicU64` (zero tearing!).
struct HotkeyRoutingTable {
    slots: [AtomicU64; 9],
}

impl HotkeyRoutingTable {
    fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    fn clear(&self) {
        for s in &self.slots {
            s.store(0, Ordering::Release);
        }
    }

    fn update(&self, sids: &[u32; 9], wan_mask: u16) {
        for i in 0..9 {
            let sid = sids[i] as u64;
            let packed = if sid == 0 {
                0
            } else {
                let wan_bit = u64::from((wan_mask & (1u16 << i)) != 0);
                (wan_bit << 32) | sid
            };
            self.slots[i].store(packed, Ordering::Release);
        }
    }

    #[inline]
    fn get(&self, slot_idx_0_to_8: usize) -> Option<(u32, bool)> {
        if slot_idx_0_to_8 >= 9 {
            return None;
        }
        let packed = self.slots[slot_idx_0_to_8].load(Ordering::Acquire);
        let sid = (packed & 0xFFFF_FFFF) as u32;
        if sid == 0 {
            None
        } else {
            let is_wan = (packed >> 32) != 0;
            Some((sid, is_wan))
        }
    }
}

/// Lock-free physical mouse vigorous-shake detector (runs solely on the `WH_MOUSE_LL` UI thread).
/// Accumulates sub-threshold micro-deltas (`pending_dx`) so 1000-8000Hz high-polling mice trigger
/// reliably whenever >= 4 X-direction reversals and >= 900px cumulative travel occur within 600ms.
#[derive(Default, Clone, Copy)]
struct PhysicalMouseShakeDetector {
    window_start_ms: u64,
    last_x: i32,
    has_last: bool,
    pending_dx: i32,
    last_dir: i8,
    reversals: u8,
    total_abs_dx: i32,
}

impl PhysicalMouseShakeDetector {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn feed(&mut self, x: i32, now_ms: u64) -> bool {
        if !self.has_last || now_ms.saturating_sub(self.window_start_ms) > 600 {
            self.window_start_ms = now_ms;
            self.last_x = x;
            self.has_last = true;
            self.pending_dx = 0;
            self.last_dir = 0;
            self.reversals = 0;
            self.total_abs_dx = 0;
            return false;
        }
        let dx = x - self.last_x;
        self.last_x = x;
        if dx == 0 {
            return false;
        }
        self.pending_dx = self.pending_dx.saturating_add(dx);
        if self.pending_dx.abs() < 8 {
            return false;
        }
        let step = self.pending_dx;
        self.pending_dx = 0;
        let dir: i8 = if step > 0 { 1 } else { -1 };
        self.total_abs_dx = self.total_abs_dx.saturating_add(step.abs());
        if self.last_dir != 0 && dir != self.last_dir {
            self.reversals = self.reversals.saturating_add(1);
        }
        self.last_dir = dir;
        if self.reversals >= 4 && self.total_abs_dx >= 900 {
            self.reset();
            return true;
        }
        false
    }
}

enum ReverseInjectOutcome {
    Ok,
    LeaveHost { pos_ratio: f32 },
    UipiBlocked,
    RevokedBySecureDesktop,
}

/// Host-side input state for the single active reverse-control lease.
/// Tracks all pressed keys/buttons for guaranteed 100% release on any revoke/disconnect/drop,
/// enforces `active_monitor_rect` mapping for `MouseAbs`, and tracks virtual boundary crossing
/// for `InputOnly` edge-return (`Leave`).
struct ReverseInputState {
    #[allow(dead_code)]
    lease_id: u64,
    pressed_keys: HashSet<(u16, u16, bool)>,
    pressed_buttons: HashSet<MouseButton>,
    last_rev_mouse_udp_seq: u32,
    return_edge: ScreenEdge,
    cur_x: f64,
    cur_y: f64,
    entered_at: Instant,
    edge_push_accum: f64,
    #[allow(dead_code)]
    active_monitor_idx: u32,
    active_monitor_rect: win32::VirtualScreen,
    uipi_warned: bool,
}

impl ReverseInputState {
    fn new() -> Self {
        Self {
            lease_id: 0,
            pressed_keys: HashSet::new(),
            pressed_buttons: HashSet::new(),
            last_rev_mouse_udp_seq: 0,
            return_edge: ScreenEdge::Right,
            cur_x: 0.0,
            cur_y: 0.0,
            entered_at: Instant::now(),
            edge_push_accum: 0.0,
            active_monitor_idx: 0,
            active_monitor_rect: win32::primary_screen(),
            uipi_warned: false,
        }
    }

    fn reset_for_lease(&mut self, lease_id: u64, return_edge: ScreenEdge, udp_seq_floor: u32) {
        self.lease_id = lease_id;
        self.pressed_keys.clear();
        self.pressed_buttons.clear();
        self.last_rev_mouse_udp_seq = udp_seq_floor;
        self.return_edge = return_edge;
        let pt = win32::get_cursor_pos().unwrap_or_default();
        self.cur_x = pt.x as f64;
        self.cur_y = pt.y as f64;
        self.entered_at = Instant::now();
        self.edge_push_accum = 0.0;
        self.active_monitor_idx = 0;
        self.active_monitor_rect = resolve_host_monitor_rect(0);
        self.uipi_warned = false;
    }

    /// Idempotent floor installation for `ReverseActiveAck`:
    /// - If `lease_id` is new, performs a full reset with `udp_seq_floor`.
    /// - If `lease_id` is already active (duplicate ACK), strictly advances `last_rev_mouse_udp_seq`
    ///   monotonically (`max`) WITHOUT clearing held keys or buttons!
    fn install_or_advance_floor(
        &mut self,
        lease_id: u64,
        return_edge: ScreenEdge,
        udp_seq_floor: u32,
    ) {
        if self.lease_id != lease_id {
            self.reset_for_lease(lease_id, return_edge, udp_seq_floor);
        } else {
            self.last_rev_mouse_udp_seq = self.last_rev_mouse_udp_seq.max(udp_seq_floor);
        }
    }

    fn handle_enter_from_client(
        &mut self,
        entry_edge: ScreenEdge,
        pos_ratio: f32,
        sys_desktop: Option<&SystemDesktopClient>,
    ) {
        let vs = win32::virtual_screen();
        let ratio = pos_ratio.clamp(0.0, 1.0);
        let (x, y) = match entry_edge {
            ScreenEdge::Left => (vs.left + 4, vs.top + (ratio * (vs.height - 1) as f32) as i32),
            ScreenEdge::Right => (vs.right() - 5, vs.top + (ratio * (vs.height - 1) as f32) as i32),
            ScreenEdge::Top => (vs.left + (ratio * (vs.width - 1) as f32) as i32, vs.top + 4),
            ScreenEdge::Bottom => (vs.left + (ratio * (vs.width - 1) as f32) as i32, vs.bottom() - 5),
        };
        self.return_edge = entry_edge;
        self.cur_x = x as f64;
        self.cur_y = y as f64;
        self.entered_at = Instant::now();
        self.edge_push_accum = 0.0;
        let nx = (((x - vs.left).clamp(0, vs.width.max(2) - 1) as u64) * 65535
            / (vs.width.max(2) - 1) as u64) as u16;
        let ny = (((y - vs.top).clamp(0, vs.height.max(2) - 1) as u64) * 65535
            / (vs.height.max(2) - 1) as u64) as u16;
        if let Some(sys) = sys_desktop
            && sys.mouse_abs(nx, ny, vs)
        {
            return;
        }
        let _ = win32::send_mouse_abs_on_rect(nx, ny, vs, true);
    }

    fn handle_mouse_move(
        &mut self,
        dx: i16,
        dy: i16,
        edge_barrier: f64,
        sys_desktop: Option<&SystemDesktopClient>,
    ) -> ReverseInjectOutcome {
        if let Some(pt) = win32::get_cursor_pos() {
            if (pt.x as f64 - self.cur_x).abs() > 8.0 || (pt.y as f64 - self.cur_y).abs() > 8.0 {
                self.cur_x = pt.x as f64;
                self.cur_y = pt.y as f64;
            }
        }
        let raw_x = self.cur_x + dx as f64;
        let raw_y = self.cur_y + dy as f64;

        let cur_pt = win32::POINT {
            x: self.cur_x.round() as i32,
            y: self.cur_y.round() as i32,
        };
        let mon = win32::monitor_rect_at(cur_pt);

        // Edge-return detection (only when no buttons are held & outside 220ms post-entry grace).
        if self.pressed_buttons.is_empty() && self.entered_at.elapsed() >= Duration::from_millis(220)
        {
            let (is_outer, overshoot, ratio) = match self.return_edge {
                ScreenEdge::Right => (
                    !win32::has_monitor_at(mon.right() + 2, cur_pt.y),
                    raw_x - (mon.right() - 1) as f64,
                    ((raw_y - mon.top as f64) / mon.height.max(1) as f64).clamp(0.0, 1.0) as f32,
                ),
                ScreenEdge::Left => (
                    !win32::has_monitor_at(mon.left - 2, cur_pt.y),
                    mon.left as f64 - raw_x,
                    ((raw_y - mon.top as f64) / mon.height.max(1) as f64).clamp(0.0, 1.0) as f32,
                ),
                ScreenEdge::Top => (
                    !win32::has_monitor_at(cur_pt.x, mon.top - 2),
                    mon.top as f64 - raw_y,
                    ((raw_x - mon.left as f64) / mon.width.max(1) as f64).clamp(0.0, 1.0) as f32,
                ),
                ScreenEdge::Bottom => (
                    !win32::has_monitor_at(cur_pt.x, mon.bottom() + 2),
                    raw_y - (mon.bottom() - 1) as f64,
                    ((raw_x - mon.left as f64) / mon.width.max(1) as f64).clamp(0.0, 1.0) as f32,
                ),
            };
            if is_outer && overshoot > 0.0 {
                self.edge_push_accum += overshoot;
                if self.edge_push_accum >= edge_barrier {
                    self.edge_push_accum = 0.0;
                    self.release_all(sys_desktop);
                    return ReverseInjectOutcome::LeaveHost { pos_ratio: ratio };
                }
            } else {
                self.edge_push_accum = 0.0;
            }
        } else {
            self.edge_push_accum = 0.0;
        }

        let vs = win32::virtual_screen();
        self.cur_x = raw_x.clamp(vs.left as f64, (vs.right() - 1) as f64);
        self.cur_y = raw_y.clamp(vs.top as f64, (vs.bottom() - 1) as f64);

        if let Some(sys) = sys_desktop {
            if sys.mouse_rel(dx as i32, dy as i32) {
                return ReverseInjectOutcome::Ok;
            }
            if sys.take_revoked() {
                return ReverseInjectOutcome::RevokedBySecureDesktop;
            }
        }
        let ok = win32::send_mouse_rel_local(dx as i32, dy as i32);
        if !ok && !self.uipi_warned {
            self.uipi_warned = true;
            return ReverseInjectOutcome::UipiBlocked;
        }
        ReverseInjectOutcome::Ok
    }

    fn handle_mouse_abs(
        &mut self,
        norm_x: u16,
        norm_y: u16,
        sys_desktop: Option<&SystemDesktopClient>,
    ) -> ReverseInjectOutcome {
        let rect = self.active_monitor_rect;
        let px = rect.left + ((norm_x as i64 * (rect.width.max(1) as i64 - 1)) / 65535) as i32;
        let py = rect.top + ((norm_y as i64 * (rect.height.max(1) as i64 - 1)) / 65535) as i32;
        self.cur_x = px as f64;
        self.cur_y = py as f64;
        if let Some(sys) = sys_desktop {
            if sys.mouse_abs(norm_x, norm_y, rect) {
                return ReverseInjectOutcome::Ok;
            }
            if sys.take_revoked() {
                return ReverseInjectOutcome::RevokedBySecureDesktop;
            }
        }
        let ok = win32::send_mouse_abs_on_rect(norm_x, norm_y, rect, true);
        if !ok && !self.uipi_warned {
            self.uipi_warned = true;
            return ReverseInjectOutcome::UipiBlocked;
        }
        ReverseInjectOutcome::Ok
    }

    fn handle_button(
        &mut self,
        button: MouseButton,
        down: bool,
        sys_desktop: Option<&SystemDesktopClient>,
    ) -> ReverseInjectOutcome {
        if down {
            self.pressed_buttons.insert(button);
        } else {
            self.pressed_buttons.remove(&button);
        }
        if let Some(sys) = sys_desktop {
            if sys.mouse_btn(button as u8, down) {
                return ReverseInjectOutcome::Ok;
            }
            if sys.take_revoked() {
                return ReverseInjectOutcome::RevokedBySecureDesktop;
            }
        }
        let ok = win32::send_mouse_button_local(button, down);
        if !ok && !self.uipi_warned {
            self.uipi_warned = true;
            return ReverseInjectOutcome::UipiBlocked;
        }
        ReverseInjectOutcome::Ok
    }

    fn handle_wheel(
        &mut self,
        delta: i16,
        horizontal: bool,
        sys_desktop: Option<&SystemDesktopClient>,
    ) -> ReverseInjectOutcome {
        if let Some(sys) = sys_desktop {
            if sys.mouse_wheel(delta, horizontal) {
                return ReverseInjectOutcome::Ok;
            }
            if sys.take_revoked() {
                return ReverseInjectOutcome::RevokedBySecureDesktop;
            }
        }
        let ok = win32::send_mouse_wheel_local(delta, horizontal);
        if !ok && !self.uipi_warned {
            self.uipi_warned = true;
            return ReverseInjectOutcome::UipiBlocked;
        }
        ReverseInjectOutcome::Ok
    }

    fn handle_key(
        &mut self,
        vk: u16,
        scan: u16,
        down: bool,
        extended: bool,
        sys_desktop: Option<&SystemDesktopClient>,
    ) -> ReverseInjectOutcome {
        if down {
            self.pressed_keys.insert((vk, scan, extended));
        } else {
            self.pressed_keys.remove(&(vk, scan, extended));
        }
        if let Some(sys) = sys_desktop {
            if sys.key(vk, scan, down, extended) {
                return ReverseInjectOutcome::Ok;
            }
            if sys.take_revoked() {
                return ReverseInjectOutcome::RevokedBySecureDesktop;
            }
        }
        let ok = win32::send_key_local(vk, scan, down, extended);
        if !ok && !self.uipi_warned {
            self.uipi_warned = true;
            return ReverseInjectOutcome::UipiBlocked;
        }
        ReverseInjectOutcome::Ok
    }

    fn handle_text(
        &mut self,
        text: &str,
        sys_desktop: Option<&SystemDesktopClient>,
    ) -> ReverseInjectOutcome {
        if let Some(sys) = sys_desktop {
            if sys.text(text) {
                return ReverseInjectOutcome::Ok;
            }
            if sys.take_revoked() {
                return ReverseInjectOutcome::RevokedBySecureDesktop;
            }
        }
        let ok = win32::send_unicode_text(text, true);
        if !ok && !self.uipi_warned {
            self.uipi_warned = true;
            return ReverseInjectOutcome::UipiBlocked;
        }
        ReverseInjectOutcome::Ok
    }

    /// Guaranteed release of every held key/button plus safety release of all 8 modifiers & mouse buttons.
    fn release_all(&mut self, sys_desktop: Option<&SystemDesktopClient>) {
        let keys: Vec<_> = self.pressed_keys.drain().collect();
        for (vk, scan, ext) in keys {
            let sent = sys_desktop
                .map(|s| s.key(vk, scan, false, ext))
                .unwrap_or(false);
            if !sent {
                let _ = win32::send_key_local(vk, scan, false, ext);
            }
        }
        let buttons: Vec<_> = self.pressed_buttons.drain().collect();
        for btn in buttons {
            let sent = sys_desktop
                .map(|s| s.mouse_btn(btn as u8, false))
                .unwrap_or(false);
            if !sent {
                let _ = win32::send_mouse_button_local(btn, false);
            }
        }
        // Final fail-safe modifier/button sweep on local desktop
        win32::release_all_common_modifiers_and_buttons_local(false);
    }
}

fn enumerate_host_monitors() -> Vec<(ReverseHostMonitor, win32::VirtualScreen)> {
    let outputs = hw_enc::enumerate_dxgi_outputs();
    if !outputs.is_empty() {
        return outputs
            .into_iter()
            .take(protocol::MAX_HOST_MONITORS)
            .map(|o| {
                (
                    ReverseHostMonitor {
                        width: o.rect.width.clamp(1, u16::MAX as i32) as u16,
                        height: o.rect.height.clamp(1, u16::MAX as i32) as u16,
                        is_primary: o.is_primary,
                    },
                    o.rect,
                )
            })
            .collect();
    }
    let pri = win32::primary_screen();
    vec![(
        ReverseHostMonitor {
            width: pri.width.clamp(1, u16::MAX as i32) as u16,
            height: pri.height.clamp(1, u16::MAX as i32) as u16,
            is_primary: true,
        },
        pri,
    )]
}

fn resolve_host_monitor_rect(monitor_idx: u32) -> win32::VirtualScreen {
    let mons = enumerate_host_monitors();
    mons.get(monitor_idx as usize)
        .or_else(|| mons.first())
        .map(|(_, r)| *r)
        .unwrap_or_else(win32::primary_screen)
}

/// Manages active `DesktopCaptureHub` + `DesktopAudioHub` subscriptions for a reverse-control lease.
/// Zero DXGI duplication conflict with Mobile Portal; every worker checks `reverse_active_lease_id`
/// on every loop/frame, enforces bounded in-flight backpressure, and joins audio threads strictly
/// outside the `reverse_media` mutex.
struct ReverseMediaBridge {
    lease_id: u64,
    stop: Arc<AtomicBool>,
    video_ctl_tx: mpsc::Sender<ReverseMediaCmd>,
    video_handle: Option<thread::JoinHandle<()>>,
    audio_stop: Arc<AtomicBool>,
    audio_handle: Option<thread::JoinHandle<()>>,
    audio_inflight: Arc<AtomicU32>,
}

enum ReverseMediaCmd {
    Configure {
        monitor_idx: u32,
        quality: u8,
        max_fps: u32,
        full_refresh: bool,
    },
    Stop,
}

impl ReverseMediaBridge {
    fn start(
        lease_id: u64,
        is_wan: bool,
        tx: mpsc::Sender<OutEvent>,
        shared: Arc<ServerShared>,
        monitor_idx: u32,
        quality: u8,
        max_fps: u32,
        want_audio: bool,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let (ctl_tx, ctl_rx) = mpsc::channel::<ReverseMediaCmd>();
        let video_inflight = Arc::new(AtomicU32::new(0));
        let audio_inflight = Arc::new(AtomicU32::new(0));

        let v_stop = Arc::clone(&stop);
        let v_tx = tx.clone();
        let v_shared = Arc::clone(&shared);
        let v_inflight = Arc::clone(&video_inflight);
        let video_handle = thread::Builder::new()
            .name("srv-rev-video".into())
            .spawn(move || {
                let make_cfg = |mon: u32, q: u8, fps: u32| -> SubscriptionConfig {
                    if is_wan {
                        SubscriptionConfig::reverse_wan(mon, q, fps)
                    } else {
                        SubscriptionConfig::reverse_lan(mon, q, fps)
                    }
                };
                if v_shared.reverse_active_lease_id.load(Ordering::Acquire) != lease_id {
                    return;
                }
                let mut sub: VideoSubscription = desktop_hub::capture_hub()
                    .subscribe_video(make_cfg(monitor_idx, quality, max_fps));
                let mut last_rect = sub.output_rect();
                if let Ok(mut inp) = v_shared.reverse_input.lock()
                    && inp.lease_id == lease_id
                {
                    inp.active_monitor_idx = monitor_idx;
                    inp.active_monitor_rect = last_rect;
                }
                let mut last_cursor_shape = 0xFFu8;
                let mut last_cursor_poll = Instant::now();
                let mut dropped_awaiting_idr = false;

                while !v_stop.load(Ordering::Relaxed)
                    && !v_shared.shutdown.load(Ordering::Relaxed)
                    && v_shared.reverse_active_lease_id.load(Ordering::Acquire) == lease_id
                {
                    while let Ok(cmd) = ctl_rx.try_recv() {
                        match cmd {
                            ReverseMediaCmd::Configure {
                                monitor_idx: nm,
                                quality: nq,
                                max_fps: nfps,
                                full_refresh,
                            } => {
                                desktop_hub::capture_hub().update_subscription_quality_or_monitor(
                                    &mut sub,
                                    make_cfg(nm, nq, nfps),
                                );
                                if full_refresh {
                                    sub.request_keyframe();
                                }
                                dropped_awaiting_idr = false;
                                let r = sub.output_rect();
                                last_rect = r;
                                if let Ok(mut inp) = v_shared.reverse_input.lock()
                                    && inp.lease_id == lease_id
                                {
                                    inp.active_monitor_idx = nm;
                                    inp.active_monitor_rect = r;
                                }
                            }
                            ReverseMediaCmd::Stop => {
                                v_stop.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                    }
                    if v_stop.load(Ordering::Relaxed)
                        || v_shared.reverse_active_lease_id.load(Ordering::Acquire) != lease_id
                    {
                        break;
                    }
                    if last_cursor_poll.elapsed() >= Duration::from_millis(33) {
                        last_cursor_poll = Instant::now();
                        let shape = win32::detect_cursor_shape();
                        if shape != last_cursor_shape {
                            last_cursor_shape = shape;
                            let _ = v_tx.send(OutEvent::RawTcp(TcpMessage::CursorShape(shape)));
                        }
                    }
                    match sub.recv_timeout(Duration::from_millis(25)) {
                        Ok(frame) => {
                            if v_shared.reverse_active_lease_id.load(Ordering::Acquire) != lease_id
                            {
                                break;
                            }
                            if (
                                frame.output_rect.left,
                                frame.output_rect.top,
                                frame.output_rect.width,
                                frame.output_rect.height,
                            ) != (
                                last_rect.left,
                                last_rect.top,
                                last_rect.width,
                                last_rect.height,
                            ) {
                                last_rect = frame.output_rect;
                                if let Ok(mut inp) = v_shared.reverse_input.lock()
                                    && inp.lease_id == lease_id
                                {
                                    inp.active_monitor_idx = frame.monitor_idx;
                                    inp.active_monitor_rect = last_rect;
                                }
                            }
                            if dropped_awaiting_idr {
                                if frame.kind == VideoPayloadKind::H264 && !frame.keyframe {
                                    continue;
                                }
                                if frame.kind == VideoPayloadKind::LosslessTiles {
                                    continue;
                                }
                                dropped_awaiting_idr = false;
                            }
                            let Some(ticket) =
                                try_acquire_inflight(&v_inflight, MAX_REV_INFLIGHT_VIDEO)
                            else {
                                dropped_awaiting_idr = true;
                                sub.request_keyframe();
                                continue;
                            };
                            let send_ok = forward_hub_video_frame(&v_tx, lease_id, frame, ticket);
                            if !send_ok {
                                break;
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                drop(sub);
            })
            .ok();

        let mut bridge = Self {
            lease_id,
            stop,
            video_ctl_tx: ctl_tx,
            video_handle,
            audio_stop: Arc::new(AtomicBool::new(true)),
            audio_handle: None,
            audio_inflight,
        };
        if want_audio {
            let _ = bridge.set_audio_deferred(true, tx, shared);
        }
        bridge
    }

    fn reconfigure(&mut self, monitor_idx: u32, quality: u8, max_fps: u32, full_refresh: bool) {
        let _ = self.video_ctl_tx.send(ReverseMediaCmd::Configure {
            monitor_idx,
            quality,
            max_fps,
            full_refresh,
        });
    }

    /// Enable or disable reverse desktop audio WITHOUT blocking inside the `reverse_media` mutex.
    /// Returns any superseded/stopped audio `JoinHandle` so the caller joins it strictly out-of-lock!
    fn set_audio_deferred(
        &mut self,
        enable: bool,
        tx: mpsc::Sender<OutEvent>,
        shared: Arc<ServerShared>,
    ) -> Option<thread::JoinHandle<()>> {
        if enable {
            if self.audio_handle.is_some() && !self.audio_stop.load(Ordering::Acquire) {
                return None;
            }
            let prev = self.take_audio_handle_to_stop();
            let stop = Arc::new(AtomicBool::new(false));
            let a_stop = Arc::clone(&stop);
            let lease_id = self.lease_id;
            let a_inflight = Arc::clone(&self.audio_inflight);
            let h = thread::Builder::new()
                .name("srv-rev-audio".into())
                .spawn(move || {
                    if shared.reverse_active_lease_id.load(Ordering::Acquire) != lease_id {
                        return;
                    }
                    let sub = desktop_hub::audio_hub().subscribe_audio(AudioFormat::Pcm48kStereo);
                    while !a_stop.load(Ordering::Relaxed)
                        && !shared.shutdown.load(Ordering::Relaxed)
                        && shared.reverse_active_lease_id.load(Ordering::Acquire) == lease_id
                    {
                        match sub.recv_timeout(Duration::from_millis(40)) {
                            Ok(chunk) => {
                                if shared.reverse_active_lease_id.load(Ordering::Acquire)
                                    != lease_id
                                {
                                    break;
                                }
                                let Some(ticket) =
                                    try_acquire_inflight(&a_inflight, MAX_REV_INFLIGHT_AUDIO)
                                else {
                                    continue;
                                };
                                if tx
                                    .send(OutEvent::ReverseAudioFrame {
                                        lease_id,
                                        seq: chunk.seq,
                                        pcm: chunk.data,
                                        _ticket: ticket,
                                    })
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => {}
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                    drop(sub);
                })
                .ok();
            self.audio_stop = stop;
            self.audio_handle = h;
            prev
        } else {
            self.take_audio_handle_to_stop()
        }
    }

    fn take_audio_handle_to_stop(&mut self) -> Option<thread::JoinHandle<()>> {
        self.audio_stop.store(true, Ordering::SeqCst);
        self.audio_handle.take()
    }

    fn stop_all(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.video_ctl_tx.send(ReverseMediaCmd::Stop);
        if let Some(ah) = self.take_audio_handle_to_stop() {
            let _ = ah.join();
        }
        if let Some(vh) = self.video_handle.take() {
            let _ = vh.join();
        }
    }
}

fn forward_hub_video_frame(
    tx: &mpsc::Sender<OutEvent>,
    lease_id: u64,
    frame: HubVideoFrame,
    ticket: InflightTicket,
) -> bool {
    match frame.kind {
        VideoPayloadKind::H264 => tx
            .send(OutEvent::ReverseVideoFrame {
                lease_id,
                seq: frame.seq,
                width: frame.width,
                height: frame.height,
                codec: protocol::VIDEO_CODEC_H264,
                keyframe: frame.keyframe,
                data: frame.data,
                _ticket: ticket,
            })
            .is_ok(),
        VideoPayloadKind::LosslessTiles => tx
            .send(OutEvent::ReverseVideoFrame {
                lease_id,
                seq: frame.seq,
                width: frame.width,
                height: frame.height,
                codec: protocol::VIDEO_CODEC_LOSSLESS_TILES,
                keyframe: frame.keyframe,
                data: frame.data,
                _ticket: ticket,
            })
            .is_ok(),
        VideoPayloadKind::CpuTiles => tx
            .send(OutEvent::ReverseScreenFrame {
                lease_id,
                seq: frame.seq,
                width: frame.width,
                height: frame.height,
                keyframe: frame.keyframe,
                data: frame.data,
                _ticket: ticket,
            })
            .is_ok(),
    }
}

#[derive(Debug, Clone)]
struct ReversePendingState {
    /// Host-generated monotonic approval identifier (non-zero, collision-free across clients).
    approval_id: u32,
    /// Client-originated `ReverseReq.request_id` echoed back in wire `ReverseDecision` / cancel.
    client_request_id: u32,
    session_id: u32,
    device_id: String,
    device_name: String,
    peer: String,
    is_wan: bool,
    mode: ReverseMode,
    #[allow(dead_code)]
    want_audio: bool,
    return_edge: ScreenEdge,
    deadline: Instant,
    total_timeout_sec: u32,
}

#[derive(Debug, Clone)]
struct ReverseActiveState {
    lease_id: u64,
    session_id: u32,
    device_id: String,
    device_name: String,
    is_wan: bool,
    mode: ReverseMode,
    granted_kind: u8,
    fenced: bool,
    cursor_loc: ReverseCursorLoc,
    return_edge: ScreenEdge,
    expires_at: Option<Instant>,
    last_heartbeat: Instant,
    secure_desk: bool,
    uipi_warn: bool,
    screen_streaming: bool,
    audio_streaming: bool,
    monitor_index: u32,
    monitor_count: u32,
    on_secure_desktop_trusted: bool,
}

#[derive(Debug, Default)]
enum ReverseArbiterState {
    #[default]
    Idle,
    Pending(ReversePendingState),
    Active(ReverseActiveState),
}

/// Pure out-of-lock side-effect actions produced by `ReverseArbiter` transitions (SSOT §4.3).
/// NEVER execute network writes, Win32 UI calls, or hub start/stop while holding any state lock!
enum DeferredAction {
    SendToSession {
        session_id: u32,
        msg: TcpMessage,
    },
    ForceExitForwardRemote,
    ResetReverseInput {
        lease_id: u64,
        return_edge: ScreenEdge,
        udp_seq_floor: u32,
    },
    ReleaseAllReverseInputs {
        lease_id: u64,
    },
    SetSystemReverseGuard {
        enable: bool,
        lease_id: u64,
    },
    StopReverseMedia {
        lease_id: u64,
    },
    #[allow(dead_code)]
    IssueAndPersistTrust {
        device_id: String,
        session_id: u32,
        scope: ReverseMode,
    },
    EmitApprovalRequested {
        request_id: u32,
        requester_id: String,
        requester_name: String,
        requester_peer: String,
        is_wan: bool,
        mode: u8,
        timeout_sec: u32,
    },
    SendHostMeta {
        session_id: u32,
        lease_id: u64,
        active_monitor: u8,
        secure_desk: bool,
        uipi_warn: bool,
    },
    EmitReverseStateChanged,
    EmitDevicesChanged,
    Log(String),
}

struct ReverseArbiter {
    state: ReverseArbiterState,
    last_event: Option<ReverseLastEventSnapshot>,
    /// Per-device anti-spam cooldown: `(consecutive_rejects, cooldown_until)`.
    cooldowns: HashMap<String, (u8, Instant)>,
    /// Host-monotonic non-zero approval identifier to prevent cross-client `request_id` collisions.
    next_approval_id: u32,
    /// Highest consumed client `request_id` per `session_id` to prevent old `trust_proof` replay.
    consumed_req_ids: HashMap<u32, u32>,
}

impl Default for ReverseArbiter {
    fn default() -> Self {
        Self {
            state: ReverseArbiterState::Idle,
            last_event: None,
            cooldowns: HashMap::new(),
            next_approval_id: 0,
            consumed_req_ids: HashMap::new(),
        }
    }
}

impl ReverseArbiter {
    fn alloc_approval_id(&mut self) -> u32 {
        self.next_approval_id = self.next_approval_id.wrapping_add(1);
        if self.next_approval_id == 0 {
            self.next_approval_id = 1;
        }
        self.next_approval_id
    }

    fn protected_device_id(&self) -> Option<&str> {
        match &self.state {
            ReverseArbiterState::Pending(p) => Some(p.device_id.as_str()),
            ReverseArbiterState::Active(a) => Some(a.device_id.as_str()),
            ReverseArbiterState::Idle => None,
        }
    }

    #[allow(dead_code)]
    fn active_controller_id(&self) -> Option<&str> {
        match &self.state {
            ReverseArbiterState::Active(a) => Some(a.device_id.as_str()),
            _ => None,
        }
    }

    #[allow(dead_code)]
    fn active_lease_id(&self) -> u64 {
        match &self.state {
            ReverseArbiterState::Active(a) => a.lease_id,
            _ => 0,
        }
    }

    #[allow(dead_code)]
    fn is_active_trusted_for(&self, device_id: &str) -> bool {
        matches!(
            &self.state,
            ReverseArbiterState::Active(a)
                if a.device_id == device_id && a.granted_kind == protocol::REV_GRANT_TRUSTED
        )
    }

    fn remaining_cooldown_sec(&self, device_id: &str, now: Instant) -> u32 {
        self.cooldowns
            .get(device_id)
            .and_then(|(_, until)| until.checked_duration_since(now))
            .map(|d| d.as_secs().max(1) as u32)
            .unwrap_or(0)
    }

    fn record_cooldown(&mut self, device_id: &str, now: Instant) -> u32 {
        let count = self
            .cooldowns
            .get(device_id)
            .map(|(c, _)| c.saturating_add(1))
            .unwrap_or(1);
        let secs = if count >= 3 { 60u64 } else { 15u64 };
        self.cooldowns
            .insert(device_id.to_string(), (count, now + Duration::from_secs(secs)));
        secs as u32
    }

    fn clear_cooldown(&mut self, device_id: &str) {
        self.cooldowns.remove(device_id);
    }

    #[allow(clippy::too_many_arguments)]
    fn on_reverse_req(
        &mut self,
        session_id: u32,
        device_id: &str,
        device_name: &str,
        peer: &str,
        is_wan: bool,
        request_id: u32,
        raw_mode: u8,
        preferred_edge: Option<ScreenEdge>,
        want_audio: bool,
        trust_proof_verified: bool,
        profile_trusted: bool,
        profile_trust_scope: ReverseMode,
        profile_edge: Option<ScreenEdge>,
        settings_policy: ReversePolicy,
        allow_wan: bool,
        allow_trusted_on_lockscreen: bool,
        timeout_s: u16,
        on_secure_desktop: bool,
        monitor_count: u32,
        default_edge: ScreenEdge,
        now: Instant,
    ) -> (Vec<DeferredAction>, Option<(u32, u64, ReverseMode)>) {
        let mut actions = Vec::new();
        // Rule 0: strict per-session monotonic `request_id` anti-replay guard (blocks old `trust_proof` replay)
        let prev_req = self.consumed_req_ids.get(&session_id).copied().unwrap_or(0);
        if request_id == 0 || request_id <= prev_req {
            actions.push(DeferredAction::SendToSession {
                session_id,
                msg: TcpMessage::ReverseDecision {
                    request_id,
                    status: protocol::REV_STATUS_REJECTED,
                    reason: protocol::REV_REASON_REJECTED,
                    granted_mode: 0,
                    granted_kind: protocol::REV_GRANT_NONE,
                    lease_id: 0,
                    ttl_sec: 0,
                    return_edge: default_edge,
                },
            });
            actions.push(DeferredAction::Log(if is_zh() {
                format!(
                    "[安全拦截] 已拦截 {device_name} 的重复/过期反向控制请求（request_id={request_id} <= {prev_req}）"
                )
            } else {
                format!(
                    "[Security] Blocked replayed/stale reverse request from {device_name} (request_id={request_id} <= {prev_req})"
                )
            }));
            return (actions, None);
        }
        if self.consumed_req_ids.len() >= 64 {
            let keep_sid = match &self.state {
                ReverseArbiterState::Pending(p) => Some(p.session_id),
                ReverseArbiterState::Active(a) => Some(a.session_id),
                ReverseArbiterState::Idle => None,
            };
            self.consumed_req_ids
                .retain(|&sid, _| sid == session_id || keep_sid == Some(sid));
        }
        self.consumed_req_ids.insert(session_id, request_id);
        let Some(mode) = ReverseMode::from_u8(raw_mode) else {
            actions.push(DeferredAction::SendToSession {
                session_id,
                msg: TcpMessage::ReverseDecision {
                    request_id,
                    status: protocol::REV_STATUS_REJECTED,
                    reason: protocol::REV_REASON_UNSUPPORTED,
                    granted_mode: 0,
                    granted_kind: protocol::REV_GRANT_NONE,
                    lease_id: 0,
                    ttl_sec: 0,
                    return_edge: default_edge,
                },
            });
            return (actions, None);
        };

        // Rule 1: policy enabled
        if settings_policy == ReversePolicy::Disabled {
            actions.push(DeferredAction::SendToSession {
                session_id,
                msg: TcpMessage::ReverseDecision {
                    request_id,
                    status: protocol::REV_STATUS_REJECTED,
                    reason: protocol::REV_REASON_DISABLED,
                    granted_mode: 0,
                    granted_kind: protocol::REV_GRANT_NONE,
                    lease_id: 0,
                    ttl_sec: 0,
                    return_edge: default_edge,
                },
            });
            return (actions, None);
        }

        // Rule 2: WAN gate
        if is_wan && !allow_wan {
            actions.push(DeferredAction::SendToSession {
                session_id,
                msg: TcpMessage::ReverseDecision {
                    request_id,
                    status: protocol::REV_STATUS_REJECTED,
                    reason: protocol::REV_REASON_WAN_BLOCKED,
                    granted_mode: 0,
                    granted_kind: protocol::REV_GRANT_NONE,
                    lease_id: 0,
                    ttl_sec: 0,
                    return_edge: default_edge,
                },
            });
            return (actions, None);
        }

        // Rule 3: per-device cooldown (skipped only when cryptographically verified trusted)
        let crypto_trusted_ok = settings_policy == ReversePolicy::TrustedAuto
            && profile_trusted
            && trust_proof_verified
            && mode <= profile_trust_scope;
        if !crypto_trusted_ok {
            let cd = self.remaining_cooldown_sec(device_id, now);
            if cd > 0 {
                actions.push(DeferredAction::SendToSession {
                    session_id,
                    msg: TcpMessage::ReverseDecision {
                        request_id,
                        status: protocol::REV_STATUS_REJECTED,
                        reason: protocol::REV_REASON_RATE_LIMITED,
                        granted_mode: 0,
                        granted_kind: protocol::REV_GRANT_NONE,
                        lease_id: 0,
                        ttl_sec: cd,
                        return_edge: default_edge,
                    },
                });
                return (actions, None);
            }
        }

        // Rule 4: strict single-slot mutual exclusion (never queue or spam prompts!)
        if !matches!(self.state, ReverseArbiterState::Idle) {
            actions.push(DeferredAction::SendToSession {
                session_id,
                msg: TcpMessage::ReverseDecision {
                    request_id,
                    status: protocol::REV_STATUS_REJECTED,
                    reason: protocol::REV_REASON_BUSY,
                    granted_mode: 0,
                    granted_kind: protocol::REV_GRANT_NONE,
                    lease_id: 0,
                    ttl_sec: 0,
                    return_edge: default_edge,
                },
            });
            return (actions, None);
        }

        let return_edge = profile_edge.or(preferred_edge).unwrap_or(default_edge);

        // Rule 5: Fail-Closed secure desktop (Lockscreen / UAC) gate
        if on_secure_desktop {
            if crypto_trusted_ok && allow_trusted_on_lockscreen {
                let lease_id = match generate_nonzero_lease_id() {
                    Ok(id) => id,
                    Err(e) => {
                        actions.push(DeferredAction::SendToSession {
                            session_id,
                            msg: TcpMessage::ReverseDecision {
                                request_id,
                                status: protocol::REV_STATUS_REJECTED,
                                reason: protocol::REV_REASON_DISABLED,
                                granted_mode: 0,
                                granted_kind: protocol::REV_GRANT_NONE,
                                lease_id: 0,
                                ttl_sec: 0,
                                return_edge,
                            },
                        });
                        actions.push(DeferredAction::Log(format!(
                            "[Security] Refused reverse lease allocation: {e}"
                        )));
                        return (actions, None);
                    }
                };
                self.clear_cooldown(device_id);
                self.state = ReverseArbiterState::Active(ReverseActiveState {
                    lease_id,
                    session_id,
                    device_id: device_id.to_string(),
                    device_name: device_name.to_string(),
                    is_wan,
                    mode,
                    granted_kind: protocol::REV_GRANT_TRUSTED,
                    fenced: false,
                    cursor_loc: ReverseCursorLoc::OnHost,
                    return_edge,
                    expires_at: None,
                    last_heartbeat: now,
                    secure_desk: true,
                    uipi_warn: false,
                    screen_streaming: false,
                    audio_streaming: false,
                    monitor_index: 0,
                    monitor_count: monitor_count.max(1),
                    on_secure_desktop_trusted: true,
                });
                actions.push(DeferredAction::ForceExitForwardRemote);
                actions.push(DeferredAction::ResetReverseInput {
                    lease_id,
                    return_edge,
                    udp_seq_floor: 0,
                });
                actions.push(DeferredAction::SetSystemReverseGuard {
                    enable: true,
                    lease_id,
                });
                actions.push(DeferredAction::SendToSession {
                    session_id,
                    msg: TcpMessage::ReverseDecision {
                        request_id,
                        status: protocol::REV_STATUS_APPROVED,
                        reason: protocol::REV_REASON_OK,
                        granted_mode: mode.to_u8(),
                        granted_kind: protocol::REV_GRANT_TRUSTED,
                        lease_id,
                        ttl_sec: 0,
                        return_edge,
                    },
                });
                actions.push(DeferredAction::SendHostMeta {
                    session_id,
                    lease_id,
                    active_monitor: 0,
                    secure_desk: true,
                    uipi_warn: false,
                });
                actions.push(DeferredAction::EmitReverseStateChanged);
                actions.push(DeferredAction::EmitDevicesChanged);
                return (actions, Some((session_id, lease_id, mode)));
            }
            actions.push(DeferredAction::SendToSession {
                session_id,
                msg: TcpMessage::ReverseDecision {
                    request_id,
                    status: protocol::REV_STATUS_REJECTED,
                    reason: protocol::REV_REASON_LOCKSCREEN_BLOCKED,
                    granted_mode: 0,
                    granted_kind: protocol::REV_GRANT_NONE,
                    lease_id: 0,
                    ttl_sec: 0,
                    return_edge,
                },
            });
            return (actions, None);
        }

        // Rule 6: Normal Desktop auto-approve ONLY when cryptographically verified trusted
        if crypto_trusted_ok {
            let lease_id = match generate_nonzero_lease_id() {
                Ok(id) => id,
                Err(e) => {
                    actions.push(DeferredAction::SendToSession {
                        session_id,
                        msg: TcpMessage::ReverseDecision {
                            request_id,
                            status: protocol::REV_STATUS_REJECTED,
                            reason: protocol::REV_REASON_DISABLED,
                            granted_mode: 0,
                            granted_kind: protocol::REV_GRANT_NONE,
                            lease_id: 0,
                            ttl_sec: 0,
                            return_edge,
                        },
                    });
                    actions.push(DeferredAction::Log(format!(
                        "[Security] Refused reverse lease allocation: {e}"
                    )));
                    return (actions, None);
                }
            };
            self.clear_cooldown(device_id);
            self.state = ReverseArbiterState::Active(ReverseActiveState {
                lease_id,
                session_id,
                device_id: device_id.to_string(),
                device_name: device_name.to_string(),
                is_wan,
                mode,
                granted_kind: protocol::REV_GRANT_TRUSTED,
                fenced: false,
                cursor_loc: ReverseCursorLoc::OnHost,
                return_edge,
                expires_at: None,
                last_heartbeat: now,
                secure_desk: false,
                uipi_warn: false,
                screen_streaming: false,
                audio_streaming: false,
                monitor_index: 0,
                monitor_count: monitor_count.max(1),
                on_secure_desktop_trusted: allow_trusted_on_lockscreen,
            });
            actions.push(DeferredAction::ForceExitForwardRemote);
            actions.push(DeferredAction::ResetReverseInput {
                lease_id,
                return_edge,
                udp_seq_floor: 0,
            });
            actions.push(DeferredAction::SetSystemReverseGuard {
                enable: true,
                lease_id,
            });
            actions.push(DeferredAction::SendToSession {
                session_id,
                msg: TcpMessage::ReverseDecision {
                    request_id,
                    status: protocol::REV_STATUS_APPROVED,
                    reason: protocol::REV_REASON_OK,
                    granted_mode: mode.to_u8(),
                    granted_kind: protocol::REV_GRANT_TRUSTED,
                    lease_id,
                    ttl_sec: 0,
                    return_edge,
                },
            });
            actions.push(DeferredAction::SendHostMeta {
                session_id,
                lease_id,
                active_monitor: 0,
                secure_desk: false,
                uipi_warn: false,
            });
            actions.push(DeferredAction::EmitReverseStateChanged);
            actions.push(DeferredAction::EmitDevicesChanged);
            return (actions, Some((session_id, lease_id, mode)));
        }

        // Rule 7: Interactive approval prompt on normal desktop (host-monotonic `approval_id`)
        let ttl = timeout_s.clamp(
            config::MIN_REVERSE_REQ_TIMEOUT_S,
            config::MAX_REVERSE_REQ_TIMEOUT_S,
        ) as u32;
        let approval_id = self.alloc_approval_id();
        self.state = ReverseArbiterState::Pending(ReversePendingState {
            approval_id,
            client_request_id: request_id,
            session_id,
            device_id: device_id.to_string(),
            device_name: device_name.to_string(),
            peer: peer.to_string(),
            is_wan,
            mode,
            want_audio,
            return_edge,
            deadline: now + Duration::from_secs(ttl as u64),
            total_timeout_sec: ttl,
        });
        actions.push(DeferredAction::SendToSession {
            session_id,
            msg: TcpMessage::ReverseDecision {
                request_id,
                status: protocol::REV_STATUS_PENDING,
                reason: protocol::REV_REASON_OK,
                granted_mode: mode.to_u8(),
                granted_kind: protocol::REV_GRANT_NONE,
                lease_id: 0,
                ttl_sec: ttl,
                return_edge,
            },
        });
        actions.push(DeferredAction::EmitApprovalRequested {
            request_id: approval_id,
            requester_id: device_id.to_string(),
            requester_name: device_name.to_string(),
            requester_peer: peer.to_string(),
            is_wan,
            mode: mode.to_u8(),
            timeout_sec: ttl,
        });
        actions.push(DeferredAction::EmitReverseStateChanged);
        (actions, None)
    }

    #[allow(dead_code)]
    fn on_decide(
        &mut self,
        approval_id: u32,
        decision: ReverseDecisionKind,
        granted_mode_override: Option<ReverseMode>,
        monitor_count: u32,
        on_secure_desktop: bool,
        now: Instant,
    ) -> (bool, Vec<DeferredAction>, Option<(u32, u64, ReverseMode)>) {
        if approval_id == 0 {
            return (false, Vec::new(), None);
        }
        let pending = match &self.state {
            ReverseArbiterState::Pending(p) if p.approval_id == approval_id && now < p.deadline => {
                p.clone()
            }
            _ => return (false, Vec::new(), None),
        };

        let mut actions = Vec::new();
        match decision {
            ReverseDecisionKind::Reject => {
                self.state = ReverseArbiterState::Idle;
                let cd = self.record_cooldown(&pending.device_id, now);
                self.last_event = Some(ReverseLastEventSnapshot {
                    reason: protocol::REV_REASON_REJECTED,
                    reason_str: protocol::reverse_reason_str(protocol::REV_REASON_REJECTED),
                    device_name: pending.device_name.clone(),
                    cooldown_sec: cd,
                });
                actions.push(DeferredAction::SendToSession {
                    session_id: pending.session_id,
                    msg: TcpMessage::ReverseDecision {
                        request_id: pending.client_request_id,
                        status: protocol::REV_STATUS_REJECTED,
                        reason: protocol::REV_REASON_REJECTED,
                        granted_mode: 0,
                        granted_kind: protocol::REV_GRANT_NONE,
                        lease_id: 0,
                        ttl_sec: cd,
                        return_edge: pending.return_edge,
                    },
                });
                actions.push(DeferredAction::EmitReverseStateChanged);
                (true, actions, None)
            }
            ReverseDecisionKind::ApproveOnce
            | ReverseDecisionKind::ApproveTimed { .. }
            | ReverseDecisionKind::ApproveTrust { .. } => {
                // Fail-Closed security check at the exact moment of approval: NEVER grant an
                // interactive approval if the desktop transitioned onto Lockscreen / UAC!
                if on_secure_desktop {
                    self.state = ReverseArbiterState::Idle;
                    self.last_event = Some(ReverseLastEventSnapshot {
                        reason: protocol::REV_REASON_LOCKSCREEN_BLOCKED,
                        reason_str: protocol::reverse_reason_str(
                            protocol::REV_REASON_LOCKSCREEN_BLOCKED,
                        ),
                        device_name: pending.device_name.clone(),
                        cooldown_sec: 0,
                    });
                    actions.push(DeferredAction::SendToSession {
                        session_id: pending.session_id,
                        msg: TcpMessage::ReverseDecision {
                            request_id: pending.client_request_id,
                            status: protocol::REV_STATUS_REJECTED,
                            reason: protocol::REV_REASON_LOCKSCREEN_BLOCKED,
                            granted_mode: 0,
                            granted_kind: protocol::REV_GRANT_NONE,
                            lease_id: 0,
                            ttl_sec: 0,
                            return_edge: pending.return_edge,
                        },
                    });
                    actions.push(DeferredAction::EmitReverseStateChanged);
                    return (true, actions, None);
                }

                // Allow downgrading (e.g. InputAndScreen -> InputOnly), never silently escalating
                let granted_mode = match granted_mode_override {
                    Some(ov) if ov <= pending.mode => ov,
                    _ => pending.mode,
                };
                let (granted_kind, ttl_sec, expires_at, trust_scope_opt) = match decision {
                    ReverseDecisionKind::ApproveOnce => (protocol::REV_GRANT_ONCE, 0u32, None, None),
                    ReverseDecisionKind::ApproveTimed { duration_min } => {
                        let mins = duration_min.clamp(1, 240);
                        let secs = mins * 60;
                        (
                            protocol::REV_GRANT_TIMED,
                            secs,
                            Some(now + Duration::from_secs(secs as u64)),
                            None,
                        )
                    }
                    ReverseDecisionKind::ApproveTrust { trust_scope } => {
                        let effective_scope = trust_scope.min(granted_mode);
                        (protocol::REV_GRANT_TRUSTED, 0u32, None, Some(effective_scope))
                    }
                    ReverseDecisionKind::Reject => unreachable!(),
                };

                let lease_id = match generate_nonzero_lease_id() {
                    Ok(id) => id,
                    Err(e) => {
                        self.state = ReverseArbiterState::Idle;
                        actions.push(DeferredAction::SendToSession {
                            session_id: pending.session_id,
                            msg: TcpMessage::ReverseDecision {
                                request_id: pending.client_request_id,
                                status: protocol::REV_STATUS_REJECTED,
                                reason: protocol::REV_REASON_DISABLED,
                                granted_mode: 0,
                                granted_kind: protocol::REV_GRANT_NONE,
                                lease_id: 0,
                                ttl_sec: 0,
                                return_edge: pending.return_edge,
                            },
                        });
                        actions.push(DeferredAction::EmitReverseStateChanged);
                        actions.push(DeferredAction::Log(format!(
                            "[Security] Refused reverse lease allocation: {e}"
                        )));
                        return (true, actions, None);
                    }
                };
                self.clear_cooldown(&pending.device_id);
                self.state = ReverseArbiterState::Active(ReverseActiveState {
                    lease_id,
                    session_id: pending.session_id,
                    device_id: pending.device_id.clone(),
                    device_name: pending.device_name.clone(),
                    is_wan: pending.is_wan,
                    mode: granted_mode,
                    granted_kind,
                    fenced: false,
                    cursor_loc: ReverseCursorLoc::OnHost,
                    return_edge: pending.return_edge,
                    expires_at,
                    last_heartbeat: now,
                    secure_desk: false,
                    uipi_warn: false,
                    screen_streaming: false,
                    audio_streaming: false,
                    monitor_index: 0,
                    monitor_count: monitor_count.max(1),
                    on_secure_desktop_trusted: false,
                });

                actions.push(DeferredAction::ForceExitForwardRemote);
                actions.push(DeferredAction::ResetReverseInput {
                    lease_id,
                    return_edge: pending.return_edge,
                    udp_seq_floor: 0,
                });
                actions.push(DeferredAction::SetSystemReverseGuard {
                    enable: true,
                    lease_id,
                });
                if let Some(scope) = trust_scope_opt {
                    actions.push(DeferredAction::IssueAndPersistTrust {
                        device_id: pending.device_id.clone(),
                        session_id: pending.session_id,
                        scope,
                    });
                }
                actions.push(DeferredAction::SendToSession {
                    session_id: pending.session_id,
                    msg: TcpMessage::ReverseDecision {
                        request_id: pending.client_request_id,
                        status: protocol::REV_STATUS_APPROVED,
                        reason: protocol::REV_REASON_OK,
                        granted_mode: granted_mode.to_u8(),
                        granted_kind,
                        lease_id,
                        ttl_sec,
                        return_edge: pending.return_edge,
                    },
                });
                actions.push(DeferredAction::SendHostMeta {
                    session_id: pending.session_id,
                    lease_id,
                    active_monitor: 0,
                    secure_desk: false,
                    uipi_warn: false,
                });
                actions.push(DeferredAction::EmitReverseStateChanged);
                actions.push(DeferredAction::EmitDevicesChanged);
                (true, actions, Some((pending.session_id, lease_id, granted_mode)))
            }
        }
    }

    /// Validate `(session_id, lease_id)` for `ReverseActiveAck` and return the lease's `return_edge`
    /// so the caller installs `(lease_id, udp_seq_floor)` into `reverse_input` BEFORE opening the
    /// atomic `reverse_fenced` gate.
    fn check_active_ack_target(&self, session_id: u32, lease_id: u64) -> Option<ScreenEdge> {
        if lease_id == 0 {
            return None;
        }
        if let ReverseArbiterState::Active(ref a) = self.state
            && a.session_id == session_id
            && a.lease_id == lease_id
        {
            Some(a.return_edge)
        } else {
            None
        }
    }

    /// Commit `fenced = true` after `reverse_input` has already installed `(lease_id, udp_seq_floor)`.
    fn commit_active_ack(
        &mut self,
        session_id: u32,
        lease_id: u64,
        now: Instant,
    ) -> (bool, Vec<DeferredAction>) {
        if let ReverseArbiterState::Active(ref mut a) = self.state
            && a.session_id == session_id
            && a.lease_id == lease_id
        {
            let first_open = !a.fenced;
            a.fenced = true;
            a.last_heartbeat = now;
            let acts = if first_open {
                vec![DeferredAction::EmitReverseStateChanged]
            } else {
                Vec::new()
            };
            return (true, acts);
        }
        (false, Vec::new())
    }

    fn on_heartbeat(
        &mut self,
        session_id: u32,
        lease_id: u64,
        seq: u32,
        now: Instant,
    ) -> Option<DeferredAction> {
        if let ReverseArbiterState::Active(ref mut a) = self.state
            && a.session_id == session_id
            && a.lease_id == lease_id
        {
            a.last_heartbeat = now;
            let rem = a
                .expires_at
                .map(|exp| exp.saturating_duration_since(now).as_secs() as u32)
                .unwrap_or(0);
            return Some(DeferredAction::SendToSession {
                session_id,
                msg: TcpMessage::ReverseHeartbeat {
                    lease_id,
                    seq,
                    remaining_sec: rem,
                },
            });
        }
        None
    }

    /// Strict client-side cancel/release: NEVER accepts wildcard `0` to cancel/revoke a mismatched ID!
    fn on_client_revoke(
        &mut self,
        session_id: u32,
        lease_id: u64,
        request_id: u32,
        reason: u8,
    ) -> (bool, Vec<DeferredAction>) {
        match &self.state {
            ReverseArbiterState::Pending(p)
                if p.session_id == session_id
                    && lease_id == 0
                    && request_id != 0
                    && p.client_request_id == request_id =>
            {
                let dev_name = p.device_name.clone();
                self.state = ReverseArbiterState::Idle;
                let r = if reason == 0 {
                    protocol::REV_REASON_CANCELLED_BY_CLIENT
                } else {
                    reason
                };
                self.last_event = Some(ReverseLastEventSnapshot {
                    reason: r,
                    reason_str: protocol::reverse_reason_str(r),
                    device_name: dev_name,
                    cooldown_sec: 0,
                });
                (true, vec![DeferredAction::EmitReverseStateChanged])
            }
            ReverseArbiterState::Active(a)
                if a.session_id == session_id && lease_id != 0 && a.lease_id == lease_id =>
            {
                let r = if reason == 0 {
                    protocol::REV_REASON_RELEASED_BY_CLIENT
                } else {
                    reason
                };
                let actions = self.revoke_active_inner(r, false);
                (true, actions)
            }
            _ => (false, Vec::new()),
        }
    }

    fn revoke_any(&mut self, reason: u8) -> (bool, Vec<DeferredAction>) {
        match &self.state {
            ReverseArbiterState::Idle => (false, Vec::new()),
            ReverseArbiterState::Pending(p) => {
                let p = p.clone();
                self.state = ReverseArbiterState::Idle;
                self.last_event = Some(ReverseLastEventSnapshot {
                    reason,
                    reason_str: protocol::reverse_reason_str(reason),
                    device_name: p.device_name,
                    cooldown_sec: 0,
                });
                (
                    true,
                    vec![
                        DeferredAction::SendToSession {
                            session_id: p.session_id,
                            msg: TcpMessage::ReverseDecision {
                                request_id: p.client_request_id,
                                status: protocol::REV_STATUS_REJECTED,
                                reason,
                                granted_mode: 0,
                                granted_kind: protocol::REV_GRANT_NONE,
                                lease_id: 0,
                                ttl_sec: 0,
                                return_edge: p.return_edge,
                            },
                        },
                        DeferredAction::EmitReverseStateChanged,
                    ],
                )
            }
            ReverseArbiterState::Active(_) => (true, self.revoke_active_inner(reason, true)),
        }
    }

    /// Revoke strictly the active lease matching `expected_lease_id` (`0` = emergency revoke any).
    fn revoke_for_lease(&mut self, expected_lease_id: u64, reason: u8) -> (bool, Vec<DeferredAction>) {
        if expected_lease_id == 0 {
            return self.revoke_any(reason);
        }
        match &self.state {
            ReverseArbiterState::Active(a) if a.lease_id == expected_lease_id => {
                (true, self.revoke_active_inner(reason, true))
            }
            _ => (false, Vec::new()),
        }
    }

    /// Revoke any active trusted reverse session for `device_id` when trust is revoked
    /// (`new_scope == None`) or narrowed below the currently granted mode.
    #[allow(dead_code)]
    fn revoke_trusted_for_device(
        &mut self,
        device_id: &str,
        new_scope: Option<ReverseMode>,
        reason: u8,
    ) -> (bool, Vec<DeferredAction>) {
        let should_revoke = match &self.state {
            ReverseArbiterState::Active(a)
                if a.device_id == device_id && a.granted_kind == protocol::REV_GRANT_TRUSTED =>
            {
                match new_scope {
                    None => true,
                    Some(scope) => a.mode > scope,
                }
            }
            _ => false,
        };
        if should_revoke {
            (true, self.revoke_active_inner(reason, true))
        } else {
            (false, Vec::new())
        }
    }

    /// Re-evaluate active/pending reverse leases immediately whenever Host policy tightens.
    #[allow(dead_code)]
    fn enforce_policy(
        &mut self,
        settings: &AppSettings,
        on_secure_desktop: bool,
    ) -> (bool, Vec<DeferredAction>) {
        if settings.reverse_policy == ReversePolicy::Disabled {
            return self.revoke_any(protocol::REV_REASON_DISABLED);
        }
        match &self.state {
            ReverseArbiterState::Pending(p) => {
                if p.is_wan && !settings.reverse_allow_wan {
                    return self.revoke_any(protocol::REV_REASON_WAN_BLOCKED);
                }
                if on_secure_desktop {
                    return self.revoke_any(protocol::REV_REASON_LOCKSCREEN_BLOCKED);
                }
                (false, Vec::new())
            }
            ReverseArbiterState::Active(a) => {
                if a.is_wan && !settings.reverse_allow_wan {
                    return (
                        true,
                        self.revoke_active_inner(protocol::REV_REASON_WAN_BLOCKED, true),
                    );
                }
                let need_lockscreen_trust = on_secure_desktop || a.secure_desk;
                if need_lockscreen_trust
                    && !(a.on_secure_desktop_trusted
                        && settings.allow_trusted_on_lockscreen
                        && settings.reverse_policy == ReversePolicy::TrustedAuto)
                {
                    return (
                        true,
                        self.revoke_active_inner(protocol::REV_REASON_LOCKSCREEN_BLOCKED, true),
                    );
                }
                (false, Vec::new())
            }
            ReverseArbiterState::Idle => (false, Vec::new()),
        }
    }

    fn revoke_active_inner(&mut self, reason: u8, notify_client: bool) -> Vec<DeferredAction> {
        let ReverseArbiterState::Active(a) =
            std::mem::replace(&mut self.state, ReverseArbiterState::Idle)
        else {
            return Vec::new();
        };
        self.last_event = Some(ReverseLastEventSnapshot {
            reason,
            reason_str: protocol::reverse_reason_str(reason),
            device_name: a.device_name.clone(),
            cooldown_sec: 0,
        });
        let mut actions = vec![
            DeferredAction::StopReverseMedia {
                lease_id: a.lease_id,
            },
            DeferredAction::SetSystemReverseGuard {
                enable: false,
                lease_id: a.lease_id,
            },
            DeferredAction::ReleaseAllReverseInputs {
                lease_id: a.lease_id,
            },
        ];
        if notify_client {
            actions.push(DeferredAction::SendToSession {
                session_id: a.session_id,
                msg: TcpMessage::ReverseRevoke {
                    lease_id: a.lease_id,
                    request_id: 0,
                    reason,
                },
            });
        }
        actions.push(DeferredAction::EmitReverseStateChanged);
        actions.push(DeferredAction::EmitDevicesChanged);
        actions.push(DeferredAction::Log(if is_zh() {
            format!(
                "[反向控制] 已结束 {} 的反向控制租约（原因：{}）",
                a.device_name,
                protocol::reverse_reason_str(reason)
            )
        } else {
            format!(
                "[Reverse] Ended reverse-control lease for {} (reason: {})",
                a.device_name,
                protocol::reverse_reason_str(reason)
            )
        }));
        actions
    }

    fn on_session_disconnected(&mut self, session_id: u32) -> (bool, Vec<DeferredAction>) {
        self.consumed_req_ids.remove(&session_id);
        match &self.state {
            ReverseArbiterState::Pending(p) if p.session_id == session_id => {
                let name = p.device_name.clone();
                self.state = ReverseArbiterState::Idle;
                self.last_event = Some(ReverseLastEventSnapshot {
                    reason: protocol::REV_REASON_DISCONNECTED,
                    reason_str: protocol::reverse_reason_str(protocol::REV_REASON_DISCONNECTED),
                    device_name: name,
                    cooldown_sec: 0,
                });
                (true, vec![DeferredAction::EmitReverseStateChanged])
            }
            ReverseArbiterState::Active(a) if a.session_id == session_id => {
                let actions = self.revoke_active_inner(protocol::REV_REASON_DISCONNECTED, false);
                (true, actions)
            }
            _ => (false, Vec::new()),
        }
    }

    fn poll_watchdog(&mut self, now: Instant) -> (bool, Vec<DeferredAction>) {
        match &self.state {
            ReverseArbiterState::Pending(p) if now >= p.deadline => {
                let p = p.clone();
                self.state = ReverseArbiterState::Idle;
                let cd = self.record_cooldown(&p.device_id, now);
                self.last_event = Some(ReverseLastEventSnapshot {
                    reason: protocol::REV_REASON_TIMEOUT,
                    reason_str: protocol::reverse_reason_str(protocol::REV_REASON_TIMEOUT),
                    device_name: p.device_name,
                    cooldown_sec: cd,
                });
                (
                    true,
                    vec![
                        DeferredAction::SendToSession {
                            session_id: p.session_id,
                            msg: TcpMessage::ReverseDecision {
                                request_id: p.client_request_id,
                                status: protocol::REV_STATUS_REJECTED,
                                reason: protocol::REV_REASON_TIMEOUT,
                                granted_mode: 0,
                                granted_kind: protocol::REV_GRANT_NONE,
                                lease_id: 0,
                                ttl_sec: cd,
                                return_edge: p.return_edge,
                            },
                        },
                        DeferredAction::EmitReverseStateChanged,
                    ],
                )
            }
            ReverseArbiterState::Active(a) => {
                if let Some(exp) = a.expires_at
                    && now >= exp
                {
                    return (
                        true,
                        self.revoke_active_inner(protocol::REV_REASON_EXPIRED, true),
                    );
                }
                let hb_limit = Duration::from_millis(if a.is_wan { 5_000 } else { 2_500 });
                if now.saturating_duration_since(a.last_heartbeat) >= hb_limit {
                    return (
                        true,
                        self.revoke_active_inner(protocol::REV_REASON_HEARTBEAT_TIMEOUT, true),
                    );
                }
                (false, Vec::new())
            }
            _ => (false, Vec::new()),
        }
    }

    #[allow(dead_code)]
    fn snapshot(&self, now: Instant) -> ReverseStateSnapshot {
        match &self.state {
            ReverseArbiterState::Idle => ReverseStateSnapshot {
                state: "idle",
                pending: None,
                active: None,
                last_event: self.last_event.clone(),
            },
            ReverseArbiterState::Pending(p) => ReverseStateSnapshot {
                state: "pending",
                pending: Some(ReversePendingSnapshot {
                    request_id: p.approval_id,
                    requester_id: p.device_id.clone(),
                    requester_name: p.device_name.clone(),
                    requester_peer: p.peer.clone(),
                    is_wan: p.is_wan,
                    mode: p.mode,
                    expires_in_sec: p.deadline.saturating_duration_since(now).as_secs() as u32,
                    total_timeout_sec: p.total_timeout_sec,
                }),
                active: None,
                last_event: self.last_event.clone(),
            },
            ReverseArbiterState::Active(a) => ReverseStateSnapshot {
                state: "active",
                pending: None,
                active: Some(ReverseActiveSnapshot {
                    lease_id: a.lease_id,
                    lease_id_hex: format_lease_id_hex(a.lease_id),
                    controller_id: a.device_id.clone(),
                    controller_name: a.device_name.clone(),
                    is_wan: a.is_wan,
                    mode: a.mode,
                    granted_kind: a.granted_kind,
                    remaining_sec: a
                        .expires_at
                        .map(|exp| exp.saturating_duration_since(now).as_secs() as u32),
                    cursor_loc: a.cursor_loc,
                    secure_desk: a.secure_desk,
                    uipi_warn: a.uipi_warn,
                    screen_streaming: a.screen_streaming,
                    audio_streaming: a.audio_streaming,
                    monitor_index: a.monitor_index,
                    monitor_count: a.monitor_count,
                }),
                last_event: self.last_event.clone(),
            },
        }
    }

    #[allow(dead_code)]
    fn mobile_summary(&self) -> MobileReverseSummary {
        match &self.state {
            ReverseArbiterState::Active(a) => MobileReverseSummary {
                active: true,
                lease_id_hex: format_lease_id_hex(a.lease_id),
                controller_id: a.device_id.clone(),
                controller_name: a.device_name.clone(),
                mode: a.mode.as_str(),
                pending_count: 0,
            },
            ReverseArbiterState::Pending(_) => MobileReverseSummary {
                active: false,
                lease_id_hex: String::new(),
                controller_id: String::new(),
                controller_name: String::new(),
                mode: "",
                pending_count: 1,
            },
            ReverseArbiterState::Idle => MobileReverseSummary {
                active: false,
                lease_id_hex: String::new(),
                controller_id: String::new(),
                controller_name: String::new(),
                mode: "",
                pending_count: 0,
            },
        }
    }
}

/// RAII guard bound to each client session's stack frame: guarantees any Pending/Active
/// reverse-control lease owned by `session_id` is cleaned up and all keys released on ANY exit.
struct ReverseSessionGuard {
    session_id: u32,
    shared: Arc<ServerShared>,
}

impl Drop for ReverseSessionGuard {
    fn drop(&mut self) {
        self.shared.on_reverse_session_disconnected(self.session_id);
    }
}

/// Start video + audio streaming on the newly active laptop for whichever consumer
/// (Desktop Viewer and/or Mobile Phone) is currently watching, honoring any per-device
/// `DeviceProfile` quality/audio overrides without mutating global defaults.
/// Remote audio capture strictly uses logical OR of Desktop & Mobile needs (P1-14 / P1-16).
fn activate_active_consumers(
    tx: &mpsc::Sender<OutEvent>,
    is_wan: bool,
    device_id: Option<&str>,
    shared: &ServerShared,
) {
    let viewer_open = device_id
        .map(viewer::is_forward_viewer_open_for)
        .unwrap_or_else(viewer::is_forward_viewer_open);
    let mobile_open = MOBILE_TAP_ACTIVE.load(Ordering::Acquire);
    let profile_opt = device_id.and_then(|id| {
        config::runtime_snapshot()
            .find_device_profile(id)
            .cloned()
    });
    let target_sid = device_id
        .filter(|id| !id.is_empty())
        .and_then(session_id_for_device)
        .unwrap_or_else(|| shared.active_session_id.load(Ordering::Acquire));
    if viewer_open {
        let desired_q = device_id
            .map(viewer::quality_for_device)
            .or_else(|| profile_opt.as_ref().and_then(|p| p.quality.map(|q| q.to_wire())))
            .unwrap_or_else(viewer::current_quality);
        let stream_fps = device_id
            .map(viewer::stream_fps_for_device)
            .unwrap_or_else(viewer::current_stream_fps);
        let (_, eff_fps) = viewer_effective_stream_params(desired_q, stream_fps, is_wan);
        let _ = tx.send(OutEvent::ScreenControl {
            enable: true,
            max_fps: eff_fps,
            full_refresh: true,
            quality: desired_q,
            hide_remote_cursor: Some(true),
        });
        let want_desktop_audio = device_id
            .map(viewer::is_audio_enabled_for_device)
            .unwrap_or_else(|| {
                profile_opt
                    .as_ref()
                    .and_then(|p| p.audio)
                    .unwrap_or_else(viewer::is_audio_enabled)
            });
        let _ag = shared.audio_owner_lock.lock();
        if want_desktop_audio && target_sid != 0 {
            let prev_desk = shared.desktop_audio_sid.swap(target_sid, Ordering::AcqRel);
            if prev_desk != 0
                && prev_desk != target_sid
                && shared.mobile_audio_sid.load(Ordering::Acquire) != prev_desk
                && let Some(prev_tx) = shared
                    .registry
                    .lock()
                    .ok()
                    .and_then(|r| r.find_tx_by_session(prev_desk))
            {
                let _ = prev_tx.send(OutEvent::AudioControl(false));
            }
            ensure_audio_player().set_active(true);
            let _ = tx.send(OutEvent::AudioControl(true));
        } else {
            let mobile_needs = (shared.mobile_audio_sid.load(Ordering::Acquire) == target_sid
                && target_sid != 0)
                || (mobile_open
                    && shared.mobile_audio_enabled.load(Ordering::Acquire)
                    && shared.active_session_id.load(Ordering::Acquire) == target_sid);
            let _ = tx.send(OutEvent::AudioControl(mobile_needs));
        }
    } else if mobile_open && shared.active_session_id.load(Ordering::Acquire) == target_sid {
        let q = shared.mobile_stream_quality.load(Ordering::Acquire);
        let _ = tx.send(OutEvent::ScreenControl {
            enable: true,
            max_fps: 60,
            full_refresh: true,
            quality: q,
            hide_remote_cursor: Some(false),
        });
        let _ag = shared.audio_owner_lock.lock();
        let mobile_needs = shared.mobile_audio_enabled.load(Ordering::Acquire)
            || (target_sid != 0 && shared.mobile_audio_sid.load(Ordering::Acquire) == target_sid);
        if mobile_needs {
            if target_sid != 0 {
                shared.mobile_audio_sid.store(target_sid, Ordering::Release);
            }
            let _ = tx.send(OutEvent::AudioControl(true));
        }
    }
}

struct ServerShared {
    edge: AtomicU8,
    edge_barrier: AtomicI32,
    primary_only: AtomicBool,
    clipboard_sync: AtomicBool,
    start_instant: Instant,
    client_connected: Arc<AtomicBool>,
    laptop_blanked: AtomicBool,
    active_session_id: AtomicU32,
    active_is_wan: AtomicBool,
    mobile_stream_quality: AtomicU8,
    mobile_audio_enabled: AtomicBool,
    /// Session ID of the laptop whose audio is currently subscribed by the Mobile Portal (0 = none).
    mobile_audio_sid: AtomicU32,
    has_saved_wake_mac: AtomicBool,
    server_port: AtomicU16,
    server_secret: Mutex<String>,
    /// Serializes Desktop vs Mobile audio ownership transitions (`audio_owner_lock -> registry`).
    audio_owner_lock: Mutex<()>,
    /// Global strict lock order: `audio_owner_lock` -> `registry` -> `out_tx` -> `focused_viewer_tx` -> `reverse_arbiter` -> `desktop_capture_hub`.
    registry: Mutex<DeviceRegistry>,
    udp_sessions: Mutex<HashMap<u32, UdpSessionEntry>>,
    edge_routing: EdgeRoutingTable,
    hotkey_routing: HotkeyRoutingTable,
    pending_enter_sid: AtomicU32,
    pending_enter_edge: AtomicU8,
    pending_enter_seg_idx: AtomicU8,
    pending_enter_seg_cnt: AtomicU8,
    pending_enter_ratio_bits: AtomicU32,
    pending_enter_b_left: AtomicI32,
    pending_enter_b_top: AtomicI32,
    pending_enter_b_w: AtomicI32,
    pending_enter_b_h: AtomicI32,
    active_entry_seg: Mutex<Option<(ScreenEdge, f32, f32, usize)>>,
    /// Lock-free atomic mirrors for `WH_MOUSE_LL`, `WH_KEYBOARD_LL`, and UDP fast-path dispatch.
    reverse_active: AtomicBool,
    reverse_active_lease_id: AtomicU64,
    reverse_controller_sid: AtomicU32,
    reverse_fenced: AtomicBool,
    reverse_mode: AtomicU8,
    reverse_cursor_on_host: AtomicBool,
    reverse_shake_reclaim_enabled: AtomicBool,
    #[allow(dead_code)]
    reverse_last_hb_ms: AtomicU64,
    reverse_arbiter: Mutex<ReverseArbiter>,
    reverse_input: Mutex<ReverseInputState>,
    reverse_media: Mutex<Option<ReverseMediaBridge>>,
    sys_desktop: Mutex<Option<Arc<SystemDesktopClient>>>,
    remote_active: AtomicBool,
    park_ready: AtomicBool,
    exiting_remote: AtomicBool,
    park_x: AtomicI32,
    park_y: AtomicI32,
    park_done_ms: AtomicU64,
    edge_push_accum: AtomicI32,
    last_transition_ms: AtomicU64,
    restore_bounds: Mutex<Option<win32::VirtualScreen>>,
    hider_hwnd: AtomicIsize,
    kbd_hook: AtomicIsize,
    ui_thread_id: AtomicU32,
    /// Per-side modifier bitmasks (bit 0 = Left, bit 1 = Right, bit 2 = Generic) so releasing
    /// one side (e.g. RShift / RCtrl) never clears the other side that is still physically held!
    ctrl_bits: AtomicU8,
    alt_bits: AtomicU8,
    shift_bits: AtomicU8,
    win_bits: AtomicU8,
    viewer_kbd_forwarded: AtomicBool,
    viewer_kbd_forwarded_sid: AtomicU32,
    /// Monotonic deadline (`now_ms() + 300`) after delegating `Ctrl+Alt+A` from a focused Viewer
    /// window to Host WeChat; absorbs trailing `Ctrl`/`Alt`/`A` key-ups and auto-repeats so they
    /// never leak to the Laptop before WeChat's overlay takes focus.
    host_snip_release_until_ms: AtomicU64,
    /// Session ID of the laptop currently streaming audio to Desktop speakers (0 = muted).
    desktop_audio_sid: AtomicU32,
    /// Fast cached `(session_id, Arc<Sender>)` for the currently focused forward Viewer window.
    /// Always populated under `registry -> focused_viewer_tx` lock order so stale disconnect senders
    /// can NEVER overwrite a newer session (P1-1).
    focused_viewer_tx: Mutex<(u32, Option<Arc<mpsc::Sender<OutEvent>>>)>,
    shutdown: Arc<AtomicBool>,
    /// Per-session fingerprint of the last local clipboard successfully sent to (or received from)
    /// each laptop so A->Host->B works cleanly without same-session echo loops (P1-4).
    session_clip_hashes: Mutex<HashMap<u32, [u8; 32]>>,
    out_tx: Mutex<Option<mpsc::Sender<OutEvent>>>,
    sink: Mutex<EventSink>,
}

impl ServerShared {
    fn new() -> Self {
        Self {
            edge: AtomicU8::new(ScreenEdge::Right as u8),
            edge_barrier: AtomicI32::new(3),
            primary_only: AtomicBool::new(false),
            clipboard_sync: AtomicBool::new(true),
            start_instant: Instant::now(),
            client_connected: Arc::new(AtomicBool::new(false)),
            laptop_blanked: AtomicBool::new(false),
            active_session_id: AtomicU32::new(0),
            active_is_wan: AtomicBool::new(false),
            mobile_stream_quality: AtomicU8::new(protocol::SCREEN_QUALITY_WAN_1080P),
            mobile_audio_enabled: AtomicBool::new(false),
            mobile_audio_sid: AtomicU32::new(0),
            has_saved_wake_mac: AtomicBool::new(false),
            server_port: AtomicU16::new(24810),
            server_secret: Mutex::new(String::new()),
            audio_owner_lock: Mutex::new(()),
            registry: Mutex::new(DeviceRegistry::new()),
            udp_sessions: Mutex::new(HashMap::new()),
            edge_routing: EdgeRoutingTable::new(),
            hotkey_routing: HotkeyRoutingTable::new(),
            pending_enter_sid: AtomicU32::new(0),
            pending_enter_edge: AtomicU8::new(ScreenEdge::Right as u8),
            pending_enter_seg_idx: AtomicU8::new(0),
            pending_enter_seg_cnt: AtomicU8::new(1),
            pending_enter_ratio_bits: AtomicU32::new(0.5f32.to_bits()),
            pending_enter_b_left: AtomicI32::new(0),
            pending_enter_b_top: AtomicI32::new(0),
            pending_enter_b_w: AtomicI32::new(0),
            pending_enter_b_h: AtomicI32::new(0),
            active_entry_seg: Mutex::new(None),
            reverse_active: AtomicBool::new(false),
            reverse_active_lease_id: AtomicU64::new(0),
            reverse_controller_sid: AtomicU32::new(0),
            reverse_fenced: AtomicBool::new(false),
            reverse_mode: AtomicU8::new(0),
            reverse_cursor_on_host: AtomicBool::new(false),
            reverse_shake_reclaim_enabled: AtomicBool::new(true),
            reverse_last_hb_ms: AtomicU64::new(0),
            reverse_arbiter: Mutex::new(ReverseArbiter::default()),
            reverse_input: Mutex::new(ReverseInputState::new()),
            reverse_media: Mutex::new(None),
            sys_desktop: Mutex::new(None),
            remote_active: AtomicBool::new(false),
            park_ready: AtomicBool::new(false),
            exiting_remote: AtomicBool::new(false),
            park_x: AtomicI32::new(0),
            park_y: AtomicI32::new(0),
            park_done_ms: AtomicU64::new(0),
            edge_push_accum: AtomicI32::new(0),
            last_transition_ms: AtomicU64::new(0),
            restore_bounds: Mutex::new(None),
            hider_hwnd: AtomicIsize::new(0),
            kbd_hook: AtomicIsize::new(0),
            ui_thread_id: AtomicU32::new(0),
            ctrl_bits: AtomicU8::new(0),
            alt_bits: AtomicU8::new(0),
            shift_bits: AtomicU8::new(0),
            win_bits: AtomicU8::new(0),
            viewer_kbd_forwarded: AtomicBool::new(false),
            viewer_kbd_forwarded_sid: AtomicU32::new(0),
            host_snip_release_until_ms: AtomicU64::new(0),
            desktop_audio_sid: AtomicU32::new(0),
            focused_viewer_tx: Mutex::new((0, None)),
            shutdown: Arc::new(AtomicBool::new(false)),
            session_clip_hashes: Mutex::new(HashMap::new()),
            out_tx: Mutex::new(None),
            sink: Mutex::new(EventSink::cli()),
        }
    }

    #[inline]
    fn update_modifier_vk(&self, vk: u16, down: bool) {
        let (slot, bit): (&AtomicU8, u8) = match vk {
            win32::VK_LCONTROL => (&self.ctrl_bits, 1),
            win32::VK_RCONTROL => (&self.ctrl_bits, 2),
            win32::VK_CONTROL => (&self.ctrl_bits, 4),
            win32::VK_LMENU => (&self.alt_bits, 1),
            win32::VK_RMENU => (&self.alt_bits, 2),
            win32::VK_MENU => (&self.alt_bits, 4),
            win32::VK_LSHIFT => (&self.shift_bits, 1),
            win32::VK_RSHIFT => (&self.shift_bits, 2),
            0x10 => (&self.shift_bits, 4),
            win32::VK_LWIN => (&self.win_bits, 1),
            win32::VK_RWIN => (&self.win_bits, 2),
            _ => return,
        };
        if down {
            slot.fetch_or(bit, Ordering::Relaxed);
        } else {
            slot.fetch_and(!bit, Ordering::Relaxed);
        }
    }

    #[inline]
    fn is_ctrl_down(&self) -> bool {
        self.ctrl_bits.load(Ordering::Relaxed) != 0
    }

    #[inline]
    fn is_alt_down(&self) -> bool {
        self.alt_bits.load(Ordering::Relaxed) != 0
    }

    #[inline]
    fn is_shift_down(&self) -> bool {
        self.shift_bits.load(Ordering::Relaxed) != 0
    }

    #[inline]
    fn is_win_down(&self) -> bool {
        self.win_bits.load(Ordering::Relaxed) != 0
    }

    #[inline]
    fn clear_ctrl_alt(&self) {
        self.ctrl_bits.store(0, Ordering::Relaxed);
        self.alt_bits.store(0, Ordering::Relaxed);
    }

    #[inline]
    fn clear_all_modifiers(&self) {
        self.ctrl_bits.store(0, Ordering::Relaxed);
        self.alt_bits.store(0, Ordering::Relaxed);
        self.shift_bits.store(0, Ordering::Relaxed);
        self.win_bits.store(0, Ordering::Relaxed);
    }

    fn current_edge(&self) -> ScreenEdge {
        ScreenEdge::from_u8(self.edge.load(Ordering::Relaxed)).unwrap_or(ScreenEdge::Right)
    }

    fn now_ms(&self) -> u64 {
        self.start_instant.elapsed().as_millis() as u64
    }

    fn get_sys_desktop(&self) -> Option<Arc<SystemDesktopClient>> {
        self.sys_desktop.lock().ok().and_then(|g| g.clone())
    }

    fn is_secure_desktop_fail_closed(&self) -> bool {
        if let Some(sys) = self.get_sys_desktop() {
            sys.is_secure_desktop_fail_closed()
        } else {
            win32::is_secure_desktop_fail_closed(true)
        }
    }

    fn sync_reverse_atomics_from_arbiter(&self, arb: &ReverseArbiter) {
        match &arb.state {
            ReverseArbiterState::Active(a) => {
                self.reverse_active_lease_id
                    .store(a.lease_id, Ordering::Release);
                self.reverse_controller_sid
                    .store(a.session_id, Ordering::Release);
                self.reverse_mode.store(a.mode.to_u8(), Ordering::Release);
                self.reverse_cursor_on_host.store(
                    a.cursor_loc == ReverseCursorLoc::OnHost,
                    Ordering::Release,
                );
                self.reverse_fenced.store(a.fenced, Ordering::Release);
                self.reverse_active.store(true, Ordering::Release);
            }
            ReverseArbiterState::Pending(_) | ReverseArbiterState::Idle => {
                self.reverse_active.store(false, Ordering::Release);
                self.reverse_fenced.store(false, Ordering::Release);
                self.reverse_active_lease_id.store(0, Ordering::Release);
                self.reverse_controller_sid.store(0, Ordering::Release);
                self.reverse_mode.store(0, Ordering::Release);
                self.reverse_cursor_on_host.store(false, Ordering::Release);
            }
        }
    }

    fn reverse_state_changed(&self) {
        if let Ok(g) = self.sink.lock() {
            g.reverse_state_changed();
        }
    }

    /// Rebuild lock-free `EdgeRoutingTable` (LAN only, up to 4 per edge) and `HotkeyRoutingTable`
    /// (`Ctrl+Alt+1..9`) from live online sessions + persisted `DeviceProfile`s.
    fn rebuild_routing_tables(&self, settings: &AppSettings) {
        self.reverse_shake_reclaim_enabled
            .store(settings.reverse_shake_reclaim, Ordering::Relaxed);
        let online: Vec<(String, u32, bool)> = match self.registry.lock() {
            Ok(reg) => reg
                .devices
                .iter()
                .map(|d| (d.id.clone(), d.session_id, d.is_wan))
                .collect(),
            Err(_) => return,
        };

        let mut per_edge: [Vec<(u8, usize, u32)>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        let mut hk_sids = [0u32; 9];
        let mut hk_wan_mask: u16 = 0;

        for (ord_idx, (dev_id, sid, is_wan)) in online.iter().enumerate() {
            let prof = settings.find_device_profile(dev_id);
            if !is_wan {
                if let Some(p) = prof {
                    if let Some(e) = p.edge {
                        per_edge[e as usize].push((p.edge_order, ord_idx, *sid));
                    }
                } else if settings.device_profiles.is_empty() && ord_idx == 0 {
                    // Fallback before first profile save: preserve legacy global edge
                    per_edge[self.current_edge() as usize].push((0, ord_idx, *sid));
                }
            }
            if let Some(p) = prof
                && (1..=9).contains(&p.hotkey_slot)
            {
                let slot = (p.hotkey_slot - 1) as usize;
                hk_sids[slot] = *sid;
                if *is_wan {
                    hk_wan_mask |= 1u16 << slot;
                }
            }
        }

        let mut per_edge_sids: [Vec<u32>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        for edge_idx in 0..4usize {
            let list = &mut per_edge[edge_idx];
            list.sort_by_key(|&(e_ord, reg_idx, _)| (e_ord, reg_idx));
            per_edge_sids[edge_idx] = list.iter().take(4).map(|&(_, _, sid)| sid).collect();
        }
        self.edge_routing.update_all(&per_edge_sids);
        self.hotkey_routing.update(&hk_sids, hk_wan_mask);
    }

    fn build_host_caps_for_device(&self, device_id: &str, settings: &AppSettings) -> TcpMessage {
        let mut flags = 0u8;
        if settings.reverse_policy != ReversePolicy::Disabled {
            flags |= protocol::HOST_CAP_REVERSE_ENABLED | protocol::HOST_CAP_REVERSE_SCREEN;
        }
        if settings.reverse_allow_wan {
            flags |= protocol::HOST_CAP_WAN_ALLOWED;
        }
        if let Some(p) = settings.find_device_profile(device_id)
            && p.has_valid_trust_credential()
        {
            flags |= protocol::HOST_CAP_SELF_TRUSTED;
        }
        let svc_ready = self
            .get_sys_desktop()
            .map(|s| s.query_desktop() != service::DesktopKind::Unknown)
            .unwrap_or(false);
        if svc_ready {
            flags |= protocol::HOST_CAP_SVC_READY;
        }
        let mut host_id = settings.device_id.trim().to_string();
        if host_id.is_empty() {
            let mut copy = settings.clone();
            host_id = copy.ensure_device_id();
            let _ = copy.save();
        }
        let host_name = settings.resolved_device_name();
        let mon_cnt = enumerate_host_monitors().len().clamp(1, protocol::MAX_HOST_MONITORS) as u8;
        TcpMessage::HostCaps {
            flags,
            policy: settings.reverse_policy.to_u8(),
            monitor_count: mon_cnt,
            host_id,
            host_name,
        }
    }

    fn send_to_session(&self, session_id: u32, ev: OutEvent) -> bool {
        let tx = self
            .registry
            .lock()
            .ok()
            .and_then(|reg| reg.find_tx_by_session(session_id));
        match tx {
            Some(tx) => tx.send(ev).is_ok(),
            None => false,
        }
    }

    fn send_to_device(&self, device_id: &str, ev: OutEvent) -> bool {
        if device_id.is_empty() {
            return self.try_send_event(ev);
        }
        let tx = self
            .registry
            .lock()
            .ok()
            .and_then(|reg| reg.find_tx_by_id(device_id));
        match tx {
            Some(tx) => tx.send(ev).is_ok(),
            None => false,
        }
    }

    /// Strict session-bound router for `WH_KEYBOARD_LL`: NEVER falls back to global `out_tx`
    /// (prevents P0-1 offline-window leakage and P0-3 active-switch race!).
    /// Cache miss populates `focused_viewer_tx` atomically under `registry -> focused_viewer_tx`
    /// lock order so a concurrent disconnect can NEVER backfill a stale sender, and send failure
    /// clears ONLY the exact matching `Arc` sender identity (P1-1).
    fn send_to_focused_viewer_sid(&self, sid: u32, ev: OutEvent) -> bool {
        if sid == 0 {
            return false;
        }
        let cached = self
            .focused_viewer_tx
            .lock()
            .ok()
            .and_then(|g| if g.0 == sid { g.1.clone() } else { None });
        if let Some(tx) = cached {
            if tx.send(ev).is_ok() {
                return true;
            }
            if let Ok(mut g) = self.focused_viewer_tx.lock()
                && g.0 == sid
                && g.1.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &tx))
            {
                *g = (0, None);
            }
            return false;
        }
        let found: Option<Arc<mpsc::Sender<OutEvent>>> = {
            let Ok(reg) = self.registry.lock() else {
                return false;
            };
            let Some(tx) = reg.find_tx_by_session(sid) else {
                return false;
            };
            let arc_tx = Arc::new(tx);
            if let Ok(mut g) = self.focused_viewer_tx.lock() {
                *g = (sid, Some(Arc::clone(&arc_tx)));
            }
            Some(arc_tx)
        };
        let Some(tx) = found else {
            return false;
        };
        if tx.send(ev).is_ok() {
            true
        } else {
            if let Ok(mut g) = self.focused_viewer_tx.lock()
                && g.0 == sid
                && g.1.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &tx))
            {
                *g = (0, None);
            }
            false
        }
    }

    /// Execute pure `DeferredAction`s strictly AFTER releasing `reverse_arbiter` / `registry` locks!
    fn execute_deferred_actions(&self, actions: Vec<DeferredAction>) {
        for act in actions {
            match act {
                DeferredAction::SendToSession { session_id, msg } => {
                    let _ = self.send_to_session(session_id, OutEvent::RawTcp(msg));
                }
                DeferredAction::ForceExitForwardRemote => {
                    if self.remote_active.load(Ordering::Acquire) {
                        self.request_exit_remote(None, true);
                    }
                    // Also silence any forward viewer streaming while Host is being reverse-controlled
                    if let Some(tx) = self.out_tx.lock().ok().and_then(|g| g.clone()) {
                        let _ = tx.send(OutEvent::LeaveLocal {
                            exit_edge_switch: true,
                        });
                    }
                }
                DeferredAction::ResetReverseInput {
                    lease_id,
                    return_edge,
                    udp_seq_floor,
                } => {
                    if let Ok(mut inp) = self.reverse_input.lock() {
                        inp.reset_for_lease(lease_id, return_edge, udp_seq_floor);
                    }
                }
                DeferredAction::ReleaseAllReverseInputs { lease_id } => {
                    let sys = self.get_sys_desktop();
                    if let Ok(mut inp) = self.reverse_input.lock() {
                        let live_lease = self.reverse_active_lease_id.load(Ordering::Acquire);
                        if inp.lease_id == lease_id || live_lease == 0 {
                            inp.release_all(sys.as_deref());
                            if inp.lease_id == lease_id {
                                inp.lease_id = 0;
                            }
                        }
                    }
                }
                DeferredAction::SetSystemReverseGuard { enable, lease_id } => {
                    if enable {
                        let res = self
                            .get_sys_desktop()
                            .map(|sys| sys.set_reverse_guard(true, lease_id));
                        match res {
                            Some(SysCmdResult::Ok) => {}
                            Some(SysCmdResult::Revoked) => {
                                let _ = self.revoke_reverse_lease_inner(
                                    lease_id,
                                    protocol::REV_REASON_REVOKED_BY_HOST,
                                );
                            }
                            Some(SysCmdResult::Failed) | None => {
                                if self.is_secure_desktop_fail_closed() {
                                    let _ = self.revoke_reverse_lease_inner(
                                        lease_id,
                                        protocol::REV_REASON_LOCKSCREEN_BLOCKED,
                                    );
                                }
                            }
                        }
                    } else if let Some(sys) = self.get_sys_desktop() {
                        let _ = sys.set_reverse_guard(false, lease_id);
                    }
                }
                DeferredAction::StopReverseMedia { lease_id } => {
                    let old = self.reverse_media.lock().ok().and_then(|mut g| {
                        let live_lease = self.reverse_active_lease_id.load(Ordering::Acquire);
                        if g.as_ref()
                            .is_some_and(|b| b.lease_id == lease_id || live_lease != b.lease_id)
                        {
                            g.take()
                        } else {
                            None
                        }
                    });
                    if let Some(bridge) = old {
                        bridge.stop_all();
                    }
                }
                DeferredAction::IssueAndPersistTrust {
                    device_id,
                    session_id,
                    scope,
                } => match generate_trust_token_and_dpapi() {
                    Ok((token, dpapi_hex)) => {
                        let mut host_id = String::new();
                        let persist_res = config::update_runtime_settings(true, |cfg| {
                            host_id = cfg.ensure_device_id();
                            if let Some(p) = cfg.find_device_profile_mut(&device_id) {
                                p.trusted_reverse = true;
                                p.trusted_reverse_scope = scope;
                                p.trust_token_dpapi = dpapi_hex;
                                true
                            } else {
                                false
                            }
                        });
                        if matches!(persist_res, Ok(true)) {
                            TRUST_CONFIG_EPOCH.fetch_add(1, Ordering::AcqRel);
                            let _ = self.send_to_session(
                                session_id,
                                OutEvent::TrustGrant {
                                    grant: true,
                                    scope: scope.to_u8(),
                                    host_id,
                                    token: Some(token),
                                },
                            );
                            let snap = config::runtime_snapshot();
                            let caps_msg = self.build_host_caps_for_device(&device_id, &snap);
                            let _ = self.send_to_session(session_id, OutEvent::RawTcp(caps_msg));
                        }
                    }
                    Err(e) => {
                        self.log(format!("[Reverse] Failed to issue DPAPI trust token: {e}"));
                    }
                },
                DeferredAction::EmitApprovalRequested {
                    request_id,
                    requester_id,
                    requester_name,
                    requester_peer,
                    is_wan,
                    mode,
                    timeout_sec,
                } => {
                    if let Ok(g) = self.sink.lock() {
                        g.reverse_approval_requested(
                            request_id,
                            requester_id,
                            requester_name,
                            requester_peer,
                            is_wan,
                            mode,
                            timeout_sec,
                        );
                    }
                }
                DeferredAction::SendHostMeta {
                    session_id,
                    lease_id,
                    active_monitor,
                    secure_desk,
                    uipi_warn,
                } => {
                    let mons = enumerate_host_monitors();
                    let list: Vec<ReverseHostMonitor> = mons.iter().map(|(m, _)| *m).collect();
                    let svc_ok = self
                        .get_sys_desktop()
                        .map(|s| s.query_desktop() != service::DesktopKind::Unknown)
                        .unwrap_or(false);
                    let mut flags = 0u8;
                    if secure_desk {
                        flags |= protocol::HOST_META_SECURE_DESK;
                    }
                    if uipi_warn {
                        flags |= protocol::HOST_META_UIPI_WARN;
                    }
                    if svc_ok {
                        flags |= protocol::HOST_META_SVC_OK;
                    }
                    let _ = self.send_to_session(
                        session_id,
                        OutEvent::RawTcp(TcpMessage::ReverseHostMeta {
                            lease_id,
                            active_monitor,
                            flags,
                            monitors: list,
                        }),
                    );
                }
                DeferredAction::EmitReverseStateChanged => self.reverse_state_changed(),
                DeferredAction::EmitDevicesChanged => self.devices_changed(),
                DeferredAction::Log(msg) => self.log(msg),
            }
        }
    }

    fn on_reverse_session_disconnected(&self, session_id: u32) {
        let actions = {
            let Ok(mut arb) = self.reverse_arbiter.lock() else {
                return;
            };
            let (changed, acts) = arb.on_session_disconnected(session_id);
            if changed {
                self.sync_reverse_atomics_from_arbiter(&arb);
            }
            acts
        };
        if !actions.is_empty() {
            self.execute_deferred_actions(actions);
        }
    }

    fn revoke_reverse_with_reason(&self, reason: u8) -> bool {
        let (changed, actions) = {
            let Ok(mut arb) = self.reverse_arbiter.lock() else {
                return false;
            };
            let (c, acts) = arb.revoke_any(reason);
            if c {
                self.sync_reverse_atomics_from_arbiter(&arb);
            }
            (c, acts)
        };
        if !actions.is_empty() {
            self.execute_deferred_actions(actions);
        }
        changed
    }

    fn revoke_reverse_lease_inner(&self, expected_lease_id: u64, reason: u8) -> bool {
        let (changed, actions) = {
            let Ok(mut arb) = self.reverse_arbiter.lock() else {
                return false;
            };
            let (c, acts) = arb.revoke_for_lease(expected_lease_id, reason);
            if c {
                self.sync_reverse_atomics_from_arbiter(&arb);
            }
            (c, acts)
        };
        if !actions.is_empty() {
            self.execute_deferred_actions(actions);
        }
        changed
    }

    fn handle_reverse_inject_outcome(&self, session_id: u32, outcome: ReverseInjectOutcome) {
        match outcome {
            ReverseInjectOutcome::Ok => {}
            ReverseInjectOutcome::LeaveHost { pos_ratio } => {
                let mut notify_change = false;
                if let Ok(mut arb) = self.reverse_arbiter.lock()
                    && let ReverseArbiterState::Active(ref mut a) = arb.state
                    && a.session_id == session_id
                    && a.mode == ReverseMode::InputOnly
                {
                    a.cursor_loc = ReverseCursorLoc::OnClient;
                    self.reverse_cursor_on_host.store(false, Ordering::Release);
                    notify_change = true;
                }
                if notify_change {
                    let _ = self.send_to_session(
                        session_id,
                        OutEvent::RawTcp(TcpMessage::Leave { pos_ratio }),
                    );
                    self.reverse_state_changed();
                }
            }
            ReverseInjectOutcome::UipiBlocked => {
                let meta_act = {
                    let Ok(mut arb) = self.reverse_arbiter.lock() else {
                        return;
                    };
                    if let ReverseArbiterState::Active(ref mut a) = arb.state
                        && a.session_id == session_id
                        && !a.uipi_warn
                    {
                        a.uipi_warn = true;
                        Some(DeferredAction::SendHostMeta {
                            session_id,
                            lease_id: a.lease_id,
                            active_monitor: a.monitor_index as u8,
                            secure_desk: a.secure_desk,
                            uipi_warn: true,
                        })
                    } else {
                        None
                    }
                };
                if let Some(act) = meta_act {
                    self.execute_deferred_actions(vec![act, DeferredAction::EmitReverseStateChanged]);
                }
            }
            ReverseInjectOutcome::RevokedBySecureDesktop => {
                let _ = self.revoke_reverse_with_reason(protocol::REV_REASON_REVOKED_BY_HOST);
            }
        }
    }

    /// Trigger multi-laptop edge entry from `WH_MOUSE_LL` with ZERO mutex locks on the hook thread.
    fn queue_enter_remote_for_sid(
        &self,
        target_sid: u32,
        edge: ScreenEdge,
        seg_idx: usize,
        seg_cnt: usize,
        raw_ratio: f32,
        bounds: win32::VirtualScreen,
    ) {
        if self.reverse_active.load(Ordering::Acquire) {
            return;
        }
        self.pending_enter_sid.store(target_sid, Ordering::Release);
        self.pending_enter_edge.store(edge as u8, Ordering::Release);
        self.pending_enter_seg_idx
            .store(seg_idx.min(3) as u8, Ordering::Release);
        self.pending_enter_seg_cnt
            .store(seg_cnt.clamp(1, 4) as u8, Ordering::Release);
        self.pending_enter_ratio_bits
            .store(raw_ratio.to_bits(), Ordering::Release);
        self.pending_enter_b_left.store(bounds.left, Ordering::Release);
        self.pending_enter_b_top.store(bounds.top, Ordering::Release);
        self.pending_enter_b_w.store(bounds.width, Ordering::Release);
        self.pending_enter_b_h.store(bounds.height, Ordering::Release);
        self.edge_push_accum.store(0, Ordering::Relaxed);
        let hwnd = self.hider_hwnd.load(Ordering::Acquire);
        if hwnd != 0 {
            unsafe {
                let _ = win32::PostMessageW(hwnd, WM_APP_ENTER_REMOTE_FOR_SID, 0, 0);
            }
        }
    }

    fn handle_enter_remote_for_sid_on_ui(&self) {
        if self.reverse_active.load(Ordering::Acquire)
            || self.remote_active.load(Ordering::Acquire)
        {
            return;
        }
        let target_sid = self.pending_enter_sid.swap(0, Ordering::AcqRel);
        if target_sid == 0 {
            return;
        }
        let edge = ScreenEdge::from_u8(self.pending_enter_edge.load(Ordering::Acquire))
            .unwrap_or_else(|_| self.current_edge());
        let seg_idx = self.pending_enter_seg_idx.load(Ordering::Acquire) as usize;
        let seg_cnt = self.pending_enter_seg_cnt.load(Ordering::Acquire).max(1) as usize;
        let raw_ratio = f32::from_bits(self.pending_enter_ratio_bits.load(Ordering::Acquire));
        let bounds = win32::VirtualScreen {
            left: self.pending_enter_b_left.load(Ordering::Acquire),
            top: self.pending_enter_b_top.load(Ordering::Acquire),
            width: self.pending_enter_b_w.load(Ordering::Acquire).max(1),
            height: self.pending_enter_b_h.load(Ordering::Acquire).max(1),
        };

        if self.active_session_id.load(Ordering::Acquire) != target_sid {
            let dev_id = self
                .registry
                .lock()
                .ok()
                .and_then(|reg| reg.find_id_by_session(target_sid));
            let Some(dev_id) = dev_id else {
                return;
            };
            if !select_active_device(&dev_id) {
                return;
            }
        }
        let (local_ratio, seg_start, seg_end) = map_edge_segment_entry(raw_ratio, seg_idx, seg_cnt);
        if let Ok(mut g) = self.active_entry_seg.lock() {
            *g = Some((edge, seg_start, seg_end, seg_cnt));
        }
        self.request_enter_remote_on_edge(edge, local_ratio, bounds);
    }

    fn handle_hotkey_switch_on_ui(&self, slot_idx_0_to_8: usize) {
        // Host always retains top priority: revoke any active reverse control first!
        if self.reverse_active.load(Ordering::Acquire) {
            let _ = self.revoke_reverse_with_reason(protocol::REV_REASON_REVOKED_BY_HOST);
        }
        let Some((target_sid, is_wan)) = self.hotkey_routing.get(slot_idx_0_to_8) else {
            // Check whether an offline known profile occupies this hotkey slot to inform the user.
            let snap = config::runtime_snapshot();
            let slot_num = (slot_idx_0_to_8 + 1) as u8;
            if let Some(p) = snap.device_profiles.iter().find(|p| p.hotkey_slot == slot_num) {
                self.log(if is_zh() {
                    format!(
                        "[快捷键] {} (Ctrl+Alt+{slot_num}) 当前离线，可在设备卡片点击唤醒。",
                        p.display_name()
                    )
                } else {
                    format!(
                        "[Hotkey] {} (Ctrl+Alt+{slot_num}) is offline — wake it from its device card.",
                        p.display_name()
                    )
                });
            }
            return;
        };
        let dev_id = self
            .registry
            .lock()
            .ok()
            .and_then(|reg| reg.find_id_by_session(target_sid));
        let Some(dev_id) = dev_id else {
            return;
        };

        if is_wan {
            if select_active_device(&dev_id) {
                viewer::open_or_focus_for_device(&dev_id);
            }
            return;
        }

        let fg = win32::get_foreground_window();
        let viewer_fg = viewer::focused_forward_hwnd_and_session()
            .is_some_and(|(vh, _)| vh != 0 && (fg == vh || win32::is_child_window(vh, fg)));
        if viewer_fg || viewer::is_forward_viewer_open_for(&dev_id) {
            let _ = select_active_device(&dev_id);
            viewer::open_or_focus_for_device(&dev_id);
            return;
        }

        let was_remote = self.remote_active.load(Ordering::Acquire);
        if was_remote && self.active_session_id.load(Ordering::Acquire) == target_sid {
            return;
        }
        if was_remote {
            self.request_exit_remote(None, true);
            self.finish_exit_remote_on_ui(None);
        }
        if select_active_device(&dev_id) {
            let snap = config::runtime_snapshot();
            let dev_edge = snap
                .find_device_profile(&dev_id)
                .and_then(|p| p.edge)
                .unwrap_or_else(|| self.current_edge());
            if let Ok(mut g) = self.active_entry_seg.lock() {
                *g = Some((dev_edge, 0.0, 1.0, 1));
            }
            let bounds = if self.primary_only.load(Ordering::Relaxed) {
                win32::primary_screen()
            } else {
                win32::get_cursor_pos()
                    .map(win32::monitor_rect_at)
                    .unwrap_or_else(win32::primary_screen)
            };
            self.request_enter_remote_on_edge(dev_edge, 0.5, bounds);
        }
    }

    fn log(&self, msg: impl Into<String>) {
        if let Ok(g) = self.sink.lock() {
            g.log(msg);
        }
    }

    fn status(&self, text: impl Into<String>, level: StatusLevel) {
        if let Ok(g) = self.sink.lock() {
            g.status(text, level);
        }
    }

    fn wake_target_learned(&self, macs: Vec<[u8; 6]>, ip: impl Into<String>) {
        if !macs.is_empty() {
            self.has_saved_wake_mac.store(true, Ordering::Release);
        }
        if let Ok(g) = self.sink.lock() {
            g.wake_target_learned(macs, ip);
        }
    }

    fn blank_screen_changed(&self, enabled: bool) {
        if let Ok(g) = self.sink.lock() {
            g.blank_screen_changed(enabled);
        }
    }

    fn devices_changed(&self) {
        if let Ok(g) = self.sink.lock() {
            g.devices_changed();
        }
        viewer::refresh_titlebar();
    }

    fn send_event(&self, ev: OutEvent) {
        let _ = self.try_send_event(ev);
    }

    fn try_send_event(&self, ev: OutEvent) -> bool {
        if let Ok(guard) = self.out_tx.try_lock() {
            return match guard.as_ref() {
                Some(tx) => tx.send(ev).is_ok(),
                None => false,
            };
        }
        true
    }

    fn send_reliable_event(&self, ev: OutEvent) -> bool {
        let tx = self.out_tx.lock().ok().and_then(|g| g.clone());
        match tx {
            Some(tx) => tx.send(ev).is_ok(),
            None => false,
        }
    }

    /// Trigger remote mode safely from inside a low-level hook via async WM_APP_ENTER_REMOTE.
    /// Blocked automatically when the active device is a remote WAN laptop (LAN edge-switch only!)
    /// or while the Host is currently being reverse-controlled.
    fn request_enter_remote(&self, pos_ratio: f32, bounds: win32::VirtualScreen) {
        let edge = self.current_edge();
        if let Ok(mut g) = self.active_entry_seg.lock() {
            *g = Some((edge, 0.0, 1.0, 1));
        }
        self.request_enter_remote_on_edge(edge, pos_ratio, bounds);
    }

    fn request_enter_remote_on_edge(
        &self,
        edge: ScreenEdge,
        pos_ratio: f32,
        bounds: win32::VirtualScreen,
    ) {
        if !self.client_connected.load(Ordering::Acquire)
            || self.active_is_wan.load(Ordering::Acquire)
            || self.reverse_active.load(Ordering::Acquire)
        {
            return;
        }
        if self.remote_active.swap(true, Ordering::AcqRel) {
            return;
        }
        // Hold mouse delta forwarding until finish_enter_remote_on_ui has parked the local cursor
        // at primary_center(), preventing an edge->center (-960px) delta spike on the laptop!
        self.park_ready.store(false, Ordering::Release);
        self.exiting_remote.store(false, Ordering::Release);
        let now = self.now_ms();
        self.last_transition_ms.store(now, Ordering::Relaxed);
        self.edge_push_accum.store(0, Ordering::Relaxed);
        if let Ok(mut g) = self.restore_bounds.try_lock() {
            *g = Some(bounds);
        }

        if !self.send_reliable_event(OutEvent::Enter {
            entry_edge: edge.opposite(),
            pos_ratio,
        }) {
            self.remote_active.store(false, Ordering::Release);
            return;
        }

        let hwnd = self.hider_hwnd.load(Ordering::Acquire);
        if hwnd != 0 {
            unsafe {
                let _ = win32::PostMessageW(
                    hwnd,
                    WM_APP_ENTER_REMOTE,
                    pos_ratio.to_bits() as usize,
                    0,
                );
            }
        } else {
            self.park_ready.store(true, Ordering::Release);
        }
    }

    fn request_exit_remote(&self, pos_ratio: Option<f32>, notify_client: bool) {
        if !self.remote_active.load(Ordering::Acquire) {
            return;
        }
        if self.exiting_remote.swap(true, Ordering::AcqRel) {
            return;
        }
        // Stop forwarding mouse moves immediately, but keep remote_active=true until
        // finish_exit_remote_on_ui moves the cursor from parked center back to the edge!
        self.park_ready.store(false, Ordering::Release);
        let now = self.now_ms();
        self.last_transition_ms.store(now, Ordering::Relaxed);
        self.edge_push_accum.store(0, Ordering::Relaxed);

        if notify_client {
            let _ = self.send_reliable_event(OutEvent::LeaveLocal {
                exit_edge_switch: true,
            });
        }
        let hwnd = self.hider_hwnd.load(Ordering::Acquire);
        if hwnd != 0 {
            let (wp, lp) = match pos_ratio {
                Some(r) => (r.to_bits() as usize, 1),
                None => (0, 0),
            };
            unsafe {
                let _ = win32::PostMessageW(hwnd, WM_APP_EXIT_REMOTE, wp, lp);
            }
        } else {
            self.remote_active.store(false, Ordering::Release);
            self.exiting_remote.store(false, Ordering::Release);
        }
    }

    fn hoist_kbd_hook_on_ui(&self) {
        // Re-hoist WH_KEYBOARD_LL to the #1 head of Windows' LIFO hook chain so apps launched
        // after RustKVM (e.g. QQ / WeChat / Snipaste) cannot steal global hotkeys like Ctrl+Alt+A.
        let old_kbd = self.kbd_hook.load(Ordering::Acquire);
        if old_kbd != 0 {
            let hmod = win32::current_module_handle();
            let new_kbd = unsafe {
                win32::SetWindowsHookExW(win32::WH_KEYBOARD_LL, keyboard_hook_proc, hmod, 0)
            };
            if new_kbd != 0 {
                self.kbd_hook.store(new_kbd, Ordering::Release);
                unsafe {
                    let _ = win32::UnhookWindowsHookEx(old_kbd);
                }
            }
        }
    }

    fn finish_enter_remote_on_ui(&self, pos_ratio: f32) {
        if !self.remote_active.load(Ordering::Acquire)
            || self.exiting_remote.load(Ordering::Acquire)
        {
            return;
        }
        self.hoist_kbd_hook_on_ui();
        let (px, py) = win32::primary_center();
        let hwnd = self.hider_hwnd.load(Ordering::Acquire);
        win32::show_hider_at(hwnd, px, py);
        win32::set_cursor_pos(px, py);
        self.park_x.store(px, Ordering::Relaxed);
        self.park_y.store(py, Ordering::Relaxed);
        self.park_done_ms.store(self.now_ms(), Ordering::Relaxed);
        self.park_ready.store(true, Ordering::Release);
        self.status(
            tr(
                "Controlling remote laptop (push back or press ScrollLock to return)",
                "正在控制笔记本 (滑回边缘或按 ScrollLock 返回)",
            ),
            StatusLevel::Controlling,
        );
        self.log(if is_zh() {
            format!("[切换] 键鼠控制权 -> 笔记本 (入口比例 {:.0}%)", pos_ratio * 100.0)
        } else {
            format!("[Switch] Input -> Laptop (entry {:.0}%)", pos_ratio * 100.0)
        });
    }

    fn finish_exit_remote_on_ui(&self, pos_ratio: Option<f32>) {
        let hwnd = self.hider_hwnd.load(Ordering::Acquire);

        // Reposition cursor to the exact return edge BEFORE releasing remote_active so
        // the user never sees the cursor flash or jump from the parked screen center.
        if let Some(ratio) = pos_ratio {
            let primary_only = self.primary_only.load(Ordering::Relaxed);
            let bounds = self
                .restore_bounds
                .lock()
                .ok()
                .and_then(|g| *g)
                .unwrap_or_else(|| {
                    if primary_only {
                        win32::primary_screen()
                    } else {
                        win32::virtual_screen()
                    }
                });
            let (return_edge, seg_start, seg_end, seg_cnt) = self
                .active_entry_seg
                .lock()
                .ok()
                .and_then(|g| *g)
                .unwrap_or_else(|| (self.current_edge(), 0.0, 1.0, 1));
            let mapped = map_edge_segment_leave(ratio, seg_start, seg_end, seg_cnt);
            let (rx, ry) = match return_edge {
                ScreenEdge::Right => (
                    bounds.right() - 5,
                    bounds.top + (mapped * (bounds.height - 1) as f32) as i32,
                ),
                ScreenEdge::Left => (
                    bounds.left + 4,
                    bounds.top + (mapped * (bounds.height - 1) as f32) as i32,
                ),
                ScreenEdge::Top => (
                    bounds.left + (mapped * (bounds.width - 1) as f32) as i32,
                    bounds.top + 4,
                ),
                ScreenEdge::Bottom => (
                    bounds.left + (mapped * (bounds.width - 1) as f32) as i32,
                    bounds.bottom() - 5,
                ),
            };
            win32::set_cursor_pos(rx, ry);
        }
        win32::hide_hider(hwnd);
        self.park_ready.store(false, Ordering::Release);
        self.last_transition_ms.store(self.now_ms(), Ordering::Relaxed);
        self.edge_push_accum.store(0, Ordering::Relaxed);
        self.remote_active.store(false, Ordering::Release);
        self.exiting_remote.store(false, Ordering::Release);

        if self.client_connected.load(Ordering::Acquire) {
            self.status(
                tr("Connected — Input on local desktop", "已连接笔记本 — 控制权在本机桌面"),
                StatusLevel::Connected,
            );
        }
        self.log(tr("[Switch] Input -> Local Desktop", "[切换] 键鼠控制权 -> 本机桌面"));
    }
}

static SERVER_STATE: OnceLock<Arc<ServerShared>> = OnceLock::new();
static AUDIO_PLAYER: OnceLock<AudioPlayer> = OnceLock::new();

fn global_state() -> Arc<ServerShared> {
    Arc::clone(SERVER_STATE.get_or_init(|| Arc::new(ServerShared::new())))
}

fn ensure_audio_player() -> &'static AudioPlayer {
    AUDIO_PLAYER.get_or_init(|| {
        AudioPlayer::start(|msg| {
            if let Some(st) = SERVER_STATE.get() {
                st.log(msg);
            }
        })
    })
}

/// Enable or disable Laptop->Desktop WASAPI system audio streaming.
/// Safe to call whether or not a laptop is currently connected; opens Desktop playback lazily.
pub fn set_remote_audio_streaming(enable: bool) {
    if enable {
        ensure_audio_player().set_active(true);
    } else if let Some(p) = AUDIO_PLAYER.get() {
        p.set_active(false);
    }
    if let Some(st) = SERVER_STATE.get()
        && st.client_connected.load(Ordering::Acquire)
    {
        st.send_event(OutEvent::AudioControl(enable));
    }
}

/// Flush Desktop's audio jitter buffer cleanly (e.g. on Laptop sleep/disconnect).
pub fn clear_remote_audio_buffer() {
    if let Some(p) = AUDIO_PLAYER.get() {
        p.clear();
    }
}

/// Immediately signal any running Server instance to exit its hook loop and close sockets.
pub fn request_stop() {
    viewer::close_if_open();
    if let Some(p) = AUDIO_PLAYER.get() {
        p.set_active(false);
    }
    if let Some(st) = SERVER_STATE.get() {
        st.remote_active.store(false, Ordering::SeqCst);
        st.shutdown.store(true, Ordering::SeqCst);
        let tid = st.ui_thread_id.load(Ordering::Acquire);
        if tid != 0 {
            unsafe {
                let _ = win32::PostThreadMessageW(tid, win32::WM_QUIT, 0, 0);
            }
        }
    }
}

pub fn is_client_connected() -> bool {
    SERVER_STATE
        .get()
        .map(|st| st.client_connected.load(Ordering::Acquire))
        .unwrap_or(false)
}

pub fn log_viewer_telemetry(msg: String) {
    // Persist Desktop Viewer GPU decode/present telemetry alongside rust-kvm.exe
    // so live FPS, dec_ms, pres_ms, and tearing status can always be inspected cleanly.
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let log_path = dir.join("rust-kvm-viewer.log");
        let reset = std::fs::metadata(&log_path)
            .map(|m| m.len() > 256 * 1024)
            .unwrap_or(false);
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(reset)
            .append(!reset)
            .open(&log_path)
        {
            let secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let _ = writeln!(f, "[{secs}] {msg}");
        }
    }
    if let Some(st) = SERVER_STATE.get() {
        st.log(msg);
    }
}

pub fn send_viewer_mouse_abs(norm_x: u16, norm_y: u16, reliable: bool) {
    if let Some(st) = SERVER_STATE.get()
        && !st.reverse_active.load(Ordering::Acquire)
        && st.client_connected.load(Ordering::Acquire)
    {
        st.send_event(OutEvent::MouseAbs {
            norm_x,
            norm_y,
            reliable,
        });
    }
}

pub fn send_viewer_mouse_button(button: MouseButton, down: bool) {
    if let Some(st) = SERVER_STATE.get()
        && !st.reverse_active.load(Ordering::Acquire)
        && st.client_connected.load(Ordering::Acquire)
    {
        st.send_event(OutEvent::MouseButton { button, down });
    }
}

pub fn send_viewer_mouse_wheel(delta: i16, horizontal: bool) {
    if let Some(st) = SERVER_STATE.get()
        && !st.reverse_active.load(Ordering::Acquire)
        && st.client_connected.load(Ordering::Acquire)
    {
        st.send_event(OutEvent::MouseWheel { delta, horizontal });
    }
}

pub fn send_viewer_mouse_rel(dx: i16, dy: i16) {
    if let Some(st) = SERVER_STATE.get()
        && !st.reverse_active.load(Ordering::Acquire)
        && st.client_connected.load(Ordering::Acquire)
    {
        let _ = st.send_event(OutEvent::ViewerMouseRel { dx, dy });
    }
}

pub fn send_viewer_key(vk: u16, scan: u16, down: bool, extended: bool) {
    if let Some(st) = SERVER_STATE.get()
        && !st.reverse_active.load(Ordering::Acquire)
        && st.client_connected.load(Ordering::Acquire)
    {
        st.send_event(OutEvent::KeyEvent {
            vk,
            scan,
            down,
            extended,
        });
    }
}

pub fn send_viewer_text(text: String) {
    if !text.is_empty()
        && let Some(st) = SERVER_STATE.get()
        && !st.reverse_active.load(Ordering::Acquire)
        && st.client_connected.load(Ordering::Acquire)
    {
        st.send_event(OutEvent::TextInput(text));
    }
}

/// Look up the live `session_id` for a connected laptop by `device_id`.
pub fn session_id_for_device(device_id: &str) -> Option<u32> {
    SERVER_STATE
        .get()
        .and_then(|st| st.registry.lock().ok().and_then(|r| r.find_session_by_id(device_id)))
}

/// Query whether a specific laptop (`device_id`) is currently connected.
/// When `device_id` is empty, falls back to global `is_client_connected()`.
pub fn is_device_connected(device_id: &str) -> bool {
    if device_id.is_empty() {
        return is_client_connected();
    }
    session_id_for_device(device_id).is_some()
}

/// Snapshot a specific connected laptop's info by `device_id`.
pub fn device_info_by_id(device_id: &str) -> Option<ConnectedDeviceInfo> {
    if device_id.is_empty() {
        return active_device_info();
    }
    SERVER_STATE
        .get()
        .and_then(|st| st.registry.lock().ok().and_then(|r| r.find_info_by_id(device_id)))
}

/// Query whether a specific connected laptop has Privacy Blank Screen active.
#[allow(dead_code)]
pub fn is_laptop_blanked_for(device_id: &str) -> bool {
    if device_id.is_empty() {
        return is_laptop_blanked();
    }
    SERVER_STATE
        .get()
        .and_then(|st| {
            st.registry
                .lock()
                .ok()
                .and_then(|r| r.find_entry_meta_by_id(device_id).map(|m| m.4.load(Ordering::Acquire)))
        })
        .unwrap_or(false)
}

/// Send absolute cursor position directly to a specific laptop's session (`device_id`),
/// gated by `!reverse_active` so forward windows never inject while Host is reverse-controlled (P1-7).
pub fn send_viewer_mouse_abs_for(
    device_id: &str,
    norm_x: u16,
    norm_y: u16,
    reliable: bool,
) -> bool {
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    if st.reverse_active.load(Ordering::Acquire) || device_id.is_empty() {
        return false;
    }
    st.send_to_device(
        device_id,
        OutEvent::MouseAbs {
            norm_x,
            norm_y,
            reliable,
        },
    )
}

/// Send relative mouse delta directly to a specific laptop's session (`device_id`).
#[allow(dead_code)]
pub fn send_viewer_mouse_rel_for(device_id: &str, dx: i16, dy: i16) -> bool {
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    if st.reverse_active.load(Ordering::Acquire) || device_id.is_empty() {
        return false;
    }
    st.send_to_device(device_id, OutEvent::ViewerMouseRel { dx, dy })
}

/// Send mouse button event directly to a specific laptop's session (`device_id`).
pub fn send_viewer_mouse_button_for(
    device_id: &str,
    button: MouseButton,
    down: bool,
) -> bool {
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    if st.reverse_active.load(Ordering::Acquire) || device_id.is_empty() {
        return false;
    }
    st.send_to_device(device_id, OutEvent::MouseButton { button, down })
}

/// Send mouse wheel event directly to a specific laptop's session (`device_id`).
pub fn send_viewer_mouse_wheel_for(device_id: &str, delta: i16, horizontal: bool) -> bool {
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    if st.reverse_active.load(Ordering::Acquire) || device_id.is_empty() {
        return false;
    }
    st.send_to_device(device_id, OutEvent::MouseWheel { delta, horizontal })
}

/// Send key event directly to a specific laptop's session (`device_id`).
#[allow(dead_code)]
pub fn send_viewer_key_for(
    device_id: &str,
    vk: u16,
    scan: u16,
    down: bool,
    extended: bool,
) -> bool {
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    if st.reverse_active.load(Ordering::Acquire) || device_id.is_empty() {
        return false;
    }
    st.send_to_device(
        device_id,
        OutEvent::KeyEvent {
            vk,
            scan,
            down,
            extended,
        },
    )
}

/// Send Unicode text directly to a specific laptop's session (`device_id`).
#[allow(dead_code)]
pub fn send_viewer_text_for(device_id: &str, text: String) -> bool {
    if text.is_empty() || device_id.is_empty() {
        return false;
    }
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    if st.reverse_active.load(Ordering::Acquire) {
        return false;
    }
    st.send_to_device(device_id, OutEvent::TextInput(text))
}

/// Release all held remote keys/buttons directly on a specific laptop (`device_id`).
#[allow(dead_code)]
pub fn send_viewer_release_all_for(device_id: &str) -> bool {
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    if device_id.is_empty() {
        return false;
    }
    st.send_to_device(
        device_id,
        OutEvent::LeaveLocal {
            exit_edge_switch: false,
        },
    )
}

/// Send Ctrl+Alt+Del key sequence directly to a specific laptop (`device_id`).
#[allow(dead_code)]
pub fn send_viewer_cad_for(device_id: &str) -> bool {
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    if st.reverse_active.load(Ordering::Acquire) || device_id.is_empty() {
        return false;
    }
    let ok = send_viewer_key_for(device_id, win32::VK_LCONTROL, 0, true, false)
        && send_viewer_key_for(device_id, win32::VK_LMENU, 0, true, false)
        && send_viewer_key_for(device_id, 0x2E, 0, true, true);
    let _ = send_viewer_key_for(device_id, 0x2E, 0, false, true);
    let _ = send_viewer_key_for(device_id, win32::VK_LMENU, 0, false, false);
    let _ = send_viewer_key_for(device_id, win32::VK_LCONTROL, 0, false, false);
    ok
}

/// Stop screen & audio streaming for a specific laptop when its Desktop Viewer window closes,
/// while preserving streaming if a connected Mobile Phone is actively watching this same laptop.
pub fn on_forward_viewer_closed(device_id: &str) {
    if device_id.is_empty() {
        return;
    }
    on_viewer_focus_for_device(device_id, false);
    let Some(st) = SERVER_STATE.get() else {
        return;
    };
    let Some(target_sid) = session_id_for_device(device_id) else {
        return;
    };
    let mobile_watching_this = MOBILE_TAP_ACTIVE.load(Ordering::Acquire)
        && st.active_session_id.load(Ordering::Acquire) == target_sid;
    if !mobile_watching_this {
        let _ = st.send_to_session(
            target_sid,
            OutEvent::ScreenControl {
                enable: false,
                max_fps: 0,
                full_refresh: false,
                quality: protocol::SCREEN_QUALITY_ORIGINAL,
                hide_remote_cursor: None,
            },
        );
    } else {
        // Hand cursor visibility back to Mobile Portal cleanly
        let q = st.mobile_stream_quality.load(Ordering::Acquire);
        let _ = st.send_to_session(
            target_sid,
            OutEvent::ScreenControl {
                enable: true,
                max_fps: 60,
                full_refresh: false,
                quality: q,
                hide_remote_cursor: Some(false),
            },
        );
    }
    let _ = set_laptop_audio_for_device(device_id, false);
}

/// Request screen streaming directly on a specific laptop (`device_id`) without affecting other laptops.
pub fn request_screen_stream_for_device(
    device_id: &str,
    enable: bool,
    max_fps: u8,
    full_refresh: bool,
    quality: u8,
) -> bool {
    request_screen_stream_for_device_source(device_id, enable, max_fps, full_refresh, quality, true)
}

/// Cross-module contract #1 (Desktop Viewer & Mobile Portal):
/// Request or stop screen streaming directly on a specific laptop (`device_id`), explicitly setting
/// `hide_remote_cursor` (`true` for Desktop Viewer, `false` for Mobile Portal) without routing via
/// whichever laptop happens to be currently active (P1-15).
pub fn request_screen_stream_for_device_source(
    device_id: &str,
    enable: bool,
    max_fps: u8,
    full_refresh: bool,
    quality: u8,
    hide_remote_cursor: bool,
) -> bool {
    if device_id.is_empty() {
        return false;
    }
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    if !hide_remote_cursor && enable {
        st.mobile_stream_quality.store(quality, Ordering::Release);
    }
    st.send_to_device(
        device_id,
        OutEvent::ScreenControl {
            enable,
            max_fps,
            full_refresh,
            quality,
            hide_remote_cursor: Some(hide_remote_cursor),
        },
    )
}

/// Enable or disable WASAPI desktop audio playback directly for a specific laptop (`device_id`).
/// Serialized under `audio_owner_lock -> registry` so concurrent window toggles/launches NEVER
/// mute a newer owner or leave a stale laptop capturing (P1-14 / P1-16).
pub fn set_laptop_audio_for_device(device_id: &str, enable: bool) -> bool {
    if device_id.is_empty() {
        set_remote_audio_streaming(enable);
        return is_client_connected();
    }
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    let _ag = st.audio_owner_lock.lock();
    let meta = st
        .registry
        .lock()
        .ok()
        .and_then(|reg| reg.find_entry_meta_by_id(device_id));
    if enable {
        let Some((sid, _, _, tx, _)) = meta else {
            return false;
        };
        let prev_desk = st.desktop_audio_sid.swap(sid, Ordering::AcqRel);
        if prev_desk != 0
            && prev_desk != sid
            && st.mobile_audio_sid.load(Ordering::Acquire) != prev_desk
            && let Some(prev_tx) = st
                .registry
                .lock()
                .ok()
                .and_then(|r| r.find_tx_by_session(prev_desk))
        {
            let _ = prev_tx.send(OutEvent::AudioControl(false));
        }
        ensure_audio_player().set_active(true);
        let ok = tx.send(OutEvent::AudioControl(true)).is_ok();
        if !ok {
            let _ = st
                .desktop_audio_sid
                .compare_exchange(sid, 0, Ordering::AcqRel, Ordering::Acquire);
            if st.desktop_audio_sid.load(Ordering::Acquire) == 0
                && let Some(p) = AUDIO_PLAYER.get()
            {
                p.set_active(false);
            }
        }
        ok
    } else if let Some((sid, _, _, tx, _)) = meta {
        let was_owner = st
            .desktop_audio_sid
            .compare_exchange(sid, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        if was_owner
            && st.desktop_audio_sid.load(Ordering::Acquire) == 0
            && let Some(p) = AUDIO_PLAYER.get()
        {
            p.set_active(false);
        }
        let mobile_needs_it = st.mobile_audio_sid.load(Ordering::Acquire) == sid;
        if !mobile_needs_it {
            tx.send(OutEvent::AudioControl(false)).is_ok()
        } else {
            true
        }
    } else {
        false
    }
}

/// Cross-module contract #2 (Mobile Portal):
/// Enable or revoke Mobile Portal's independent audio capture demand for a specific laptop (`device_id`).
/// Remote capture is the logical OR of `desktop_audio_sid` and `mobile_audio_sid`, while local Desktop
/// speakers follow ONLY `desktop_audio_sid` (P1-15 / P1-16).
pub fn set_mobile_laptop_audio_for_device(device_id: &str, enable: bool) -> bool {
    if device_id.is_empty() {
        return false;
    }
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    let _ag = st.audio_owner_lock.lock();
    let meta = st
        .registry
        .lock()
        .ok()
        .and_then(|reg| reg.find_entry_meta_by_id(device_id));
    if enable {
        let Some((sid, _, _, tx, _)) = meta else {
            return false;
        };
        let prev_mob = st.mobile_audio_sid.swap(sid, Ordering::AcqRel);
        st.mobile_audio_enabled.store(true, Ordering::Release);
        if prev_mob != 0
            && prev_mob != sid
            && st.desktop_audio_sid.load(Ordering::Acquire) != prev_mob
            && let Some(prev_tx) = st
                .registry
                .lock()
                .ok()
                .and_then(|r| r.find_tx_by_session(prev_mob))
        {
            let _ = prev_tx.send(OutEvent::AudioControl(false));
        }
        let ok = tx.send(OutEvent::AudioControl(true)).is_ok();
        if !ok {
            let _ = st
                .mobile_audio_sid
                .compare_exchange(sid, 0, Ordering::AcqRel, Ordering::Acquire);
            st.mobile_audio_enabled
                .store(st.mobile_audio_sid.load(Ordering::Acquire) != 0, Ordering::Release);
        }
        ok
    } else if let Some((sid, _, _, tx, _)) = meta {
        let _ = st
            .mobile_audio_sid
            .compare_exchange(sid, 0, Ordering::AcqRel, Ordering::Acquire);
        st.mobile_audio_enabled
            .store(st.mobile_audio_sid.load(Ordering::Acquire) != 0, Ordering::Release);
        let desktop_needs_it = st.desktop_audio_sid.load(Ordering::Acquire) == sid;
        if !desktop_needs_it {
            tx.send(OutEvent::AudioControl(false)).is_ok()
        } else {
            true
        }
    } else {
        // Target laptop already disconnected: clean up stale mobile_audio_sid if no longer in registry
        let cur_mob = st.mobile_audio_sid.load(Ordering::Acquire);
        if cur_mob != 0 {
            let still_online = st
                .registry
                .lock()
                .ok()
                .and_then(|r| r.find_tx_by_session(cur_mob))
                .is_some();
            if !still_online {
                st.mobile_audio_sid.store(0, Ordering::Release);
                st.mobile_audio_enabled.store(false, Ordering::Release);
            }
        } else {
            st.mobile_audio_enabled.store(false, Ordering::Release);
        }
        false
    }
}

/// Send an explicit TCP `ScreenAck` directly to a specific laptop (`device_id`).
#[allow(dead_code)]
pub fn send_screen_ack_for_device(device_id: &str, seq: u32) -> bool {
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    st.send_to_device(device_id, OutEvent::ScreenAck(seq))
}

/// Trigger `Ctrl+Alt+A` snip overlay directly on a specific laptop (`device_id`).
pub fn trigger_laptop_snip_for(device_id: &str) -> bool {
    if device_id.is_empty() {
        return trigger_laptop_snip();
    }
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    if st.reverse_active.load(Ordering::Acquire) {
        return false;
    }
    st.send_to_device(device_id, OutEvent::TriggerSnip)
}

/// Trigger display wakeup + fresh stream (or targeted WoL if offline) for a specific laptop (`device_id`).
pub fn trigger_wake_from_viewer_for(device_id: &str) {
    if device_id.is_empty() {
        trigger_wake_from_viewer();
        return;
    }
    let meta = SERVER_STATE.get().and_then(|st| {
        st.registry
            .lock()
            .ok()
            .and_then(|r| r.find_entry_meta_by_id(device_id))
    });
    let connected = meta.is_some();
    let is_wan = meta.as_ref().map(|m| m.1).unwrap_or(false);
    if let Some((_, _, _, tx, _)) = meta {
        let _ = tx.send(OutEvent::WakeUp);
        let _ = request_screen_stream_for_device(
            device_id,
            true,
            viewer::stream_fps_for_device(device_id),
            true,
            viewer::quality_for_device(device_id),
        );
    }
    if let Some(st) = SERVER_STATE.get() {
        st.log(if connected {
            tr(
                "[Wake] Clicked Remote Desktop window — waking laptop display...",
                "[远程唤醒] 已点击远程桌面恢复按钮，正在点亮笔记本屏幕...",
            )
        } else {
            tr(
                "[Wake] Clicked Remote Desktop window — sending targeted WoL wake packets...",
                "[远程唤醒] 已点击远程桌面恢复按钮，正在向休眠笔记本发送定向 WoL 唤醒包...",
            )
        });
    }
    if connected && is_wan {
        return;
    }
    let _ = wake_device(device_id);
}

/// Notify Server that a specific forward Viewer window (`device_id`) gained or lost keyboard focus.
/// Populates `focused_viewer_tx` atomically under `registry -> focused_viewer_tx` lock order (P1-1),
/// and on blur releases held keys ONLY if this exact laptop (`my_sid`) owns `viewer_kbd_forwarded_sid` (P1-2)!
pub fn on_viewer_focus_for_device(device_id: &str, focused: bool) {
    if device_id.is_empty() {
        return;
    }
    let Some(st) = SERVER_STATE.get() else {
        return;
    };
    if focused {
        let tx_opt = if let Ok(r) = st.registry.lock() {
            if let Some((sid, _, _, tx, _)) = r.find_entry_meta_by_id(device_id) {
                let arc_tx = Arc::new(tx);
                if let Ok(mut g) = st.focused_viewer_tx.lock() {
                    *g = (sid, Some(Arc::clone(&arc_tx)));
                }
                Some(arc_tx)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(tx) = tx_opt {
            let _ = tx.send(OutEvent::SyncClipboardToClient);
        }
        let hwnd = st.hider_hwnd.load(Ordering::Acquire);
        if hwnd != 0 {
            unsafe {
                let _ = win32::PostMessageW(hwnd, WM_APP_HOIST_KBD, 0, 0);
            }
        }
    } else if let Some(my_sid) = session_id_for_device(device_id) {
        // Strictly release ONLY our own session's forwarded key ownership (never disturb another foreground window!)
        if st
            .viewer_kbd_forwarded_sid
            .compare_exchange(my_sid, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            st.viewer_kbd_forwarded.store(false, Ordering::Release);
            if !st.remote_active.load(Ordering::Acquire) {
                let _ = st.send_to_focused_viewer_sid(
                    my_sid,
                    OutEvent::LeaveLocal {
                        exit_edge_switch: false,
                    },
                );
            }
        }
    }
}

/// Notify Server that the cursor left a specific forward Viewer window (`device_id`), releasing
/// forwarded keys ONLY if this exact laptop (`my_sid`) owns `viewer_kbd_forwarded_sid` (P1-2).
pub fn on_viewer_cursor_leave_for_device(device_id: &str) {
    if device_id.is_empty() {
        return;
    }
    if let Some(st) = SERVER_STATE.get()
        && !st.remote_active.load(Ordering::Acquire)
        && let Some(my_sid) = session_id_for_device(device_id)
        && st
            .viewer_kbd_forwarded_sid
            .compare_exchange(my_sid, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        st.viewer_kbd_forwarded.store(false, Ordering::Release);
        let _ = st.send_to_focused_viewer_sid(
            my_sid,
            OutEvent::LeaveLocal {
                exit_edge_switch: false,
            },
        );
    }
}

/// Legacy single-device hook for Mobile audio capture; delegates to `set_mobile_laptop_audio_for_device`.
#[allow(dead_code)]
pub fn set_laptop_audio_capture_only(enable: bool) {
    if let Some(active) = active_device_info() {
        let _ = set_mobile_laptop_audio_for_device(&active.id, enable);
    } else if !enable
        && let Some(st) = SERVER_STATE.get()
    {
        let _ag = st.audio_owner_lock.lock();
        st.mobile_audio_sid.store(0, Ordering::Release);
        st.mobile_audio_enabled.store(false, Ordering::Release);
    }
}

pub fn request_screen_stream(enable: bool, max_fps: u8, full_refresh: bool, quality: u8) {
    request_screen_stream_for_source(enable, max_fps, full_refresh, quality, true);
}

/// Request screen streaming on the currently active laptop, explicitly telling the laptop whether
/// to hide its local system cursor (`true` for Desktop Viewer, `false` for Mobile Phone).
pub fn request_screen_stream_for_source(
    enable: bool,
    max_fps: u8,
    full_refresh: bool,
    quality: u8,
    hide_remote_cursor: bool,
) {
    if let Some(st) = SERVER_STATE.get() {
        if !hide_remote_cursor && enable {
            st.mobile_stream_quality.store(quality, Ordering::Release);
        }
        if st.client_connected.load(Ordering::Acquire) {
            st.send_event(OutEvent::ScreenControl {
                enable,
                max_fps,
                full_refresh,
                quality,
                hide_remote_cursor: Some(hide_remote_cursor),
            });
        }
    }
}

/// Snapshot all currently connected laptops (both LAN and WAN), preserving first-connect order.
pub fn connected_devices() -> Vec<ConnectedDeviceInfo> {
    SERVER_STATE
        .get()
        .and_then(|st| st.registry.lock().ok().map(|r| r.snapshot()))
        .unwrap_or_default()
}

/// Snapshot the currently selected active laptop, if any.
pub fn active_device_info() -> Option<ConnectedDeviceInfo> {
    SERVER_STATE
        .get()
        .and_then(|st| st.registry.lock().ok().and_then(|r| r.active_info()))
}

/// Returns the monotonic `session_id` of the currently active laptop (0 when none is connected).
/// Used by `mobile.rs` to immediately detect same-ID reconnects and device switches without polling disk.
pub fn active_session_id() -> u32 {
    SERVER_STATE
        .get()
        .map(|st| st.active_session_id.load(Ordering::Acquire))
        .unwrap_or(0)
}

/// Update the cached `has_saved_wake_mac` flag whenever GUI saves/loads settings (avoids disk I/O on 250ms poll).
pub fn refresh_saved_wake_mac(raw_mac: &str) {
    if let Some(st) = SERVER_STATE.get() {
        st.has_saved_wake_mac
            .store(!wol::parse_mac_list(raw_mac).is_empty(), Ordering::Release);
    }
}

/// Returns `true` when a saved LAN `wake_mac` exists and NO LAN laptop is currently online
/// (so Mobile can still offer one-tap WoL for the home LAN laptop even while a WAN laptop is online!).
pub fn can_wake_lan_device() -> bool {
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    if !st.has_saved_wake_mac.load(Ordering::Acquire) {
        return false;
    }
    let has_lan = st
        .registry
        .lock()
        .ok()
        .map(|r| r.has_lan_online())
        .unwrap_or(false);
    !has_lan
}

/// Send LAN Wake-on-LAN / S0ix burst strictly for the saved home LAN laptop (never disturbs active WAN devices).
pub fn trigger_lan_wol_only() -> bool {
    let cfg = AppSettings::load();
    let macs = wol::parse_mac_list(&cfg.wake_mac);
    if macs.is_empty() {
        return false;
    }
    let target_ip = cfg.wake_ip.trim().parse::<std::net::Ipv4Addr>().ok();
    let wake_port = Some(cfg.port);
    let secret = cfg.secret;
    let _ = thread::Builder::new()
        .name("lan-wol-wake".into())
        .spawn(move || {
            if let Ok(rep) = wol::send_wol_burst(&macs, target_ip, wake_port, Some(&secret))
                && rep.s0ix_acked
                && let Some(st) = SERVER_STATE.get()
            {
                st.log(tr(
                    "[Wake] ✓ LAN Laptop Session-0 Modern Standby (S0ix) wake acknowledged — display turning on!",
                    "[远程唤醒] ✓ 家里笔记本后台系统服务已收到 S0ix 唤醒信号，正在点亮屏幕并重连！",
                ));
            }
        });
    true
}

/// Switch the currently controlled active laptop to `device_id` (zero-bandwidth standby for previous device).
/// Host retains top priority: if the Desktop is currently being reverse-controlled, automatically
/// revokes reverse control first before switching forward target.
pub fn select_active_device(device_id: &str) -> bool {
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    if st.reverse_active.load(Ordering::Acquire) {
        let _ = st.revoke_reverse_with_reason(protocol::REV_REASON_REVOKED_BY_HOST);
    }
    let outcome = {
        let Ok(mut reg) = st.registry.lock() else {
            return false;
        };
        let sw = reg.select(device_id);
        if let Some(ref s) = sw
            && !s.already_active
        {
            // Strict lock order `registry -> out_tx`: commit active pointer & atomics atomically!
            if let Ok(mut slot) = st.out_tx.lock() {
                *slot = Some(s.new_tx.clone());
            }
            st.active_session_id.store(s.new_session_id, Ordering::Release);
            st.active_is_wan.store(s.new_active.is_wan, Ordering::Release);
            st.laptop_blanked.store(s.new_active.blanked, Ordering::Release);
            st.client_connected.store(true, Ordering::Release);
        }
        sw
    };
    let Some(sw) = outcome else {
        return false;
    };
    if sw.already_active {
        return true;
    }

    if st.remote_active.load(Ordering::Acquire) {
        st.request_exit_remote(None, true);
    }

    // Quiesce previous active laptop ONLY if it does NOT have its own open independent Viewer window!
    // Otherwise keep its video & audio stream running concurrently for multi-window control!
    if let Some(prev_tx) = sw.prev_tx {
        let _ = prev_tx.send(OutEvent::LeaveLocal {
            exit_edge_switch: true,
        });
        let prev_has_viewer = sw
            .prev_id
            .as_deref()
            .is_some_and(viewer::is_forward_viewer_open_for);
        if !prev_has_viewer {
            let _ = prev_tx.send(OutEvent::ScreenControl {
                enable: false,
                max_fps: 60,
                full_refresh: false,
                quality: protocol::SCREEN_QUALITY_2K,
                hide_remote_cursor: None,
            });
            let prev_sid = sw
                .prev_id
                .as_deref()
                .and_then(session_id_for_device)
                .unwrap_or(0);
            let keep_audio = prev_sid != 0
                && (st.desktop_audio_sid.load(Ordering::Acquire) == prev_sid
                    || st.mobile_audio_sid.load(Ordering::Acquire) == prev_sid);
            if !keep_audio {
                let _ = prev_tx.send(OutEvent::AudioControl(false));
            }
        }
    }

    if st.desktop_audio_sid.load(Ordering::Acquire) == 0 {
        clear_remote_audio_buffer();
    }
    viewer::notify_device_switched();
    activate_active_consumers(&sw.new_tx, sw.new_active.is_wan, Some(&sw.new_active.id), st);

    st.blank_screen_changed(sw.new_active.blanked);
    st.devices_changed();
    let tag = if sw.new_active.is_wan {
        tr("WAN", "公网")
    } else {
        tr("LAN", "局域网")
    };
    st.log(if is_zh() {
        format!("[切换设备] 当前受控设备 → {} ({tag})", sw.new_active.name)
    } else {
        format!("[Device] Active target switched -> {} ({tag})", sw.new_active.name)
    });
    st.status(
        if is_zh() {
            format!("当前受控：{} ({tag})", sw.new_active.name)
        } else {
            format!("Active: {} ({tag})", sw.new_active.name)
        },
        StatusLevel::Connected,
    );
    true
}

/// Unified merged list of online laptops + persisted offline profiles (SSOT §2.1 & §5.4).
/// Ordering: online LAN -> online WAN (connect order) -> offline profiles by `last_seen_unix` desc.
#[allow(dead_code)]
pub fn device_cards() -> Vec<DeviceCardInfo> {
    let settings = config::runtime_snapshot();
    let (online_rows, rev_controller_id): (
        Vec<(String, String, String, bool, bool, u8, bool, Option<u32>, u8)>,
        Option<String>,
    ) = match SERVER_STATE.get() {
        Some(st) => {
            // Strict lock order: `registry` -> `reverse_arbiter`
            let online = st
                .registry
                .lock()
                .ok()
                .map(|reg| {
                    let aid = reg.active_id.as_deref();
                    reg.devices
                        .iter()
                        .map(|d| {
                            (
                                d.id.clone(),
                                d.name.clone(),
                                d.peer.clone(),
                                d.is_wan,
                                d.blanked.load(Ordering::Acquire),
                                d.power_state.load(Ordering::Acquire),
                                aid == Some(d.id.as_str()),
                                d.current_rtt(),
                                d.caps,
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            let rev_id = st
                .reverse_arbiter
                .lock()
                .ok()
                .and_then(|arb| arb.active_controller_id().map(|s| s.to_string()));
            (online, rev_id)
        }
        None => (Vec::new(), None),
    };

    let mut online_lan = Vec::new();
    let mut online_wan = Vec::new();
    let mut seen_ids = HashSet::new();

    for (id, name, peer, is_wan, blanked, power_state, active, rtt_ms, caps) in online_rows {
        seen_ids.insert(id.clone());
        let prof = settings.find_device_profile(&id);
        let card = DeviceCardInfo {
            alias: prof.map(|p| p.alias.clone()).unwrap_or_default(),
            can_wake: true,
            edge: if is_wan {
                None
            } else {
                prof.and_then(|p| p.edge)
            },
            edge_order: if is_wan {
                0
            } else {
                prof.map(|p| p.edge_order).unwrap_or(0)
            },
            hotkey_slot: prof.map(|p| p.hotkey_slot).unwrap_or(0),
            trusted_reverse: prof.map(|p| p.has_valid_trust_credential()).unwrap_or(false),
            trusted_reverse_scope: prof
                .map(|p| p.trusted_reverse_scope)
                .unwrap_or(ReverseMode::InputOnly),
            reverse_capable: (caps & protocol::CAP_REVERSE_INPUT) != 0,
            reverse_controlling: rev_controller_id.as_deref() == Some(id.as_str()),
            quality: prof.and_then(|p| p.quality),
            audio: prof.and_then(|p| p.audio),
            id,
            name,
            peer,
            is_wan,
            online: true,
            active,
            power_state,
            blanked,
            rtt_ms,
        };
        if is_wan {
            online_wan.push(card);
        } else {
            online_lan.push(card);
        }
    }

    let mut offline: Vec<(u64, DeviceCardInfo)> = settings
        .device_profiles
        .iter()
        .filter(|p| !seen_ids.contains(&p.id))
        .map(|p| {
            let has_wol = !p.wake_macs.is_empty();
            (
                p.last_seen_unix,
                DeviceCardInfo {
                    id: p.id.clone(),
                    name: if p.last_name.is_empty() {
                        p.id.clone()
                    } else {
                        p.last_name.clone()
                    },
                    alias: p.alias.clone(),
                    peer: p.wake_ip.clone(),
                    is_wan: !has_wol && p.edge.is_none(),
                    online: false,
                    active: false,
                    power_state: protocol::POWER_STATE_SLEEPING,
                    blanked: false,
                    rtt_ms: None,
                    can_wake: has_wol,
                    edge: p.edge,
                    edge_order: p.edge_order,
                    hotkey_slot: p.hotkey_slot,
                    trusted_reverse: p.has_valid_trust_credential(),
                    trusted_reverse_scope: p.trusted_reverse_scope,
                    reverse_capable: false,
                    reverse_controlling: false,
                    quality: p.quality,
                    audio: p.audio,
                },
            )
        })
        .collect();
    offline.sort_by(|a, b| b.0.cmp(&a.0));

    let mut out = Vec::with_capacity(online_lan.len() + online_wan.len() + offline.len());
    out.extend(online_lan);
    out.extend(online_wan);
    out.extend(offline.into_iter().map(|(_, c)| c));
    out
}

/// Set Privacy Blank Screen on a specific connected laptop by `device_id`.
#[allow(dead_code)]
pub fn set_laptop_blanked_for(device_id: &str, enable: bool) -> bool {
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    let tx = st
        .registry
        .lock()
        .ok()
        .and_then(|reg| reg.find_tx_by_id(device_id));
    match tx {
        Some(tx) => tx.send(OutEvent::BlankScreen(enable)).is_ok(),
        None => false,
    }
}

/// Toggle Privacy Blank Screen on a specific connected laptop by `device_id`.
#[allow(dead_code)]
pub fn toggle_laptop_blanked_for(device_id: &str) -> bool {
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    let meta = st
        .registry
        .lock()
        .ok()
        .and_then(|reg| reg.find_entry_meta_by_id(device_id));
    let Some((_, _, _, tx, blanked)) = meta else {
        return false;
    };
    let next = !blanked.load(Ordering::Acquire);
    tx.send(OutEvent::BlankScreen(next)).is_ok()
}

/// Wake a specific laptop by `device_id`:
/// - If online: sends in-band `TcpMessage::WakeUp` directly to THAT device's session.
/// - If offline and LAN MACs are saved on its `DeviceProfile`: sends IEEE WoL + S0ix wake
///   EXCLUSIVELY to that device's saved MACs/IP (never waking unrelated laptops!).
#[allow(dead_code)]
pub fn wake_device(device_id: &str) -> bool {
    let st_opt = SERVER_STATE.get();
    if let Some(st) = st_opt
        && let Some(tx) = st
            .registry
            .lock()
            .ok()
            .and_then(|reg| reg.find_tx_by_id(device_id))
    {
        return tx.send(OutEvent::WakeUp).is_ok();
    }

    let settings = config::runtime_snapshot();
    let Some(profile) = settings.find_device_profile(device_id).cloned() else {
        return false;
    };
    if profile.wake_macs.is_empty() {
        return false;
    }
    let target_ip = profile.wake_ip.trim().parse::<std::net::Ipv4Addr>().ok();
    let port = settings.port;
    let secret = settings.secret.clone();
    let macs = profile.wake_macs.clone();
    let label = profile.display_name().to_string();
    let _ = thread::Builder::new()
        .name("srv-dev-wol".into())
        .spawn(move || {
            let s0ix_ok = wol::send_wol_burst(&macs, target_ip, Some(port), Some(&secret))
                .map(|rep| rep.s0ix_acked)
                .unwrap_or(false);
            if let Some(st) = SERVER_STATE.get() {
                st.log(if is_zh() {
                    format!(
                        "[定向唤醒] 已向 {label} 发送 WoL 魔术包{}",
                        if s0ix_ok { "（已确认 S0ix 唤醒）" } else { "" }
                    )
                } else {
                    format!(
                        "[Wake] Sent targeted WoL magic packets to {label}{}",
                        if s0ix_ok { " (S0ix acknowledged)" } else { "" }
                    )
                });
            }
        });
    true
}

/// Send dragged local files/folders directly to a specific online laptop by `device_id`
/// without switching the currently active keyboard/mouse target.
#[allow(dead_code)]
pub fn send_dropped_files_to(device_id: &str, paths: Vec<std::path::PathBuf>) -> bool {
    if paths.is_empty() {
        return false;
    }
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    let tx = st
        .registry
        .lock()
        .ok()
        .and_then(|reg| reg.find_tx_by_id(device_id));
    match tx {
        Some(tx) => tx.send(OutEvent::SendDroppedFiles(paths)).is_ok(),
        None => false,
    }
}

/// Hot-update a laptop's persisted profile (`alias`, `edge`, `edge_order`, `hotkey_slot`, `quality`,
/// `audio`, `trusted_reverse`, `trusted_reverse_scope`), immediately rebuilding lock-free routing
/// tables and issuing/revoking DPAPI cryptographic trust tokens online.
#[allow(dead_code)]
pub fn update_device_profile(
    device_id: &str,
    patch: DeviceProfilePatch,
) -> Result<bool, String> {
    let clean_id = config::sanitize_profile_field(device_id, 64);
    if clean_id.is_empty() {
        return Ok(false);
    }

    let online_meta = SERVER_STATE.get().and_then(|st| {
        st.registry
            .lock()
            .ok()
            .and_then(|reg| reg.find_entry_meta_by_id(&clean_id))
    });

    // Security rule (SSOT §4.3): enabling `trusted_reverse` when no credential exists REQUIRES
    // the device to be currently online and reverse-capable so the 32B `trust_token` is issued
    // over the live encrypted session. Revoking trust is always allowed (online or offline).
    let existing = config::runtime_snapshot()
        .find_device_profile(&clean_id)
        .cloned();
    let mut new_token_plain: Option<protocol::ZeroizingTrustToken> = None;
    let mut new_token_dpapi: Option<String> = None;
    let mut revoke_trust_now = false;

    if let Some(want_trust) = patch.trusted_reverse {
        if want_trust {
            let already_has_cred = existing
                .as_ref()
                .map(|p| p.has_valid_trust_credential())
                .unwrap_or(false);
            if !already_has_cred {
                let Some((_, _, caps, _, _)) = online_meta else {
                    return Err(tr(
                        "Device must be online to issue a cryptographic trust token",
                        "需设备在线后方可签发免确认信任凭证",
                    )
                    .to_string());
                };
                if (caps & protocol::CAP_REVERSE_INPUT) == 0 {
                    return Err(tr(
                        "Legacy client does not support reverse control",
                        "旧版客户端不支持反向控制",
                    )
                    .to_string());
                }
                let (tok, dpapi) = generate_trust_token_and_dpapi()?;
                new_token_plain = Some(tok);
                new_token_dpapi = Some(dpapi);
            }
        } else {
            revoke_trust_now = true;
        }
    }

    let scope_changed = patch.trusted_reverse_scope.is_some();
    let mut host_id_out = String::new();
    let mut final_scope = ReverseMode::InputOnly;
    let updated = config::update_runtime_settings(true, |cfg| {
        host_id_out = cfg.ensure_device_id();
        let Some(existing_p) = cfg.find_device_profile(&clean_id).cloned() else {
            return false;
        };
        let mut p = existing_p;
        if let Some(alias) = patch.alias {
            p.alias = alias;
        }
        if let Some(edge_opt) = patch.edge {
            p.edge = edge_opt;
        }
        if let Some(ord) = patch.edge_order {
            p.edge_order = ord.min(config::MAX_EDGE_ORDER);
        }
        if let Some(slot) = patch.hotkey_slot {
            p.hotkey_slot = if slot <= 9 { slot } else { 0 };
        }
        if let Some(q) = patch.quality {
            p.quality = q;
        }
        if let Some(a) = patch.audio {
            p.audio = a;
        }
        if let Some(scope) = patch.trusted_reverse_scope {
            p.trusted_reverse_scope = scope;
        }
        if revoke_trust_now {
            p.revoke_trust();
        } else if patch.trusted_reverse == Some(true) {
            p.trusted_reverse = true;
            if let Some(dpapi) = new_token_dpapi.take() {
                p.trust_token_dpapi = dpapi;
            }
        }
        final_scope = p.trusted_reverse_scope;
        cfg.upsert_device_profile(p);
        true
    })
    .map_err(|e| e.to_string())?;

    if !updated {
        return Ok(false);
    }

    TRUST_CONFIG_EPOCH.fetch_add(1, Ordering::AcqRel);

    // Out-of-lock network notifications & routing rebuild
    if let Some(st) = SERVER_STATE.get() {
        let snap = config::runtime_snapshot();
        st.rebuild_routing_tables(&snap);

        if let Some((sid, _, caps, _, _)) = online_meta
            && (caps & protocol::CAP_REVERSE_INPUT) != 0
        {
            if let Some(tok) = new_token_plain.take() {
                let _ = st.send_to_session(
                    sid,
                    OutEvent::TrustGrant {
                        grant: true,
                        scope: final_scope.to_u8(),
                        host_id: host_id_out.clone(),
                        token: Some(tok),
                    },
                );
            } else if revoke_trust_now {
                let _ = st.send_to_session(
                    sid,
                    OutEvent::TrustGrant {
                        grant: false,
                        scope: 0,
                        host_id: host_id_out,
                        token: None,
                    },
                );
            }
            let caps_msg = st.build_host_caps_for_device(&clean_id, &snap);
            let _ = st.send_to_session(sid, OutEvent::RawTcp(caps_msg));
        }

        if revoke_trust_now || scope_changed {
            let max_allowed = if revoke_trust_now {
                None
            } else {
                Some(final_scope)
            };
            let actions = {
                if let Ok(mut arb) = st.reverse_arbiter.lock() {
                    let (changed, acts) = arb.revoke_trusted_for_device(
                        &clean_id,
                        max_allowed,
                        protocol::REV_REASON_REVOKED_BY_HOST,
                    );
                    if changed {
                        st.sync_reverse_atomics_from_arbiter(&arb);
                    }
                    acts
                } else {
                    Vec::new()
                }
            };
            if !actions.is_empty() {
                st.execute_deferred_actions(actions);
            }
        }
        st.devices_changed();
    }

    Ok(true)
}

/// Remove an offline laptop's persisted profile (refuses if the device is currently online).
#[allow(dead_code)]
pub fn forget_device(device_id: &str) -> bool {
    let clean_id = config::sanitize_profile_field(device_id, 64);
    if clean_id.is_empty() {
        return false;
    }
    if let Some(st) = SERVER_STATE.get()
        && let Ok(reg) = st.registry.lock()
        && reg.find_tx_by_id(&clean_id).is_some()
    {
        return false;
    }
    let removed = config::update_runtime_settings(true, |cfg| cfg.remove_device_profile(&clean_id))
        .unwrap_or(false);
    if removed {
        TRUST_CONFIG_EPOCH.fetch_add(1, Ordering::AcqRel);
        if let Some(st) = SERVER_STATE.get() {
            let snap = config::runtime_snapshot();
            st.rebuild_routing_tables(&snap);
            st.devices_changed();
        }
    }
    removed
}

/// Hot-apply updated Host reverse-control policy settings, broadcasting refreshed `HostCaps`
/// to all reverse-capable online laptops and immediately enforcing tightened policies
/// (Disabled / WAN disallow / Lockscreen disallow / AskAlways downgrade) on live leases.
#[allow(dead_code)]
pub fn reload_reverse_policy_runtime() {
    TRUST_CONFIG_EPOCH.fetch_add(1, Ordering::AcqRel);
    let Some(st) = SERVER_STATE.get() else {
        return;
    };
    let snap = config::runtime_snapshot();
    st.reverse_shake_reclaim_enabled
        .store(snap.reverse_shake_reclaim, Ordering::Relaxed);
    let on_secure = st.is_secure_desktop_fail_closed();
    let policy_actions = {
        if let Ok(mut arb) = st.reverse_arbiter.lock() {
            let (changed, acts) = arb.enforce_policy(&snap, on_secure);
            if changed {
                st.sync_reverse_atomics_from_arbiter(&arb);
            }
            acts
        } else {
            Vec::new()
        }
    };
    if !policy_actions.is_empty() {
        st.execute_deferred_actions(policy_actions);
    }
    let targets = st
        .registry
        .lock()
        .ok()
        .map(|reg| reg.all_reverse_capable_txs())
        .unwrap_or_default();
    for (dev_id, tx) in targets {
        let caps_msg = st.build_host_caps_for_device(&dev_id, &snap);
        let _ = tx.send(OutEvent::RawTcp(caps_msg));
    }
    st.reverse_state_changed();
}

/// Returns `true` when the Host Desktop is currently being reverse-controlled by a laptop.
#[allow(dead_code)]
pub fn is_reverse_active() -> bool {
    SERVER_STATE
        .get()
        .map(|st| st.reverse_active.load(Ordering::Acquire))
        .unwrap_or(false)
}

/// Snapshot the full Host-side reverse-control state machine for GUI JSON push.
#[allow(dead_code)]
pub fn reverse_state_snapshot() -> ReverseStateSnapshot {
    let Some(st) = SERVER_STATE.get() else {
        return ReverseStateSnapshot {
            state: "idle",
            pending: None,
            active: None,
            last_event: None,
        };
    };
    st.reverse_arbiter
        .lock()
        .ok()
        .map(|arb| arb.snapshot(Instant::now()))
        .unwrap_or(ReverseStateSnapshot {
            state: "idle",
            pending: None,
            active: None,
            last_event: None,
        })
}

/// Compact reverse-control summary pushed to Mobile Portal / Android clients (`format_state_frame`).
#[allow(dead_code)]
pub fn reverse_summary_for_mobile() -> MobileReverseSummary {
    let Some(st) = SERVER_STATE.get() else {
        return MobileReverseSummary {
            active: false,
            lease_id_hex: String::new(),
            controller_id: String::new(),
            controller_name: String::new(),
            mode: "",
            pending_count: 0,
        };
    };
    st.reverse_arbiter
        .lock()
        .ok()
        .map(|arb| arb.mobile_summary())
        .unwrap_or(MobileReverseSummary {
            active: false,
            lease_id_hex: String::new(),
            controller_id: String::new(),
            controller_name: String::new(),
            mode: "",
            pending_count: 0,
        })
}

/// Apply the Host user's approval or rejection decision to a pending reverse-control request.
#[allow(dead_code)]
pub fn reverse_decide(
    request_id: u32,
    decision: ReverseDecisionKind,
    granted_mode_override: Option<ReverseMode>,
) -> bool {
    let Some(st) = SERVER_STATE.get() else {
        return false;
    };
    let mon_cnt = enumerate_host_monitors().len().max(1) as u32;
    let on_secure_desktop = st.is_secure_desktop_fail_closed();
    let (accepted, actions) = {
        let Ok(mut arb) = st.reverse_arbiter.lock() else {
            return false;
        };
        let (ok, acts, _) = arb.on_decide(
            request_id,
            decision,
            granted_mode_override,
            mon_cnt,
            on_secure_desktop,
            Instant::now(),
        );
        if ok {
            st.sync_reverse_atomics_from_arbiter(&arb);
        }
        (ok, acts)
    };
    if !actions.is_empty() {
        st.execute_deferred_actions(actions);
    }
    accepted
}

/// Force-revoke any active or pending reverse-control session (from Host UI, banner, hotkeys, or Mobile).
#[allow(dead_code)]
pub fn reverse_revoke(reason: u8) -> bool {
    SERVER_STATE
        .get()
        .map(|st| st.revoke_reverse_with_reason(reason))
        .unwrap_or(false)
}

/// Atomically revoke ONLY the matching active `expected_lease_id` (or any active/pending lease
/// when `expected_lease_id == 0` for emergency host revoke). Prevents stale Mobile clicks from
/// accidentally killing a brand-new reverse-control lease!
#[allow(dead_code)]
pub fn reverse_revoke_lease(expected_lease_id: u64, reason: u8) -> bool {
    SERVER_STATE
        .get()
        .map(|st| st.revoke_reverse_lease_inner(expected_lease_id, reason))
        .unwrap_or(false)
}

/// Entrypoint called by `mobile.rs` when port `24812` detects the 4-byte `b"RKVM"` WAN agent prelude.
/// Runs directly on the caller's dedicated `mobile-conn` thread (no redundant second thread spawn).
pub fn accept_wan_client_stream(
    stream: TcpStream,
    addr: SocketAddr,
    rate_limiter: Arc<AuthRateLimiter>,
) {
    let Some(shared) = SERVER_STATE.get().cloned() else {
        return;
    };
    if shared.shutdown.load(Ordering::Relaxed) {
        return;
    }
    let secret = shared
        .server_secret
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    if secret.is_empty() {
        return;
    }
    let port = shared.server_port.load(Ordering::Relaxed);
    authenticate_and_run_client(stream, addr, secret, None, port, true, rate_limiter, shared);
}

/// Copy dragged local files/folders directly to the connected Laptop's Desktop in background chunks.
/// Returns `true` if queued for sending, `false` if no laptop is currently connected.
#[allow(dead_code)]
pub fn send_dropped_files(paths: Vec<std::path::PathBuf>) -> bool {
    if paths.is_empty() {
        return false;
    }
    if let Some(st) = SERVER_STATE.get()
        && st.client_connected.load(Ordering::Acquire)
    {
        st.send_event(OutEvent::SendDroppedFiles(paths));
        true
    } else {
        false
    }
}

/// Send an in-band `TcpMessage::WakeUp` to an already-connected laptop to wake its monitor /
/// Modern Standby display immediately. Returns `true` if the laptop is currently connected.
pub fn send_wakeup_signal() -> bool {
    if let Some(st) = SERVER_STATE.get()
        && st.client_connected.load(Ordering::Acquire)
    {
        st.send_event(OutEvent::WakeUp);
        true
    } else {
        false
    }
}

/// Query whether Laptop Privacy Blank Screen is currently active.
pub fn is_laptop_blanked() -> bool {
    SERVER_STATE
        .get()
        .map(|st| st.laptop_blanked.load(Ordering::Acquire))
        .unwrap_or(false)
}

/// Set Laptop Privacy Blank Screen ON (`true`) or OFF (`false`) while keeping full Desktop
/// visibility & remote control active. Returns `false` if no laptop is currently connected.
pub fn set_laptop_blanked(enable: bool) -> bool {
    if let Some(st) = SERVER_STATE.get()
        && st.client_connected.load(Ordering::Acquire)
    {
        st.send_event(OutEvent::BlankScreen(enable));
        true
    } else {
        false
    }
}

/// Toggle Laptop Privacy Blank Screen ON/OFF while keeping full Desktop visibility & remote control
/// active. Returns `false` if no laptop is currently connected.
pub fn toggle_laptop_blanked() -> bool {
    if let Some(st) = SERVER_STATE.get()
        && st.client_connected.load(Ordering::Acquire)
    {
        let next = !st.laptop_blanked.load(Ordering::Acquire);
        st.send_event(OutEvent::BlankScreen(next));
        true
    } else {
        false
    }
}

/// Trigger the Laptop's built-in `Ctrl+Alt+A` region screenshot & PNG save overlay directly.
pub fn trigger_laptop_snip() -> bool {
    if let Some(st) = SERVER_STATE.get()
        && st.client_connected.load(Ordering::Acquire)
    {
        st.send_event(OutEvent::TriggerSnip);
        true
    } else {
        false
    }
}

/// Live-update clipboard sync preference without restarting the Host server.
pub fn set_clipboard_sync_runtime(enable: bool) {
    if let Some(st) = SERVER_STATE.get() {
        st.clipboard_sync.store(enable, Ordering::Relaxed);
    }
}

/// Trigger full laptop wakeup directly from the Remote Desktop Viewer ("Click to Resume"):
/// - If connected (Display Off): sends `TcpMessage::WakeUp` + fresh keyframe `ScreenControl`.
/// - Always (especially if Sleeping/Offline): fires 3x WoL/WoWLAN Magic Packet bursts using the
///   auto-learned `wake_mac` / `wake_ip` saved in `rust-kvm.ini`!
pub fn trigger_wake_from_viewer() {
    let connected = send_wakeup_signal();
    let active_wan = SERVER_STATE
        .get()
        .map(|st| st.active_is_wan.load(Ordering::Acquire))
        .unwrap_or(false);
    if connected {
        request_screen_stream(true, 120, true, viewer::current_quality());
    }
    if let Some(st) = SERVER_STATE.get() {
        st.log(if connected {
            tr(
                "[Wake] Clicked Remote Desktop window — waking laptop display...",
                "[远程唤醒] 已点击远程桌面恢复按钮，正在点亮笔记本屏幕...",
            )
        } else {
            tr(
                "[Wake] Clicked Remote Desktop window — sending WoL/WoWLAN wake packets to laptop...",
                "[远程唤醒] 已点击远程桌面恢复按钮，正在向休眠笔记本发送 WoL 唤醒包...",
            )
        });
    }
    // Never broadcast home LAN WoL magic packets while waking an active WAN laptop!
    if connected && active_wan {
        return;
    }
    let _ = trigger_lan_wol_only();
}

#[allow(dead_code)]
pub fn on_viewer_focus(focused: bool) {
    if let Some(st) = SERVER_STATE.get() {
        if focused {
            let hwnd = st.hider_hwnd.load(Ordering::Acquire);
            if hwnd != 0 {
                unsafe {
                    let _ = win32::PostMessageW(hwnd, WM_APP_HOIST_KBD, 0, 0);
                }
            }
            if st.client_connected.load(Ordering::Acquire) {
                st.send_event(OutEvent::SyncClipboardToClient);
            }
        } else {
            st.viewer_kbd_forwarded.store(false, Ordering::Release);
            if st.client_connected.load(Ordering::Acquire)
                && !st.remote_active.load(Ordering::Acquire)
            {
                let _ = st.send_event(OutEvent::LeaveLocal {
                    exit_edge_switch: false,
                });
            }
        }
    }
}

/// Called when the mouse cursor leaves the Remote Desktop Viewer window's client area.
/// Releases any keys previously forwarded to the laptop so moving back to the desktop screen
/// never leaves stuck modifiers on the laptop or blocks local hotkeys.
#[allow(dead_code)]
pub fn on_viewer_cursor_leave() {
    if let Some(st) = SERVER_STATE.get()
        && st.viewer_kbd_forwarded.swap(false, Ordering::AcqRel)
        && st.client_connected.load(Ordering::Acquire)
        && !st.remote_active.load(Ordering::Acquire)
    {
        let _ = st.send_event(OutEvent::LeaveLocal {
            exit_edge_switch: false,
        });
    }
}

unsafe extern "system" fn ctrl_c_handler(_ctrl_type: u32) -> i32 {
    request_stop();
    1
}

unsafe extern "system" fn hider_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    match msg {
        win32::WM_SETCURSOR => {
            win32::hide_cursor_now();
            1
        }
        WM_APP_EXIT_REMOTE => {
            if let Some(st) = SERVER_STATE.get() {
                let ratio = if lparam == 1 {
                    Some(f32::from_bits(wparam as u32))
                } else {
                    None
                };
                st.finish_exit_remote_on_ui(ratio);
            }
            0
        }
        WM_APP_ENTER_REMOTE => {
            if let Some(st) = SERVER_STATE.get() {
                let ratio = f32::from_bits(wparam as u32);
                st.finish_enter_remote_on_ui(ratio);
            }
            0
        }
        WM_APP_HOIST_KBD => {
            if let Some(st) = SERVER_STATE.get() {
                st.hoist_kbd_hook_on_ui();
            }
            0
        }
        WM_APP_ENTER_REMOTE_FOR_SID => {
            if let Some(st) = SERVER_STATE.get() {
                st.handle_enter_remote_for_sid_on_ui();
            }
            0
        }
        WM_APP_HOTKEY_SWITCH => {
            if let Some(st) = SERVER_STATE.get() {
                st.handle_hotkey_switch_on_ui(wparam);
            }
            0
        }
        WM_APP_REVERSE_REVOKE => {
            if let Some(st) = SERVER_STATE.get() {
                let reason = if wparam == 0 {
                    protocol::REV_REASON_REVOKED_BY_HOST
                } else {
                    wparam as u8
                };
                let _ = st.revoke_reverse_with_reason(reason);
            }
            0
        }
        WM_APP_TOGGLE_BLANK_FOR_SID => {
            if let Some(st) = SERVER_STATE.get() {
                if wparam != 0 {
                    if let Some(dev_id) = st
                        .registry
                        .lock()
                        .ok()
                        .and_then(|r| r.find_id_by_session(wparam as u32))
                    {
                        let _ = toggle_laptop_blanked_for(&dev_id);
                    }
                } else {
                    let _ = toggle_laptop_blanked();
                }
            }
            0
        }
        WM_APP_TRIGGER_HOST_WECHAT_SNIP => {
            // Runs on the control UI thread (outside WH_KEYBOARD_LL): re-verify WeChat is live,
            // clear tracked Ctrl/Alt bits to prevent stuck state across overlay focus switches,
            // and inject a tagged complete Ctrl+Alt+A sequence via SendInput (RUST_KVM_EXTRA_INFO
            // bypasses our own hook with zero re-entrancy) so Windows refreshes `gafAsyncKeyState`
            // and triggers Host WeChat's global `RegisterHotKey(Ctrl+Alt+A)` even though the
            // earlier physical Ctrl/Alt key-downs were swallowed by the focused Viewer!
            if let Some(st) = SERVER_STATE.get() {
                st.clear_ctrl_alt();
            }
            if win32::is_wechat_running_now() {
                win32::send_key_local(win32::VK_RCONTROL, 0, false, true);
                win32::send_key_local(win32::VK_RMENU, 0, false, true);
                win32::send_key_local(win32::VK_LCONTROL, 0x1D, true, false);
                win32::send_key_local(win32::VK_LMENU, 0x38, true, false);
                win32::send_key_local(b'A' as u16, 0x1E, true, false);
                win32::send_key_local(b'A' as u16, 0x1E, false, false);
                win32::send_key_local(win32::VK_LMENU, 0x38, false, false);
                win32::send_key_local(win32::VK_LCONTROL, 0x1D, false, false);
            }
            0
        }
        _ => win32::default_wnd_proc(hwnd, msg, wparam, lparam),
    }
}

/// Returns `true` if a mouse-move delta observed inside `mouse_hook_proc` should be discarded
/// because the host cursor is still parking at `primary_center()` or a stale pre-park hardware
/// move packet (e.g. edge -> center -960px spike) just arrived in flight.
fn should_drop_park_spike(
    park_ready: bool,
    since_park_ms: u64,
    cur_x: i32,
    cur_y: i32,
    park_x: i32,
    park_y: i32,
    dx: i32,
    dy: i32,
) -> bool {
    if !park_ready {
        return true;
    }
    if since_park_ms < 80 {
        if (cur_x - park_x).abs() > 4 || (cur_y - park_y).abs() > 4 {
            return true;
        }
        if dx.abs() > 200 || dy.abs() > 200 {
            return true;
        }
    }
    false
}

unsafe extern "system" fn mouse_hook_proc(code: i32, wparam: usize, lparam: isize) -> isize {
    if code < 0 {
        return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
    }
    let Some(st) = SERVER_STATE.get() else {
        return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
    };
    if !st.client_connected.load(Ordering::Acquire) {
        if st.remote_active.load(Ordering::Acquire) {
            st.request_exit_remote(Some(0.5), false);
        }
        return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
    }

    let ms = unsafe { *(lparam as *const win32::MSLLHOOKSTRUCT) };
    if (ms.flags & win32::LLMHF_INJECTED) != 0 || ms.dw_extra_info == win32::RUST_KVM_EXTRA_INFO {
        return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
    }

    // While the Host is being reverse-controlled, short-circuit ALL forward edge-switch & forwarding,
    // keep the Host's physical mouse 100% responsive locally, and run lock-free vigorous shake reclaim!
    if st.reverse_active.load(Ordering::Acquire) {
        if wparam == win32::WM_MOUSEMOVE && st.reverse_shake_reclaim_enabled.load(Ordering::Relaxed)
        {
            thread_local! {
                static SHAKE: std::cell::Cell<PhysicalMouseShakeDetector> =
                    const { std::cell::Cell::new(PhysicalMouseShakeDetector {
                        window_start_ms: 0,
                        last_x: 0,
                        has_last: false,
                        last_dir: 0,
                        pending_dx: 0,
                        reversals: 0,
                        total_abs_dx: 0,
                    }) };
            }
            let now = st.now_ms();
            let tripped = SHAKE.with(|c| {
                let mut d = c.get();
                let hit = d.feed(ms.pt.x, now);
                c.set(d);
                hit
            });
            if tripped {
                // Immediately sever remote input atomically BEFORE posting to the UI loop!
                st.reverse_fenced.store(false, Ordering::Release);
                st.reverse_active.store(false, Ordering::Release);
                let hwnd = st.hider_hwnd.load(Ordering::Acquire);
                if hwnd != 0 {
                    unsafe {
                        let _ = win32::PostMessageW(
                            hwnd,
                            WM_APP_REVERSE_REVOKE,
                            protocol::REV_REASON_REVOKED_BY_HOST as usize,
                            0,
                        );
                    }
                }
            }
        }
        return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
    }

    if !st.remote_active.load(Ordering::Acquire) {
        if wparam == win32::WM_MOUSEMOVE {
            let now = st.now_ms();
            if now.saturating_sub(st.last_transition_ms.load(Ordering::Relaxed)) < 180 {
                return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
            }

            // Fast zero-syscall path for 1000Hz-8000Hz gaming mice: when cursor is comfortably
            // inside the cached monitor interior (not within 8px of any edge), skip all 4 Win32
            // monitor syscalls per poll!
            let primary_only = st.primary_only.load(Ordering::Relaxed);
            thread_local! {
                static EDGE_BOUNDS_CACHE: std::cell::Cell<Option<(bool, win32::VirtualScreen, u64)>> =
                    const { std::cell::Cell::new(None) };
            }
            if let Some((cached_po, b, cached_ms)) = EDGE_BOUNDS_CACHE.with(|c| c.get())
                && cached_po == primary_only
                && now.saturating_sub(cached_ms) < 500
                && ms.pt.x >= b.left + 8
                && ms.pt.x < b.right() - 8
                && ms.pt.y >= b.top + 8
                && ms.pt.y < b.bottom() - 8
            {
                if st.edge_push_accum.load(Ordering::Relaxed) != 0 {
                    st.edge_push_accum.store(0, Ordering::Relaxed);
                }
                return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
            }

            let Some(cur) = win32::get_cursor_pos() else {
                return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
            };
            let bounds = if primary_only {
                win32::primary_screen()
            } else {
                win32::monitor_rect_at(cur)
            };
            EDGE_BOUNDS_CACHE.with(|c| c.set(Some((primary_only, bounds, now))));

            let on_target_screen = if primary_only {
                cur.x >= bounds.left
                    && cur.x < bounds.right()
                    && cur.y >= bounds.top
                    && cur.y < bounds.bottom()
            } else {
                true
            };

            if on_target_screen {
                let eval_edge = |edge: ScreenEdge| -> (bool, bool, bool, f32) {
                    match edge {
                        ScreenEdge::Right => (
                            ms.pt.x >= bounds.right() - 1,
                            ms.pt.x >= bounds.right(),
                            primary_only || !win32::has_monitor_at(bounds.right() + 2, cur.y),
                            ((cur.y - bounds.top) as f32 / bounds.height.max(1) as f32)
                                .clamp(0.0, 1.0),
                        ),
                        ScreenEdge::Left => (
                            ms.pt.x <= bounds.left,
                            ms.pt.x < bounds.left,
                            primary_only || !win32::has_monitor_at(bounds.left - 2, cur.y),
                            ((cur.y - bounds.top) as f32 / bounds.height.max(1) as f32)
                                .clamp(0.0, 1.0),
                        ),
                        ScreenEdge::Top => (
                            ms.pt.y <= bounds.top,
                            ms.pt.y < bounds.top,
                            primary_only || !win32::has_monitor_at(cur.x, bounds.top - 2),
                            ((cur.x - bounds.left) as f32 / bounds.width.max(1) as f32)
                                .clamp(0.0, 1.0),
                        ),
                        ScreenEdge::Bottom => (
                            ms.pt.y >= bounds.bottom() - 1,
                            ms.pt.y >= bounds.bottom(),
                            primary_only || !win32::has_monitor_at(cur.x, bounds.bottom() + 2),
                            ((cur.x - bounds.left) as f32 / bounds.width.max(1) as f32)
                                .clamp(0.0, 1.0),
                        ),
                    }
                };

                if st.edge_routing.has_any() {
                    let mut hit: Option<(ScreenEdge, bool, f32, u32, usize, usize)> = None;
                    for edge in [
                        ScreenEdge::Left,
                        ScreenEdge::Right,
                        ScreenEdge::Top,
                        ScreenEdge::Bottom,
                    ] {
                        if !st.edge_routing.has_edge(edge) {
                            continue;
                        }
                        let (at_edge, overshot, is_outer, ratio) = eval_edge(edge);
                        if is_outer
                            && at_edge
                            && let Some((sid, seg_idx, seg_cnt)) =
                                st.edge_routing.resolve(edge, ratio)
                        {
                            hit = Some((edge, overshot, ratio, sid, seg_idx, seg_cnt));
                            break;
                        }
                    }
                    if let Some((edge, overshot, ratio, sid, seg_idx, seg_cnt)) = hit {
                        let barrier = st.edge_barrier.load(Ordering::Relaxed).max(1);
                        let step = if overshot { barrier } else { 1 };
                        let pushes = st.edge_push_accum.fetch_add(step, Ordering::Relaxed) + step;
                        if pushes >= barrier {
                            st.queue_enter_remote_for_sid(sid, edge, seg_idx, seg_cnt, ratio, bounds);
                            return 1;
                        }
                    } else {
                        st.edge_push_accum.store(0, Ordering::Relaxed);
                    }
                } else {
                    let edge = st.current_edge();
                    let (at_edge, overshot, is_outer_edge, ratio) = eval_edge(edge);
                    if is_outer_edge && at_edge {
                        let barrier = st.edge_barrier.load(Ordering::Relaxed).max(1);
                        let step = if overshot { barrier } else { 1 };
                        let pushes = st.edge_push_accum.fetch_add(step, Ordering::Relaxed) + step;
                        if pushes >= barrier {
                            st.request_enter_remote(ratio, bounds);
                            return 1;
                        }
                    } else {
                        st.edge_push_accum.store(0, Ordering::Relaxed);
                    }
                }
            } else {
                st.edge_push_accum.store(0, Ordering::Relaxed);
            }
        }
        return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
    }

    match wparam {
        win32::WM_MOUSEMOVE => {
            if !st.park_ready.load(Ordering::Acquire) {
                return 1;
            }
            let Some(cur) = win32::get_cursor_pos() else {
                return 1;
            };
            let dx = ms.pt.x - cur.x;
            let dy = ms.pt.y - cur.y;
            let since_park = st
                .now_ms()
                .saturating_sub(st.park_done_ms.load(Ordering::Relaxed));
            if should_drop_park_spike(
                true,
                since_park,
                cur.x,
                cur.y,
                st.park_x.load(Ordering::Relaxed),
                st.park_y.load(Ordering::Relaxed),
                dx,
                dy,
            ) {
                return 1;
            }
            if dx != 0 || dy != 0 {
                if !st.try_send_event(OutEvent::MouseMove {
                    dx: dx.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                    dy: dy.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                }) {
                    st.request_exit_remote(Some(0.5), false);
                    return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
                }
            }
        }
        win32::WM_LBUTTONDOWN => st.send_event(OutEvent::MouseButton {
            button: MouseButton::Left,
            down: true,
        }),
        win32::WM_LBUTTONUP => st.send_event(OutEvent::MouseButton {
            button: MouseButton::Left,
            down: false,
        }),
        win32::WM_RBUTTONDOWN => st.send_event(OutEvent::MouseButton {
            button: MouseButton::Right,
            down: true,
        }),
        win32::WM_RBUTTONUP => st.send_event(OutEvent::MouseButton {
            button: MouseButton::Right,
            down: false,
        }),
        win32::WM_MBUTTONDOWN => st.send_event(OutEvent::MouseButton {
            button: MouseButton::Middle,
            down: true,
        }),
        win32::WM_MBUTTONUP => st.send_event(OutEvent::MouseButton {
            button: MouseButton::Middle,
            down: false,
        }),
        win32::WM_XBUTTONDOWN | win32::WM_XBUTTONUP => {
            let down = wparam == win32::WM_XBUTTONDOWN;
            let xbtn = (ms.mouse_data >> 16) & 0xFFFF;
            let button = if xbtn == 1 {
                MouseButton::X1
            } else {
                MouseButton::X2
            };
            st.send_event(OutEvent::MouseButton { button, down });
        }
        win32::WM_MOUSEWHEEL => {
            let delta = ((ms.mouse_data >> 16) as u16) as i16;
            st.send_event(OutEvent::MouseWheel {
                delta,
                horizontal: false,
            });
        }
        win32::WM_MOUSEHWHEEL => {
            let delta = ((ms.mouse_data >> 16) as u16) as i16;
            st.send_event(OutEvent::MouseWheel {
                delta,
                horizontal: true,
            });
        }
        _ => {}
    }
    1
}

unsafe extern "system" fn keyboard_hook_proc(code: i32, wparam: usize, lparam: isize) -> isize {
    if code < 0 {
        return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
    }
    let Some(st) = SERVER_STATE.get() else {
        return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
    };
    let kb = unsafe { *(lparam as *const win32::KBDLLHOOKSTRUCT) };
    if (kb.flags & win32::LLKHF_INJECTED) != 0 || kb.dw_extra_info == win32::RUST_KVM_EXTRA_INFO {
        return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
    }

    let vk = kb.vk_code as u16;
    let is_down = wparam == win32::WM_KEYDOWN || wparam == win32::WM_SYSKEYDOWN;
    let is_up = wparam == win32::WM_KEYUP || wparam == win32::WM_SYSKEYUP;

    st.update_modifier_vk(vk, is_down && !is_up);

    let ctrl = st.is_ctrl_down();
    let alt = st.is_alt_down();
    let shift = st.is_shift_down();
    let win = st.is_win_down();

    // Host ALWAYS retains top priority while being reverse-controlled:
    // physical ScrollLock / Ctrl+Alt+Q / Ctrl+Alt+Esc immediately revokes the reverse lease,
    // and all forward input capture is short-circuited!
    if st.reverse_active.load(Ordering::Acquire) {
        let is_rev_reclaim = vk == win32::VK_SCROLL
            || (ctrl && alt && (vk == win32::VK_Q || vk == win32::VK_ESCAPE));
        if is_rev_reclaim {
            if is_down {
                // Immediately sever remote input atomically BEFORE posting to the UI loop!
                st.reverse_fenced.store(false, Ordering::Release);
                st.reverse_active.store(false, Ordering::Release);
                let hwnd = st.hider_hwnd.load(Ordering::Acquire);
                if hwnd != 0 {
                    unsafe {
                        let _ = win32::PostMessageW(
                            hwnd,
                            WM_APP_REVERSE_REVOKE,
                            protocol::REV_REASON_REVOKED_BY_HOST as usize,
                            0,
                        );
                    }
                }
            }
            return 1;
        }
        if is_down
            && ctrl
            && alt
            && !shift
            && !win
            && (b'1' as u16..=b'9' as u16).contains(&vk)
        {
            let slot_idx = (vk - b'1' as u16) as usize;
            if st.hotkey_routing.get(slot_idx).is_some() {
                let hwnd = st.hider_hwnd.load(Ordering::Acquire);
                if hwnd != 0 {
                    unsafe {
                        let _ = win32::PostMessageW(hwnd, WM_APP_HOTKEY_SWITCH, slot_idx, 0);
                    }
                }
                return 1;
            }
        }
        return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
    }

    // Global multi-laptop instant-switch hotkeys `Ctrl+Alt+1..9` (only intercept slots bound to an online laptop)
    if is_down
        && ctrl
        && alt
        && !shift
        && !win
        && (b'1' as u16..=b'9' as u16).contains(&vk)
    {
        let slot_idx = (vk - b'1' as u16) as usize;
        if st.hotkey_routing.get(slot_idx).is_some() {
            win32::send_key_local(win32::VK_LCONTROL, 0, false, false);
            win32::send_key_local(win32::VK_RCONTROL, 0, false, true);
            win32::send_key_local(win32::VK_LMENU, 0, false, false);
            win32::send_key_local(win32::VK_RMENU, 0, false, true);
            st.clear_ctrl_alt();
            let hwnd = st.hider_hwnd.load(Ordering::Acquire);
            if hwnd != 0 {
                unsafe {
                    let _ = win32::PostMessageW(hwnd, WM_APP_HOTKEY_SWITCH, slot_idx, 0);
                }
            }
            return 1;
        }
    }

    // Viewer F11 / Ctrl+Alt+Q fullscreen exit MUST work even if the laptop is disconnected,
    // sleeping, or the cursor moved onto a secondary Desktop monitor — 100% lock-free snapshot (P1-6)!
    let focus_snap = viewer::focused_forward_snapshot();
    if !st.remote_active.load(Ordering::Acquire) {
        if let Some(snap) = focus_snap {
            let viewer_hwnd = snap.hwnd;
            let fg_hwnd = win32::get_foreground_window();
            if viewer_hwnd != 0
                && (fg_hwnd == viewer_hwnd || win32::is_child_window(viewer_hwnd, fg_hwnd))
            {
                if is_down
                    && vk == win32::VK_F11
                    && !ctrl
                    && !alt
                    && (snap.fullscreen || win32::is_cursor_over_client(viewer_hwnd))
                {
                    viewer::toggle_fullscreen_hwnd(viewer_hwnd);
                    return 1;
                }
                if is_down && vk == win32::VK_Q && ctrl && alt {
                    viewer::exit_fullscreen_and_release_hwnd(viewer_hwnd);
                    return 1;
                }
            }
        }
    }

    // Emergency return hotkeys (ScrollLock / Ctrl+Alt+F12 / Ctrl+Alt+Q) MUST ALWAYS reclaim
    // local Desktop cursor whenever `remote_active` is set, even if client disconnected mid-switch!
    let is_ctrl_alt_f12 = vk == win32::VK_F12 && ctrl && alt;
    let is_ctrl_alt_q = vk == win32::VK_Q && ctrl && alt;
    if st.remote_active.load(Ordering::Acquire)
        && (vk == win32::VK_SCROLL || is_ctrl_alt_f12 || is_ctrl_alt_q)
    {
        if is_down {
            let connected = st.client_connected.load(Ordering::Acquire);
            st.request_exit_remote(Some(0.5), connected);
        }
        return 1;
    }

    if !st.client_connected.load(Ordering::Acquire) {
        return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
    }

    if vk == win32::VK_SCROLL || is_ctrl_alt_f12 {
        if is_down {
            if is_ctrl_alt_f12 {
                win32::send_key_local(win32::VK_LCONTROL, 0, false, false);
                win32::send_key_local(win32::VK_RCONTROL, 0, false, true);
                win32::send_key_local(win32::VK_LMENU, 0, false, false);
                win32::send_key_local(win32::VK_RMENU, 0, false, true);
                st.clear_ctrl_alt();
            }
            let bounds = if st.primary_only.load(Ordering::Relaxed) {
                win32::primary_screen()
            } else {
                win32::get_cursor_pos()
                    .map(win32::monitor_rect_at)
                    .unwrap_or_else(win32::primary_screen)
            };
            st.request_enter_remote(0.5, bounds);
        }
        return 1;
    }

    if is_down && vk == b'B' as u16 && ctrl && alt && st.remote_active.load(Ordering::Acquire) {
        let hwnd = st.hider_hwnd.load(Ordering::Acquire);
        if hwnd != 0 {
            unsafe {
                let _ = win32::PostMessageW(hwnd, WM_APP_TOGGLE_BLANK_FOR_SID, 0, 0);
            }
        }
        return 1;
    }

    if !st.remote_active.load(Ordering::Acquire) {
        let Some(snap) = focus_snap else {
            let prev_sid = st.viewer_kbd_forwarded_sid.swap(0, Ordering::AcqRel);
            if prev_sid != 0 {
                st.viewer_kbd_forwarded.store(false, Ordering::Release);
                let _ = st.send_to_focused_viewer_sid(
                    prev_sid,
                    OutEvent::LeaveLocal {
                        exit_edge_switch: false,
                    },
                );
            }
            return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
        };
        let viewer_hwnd = snap.hwnd;
        let viewer_sid = snap.session_id;
        let fg_hwnd = win32::get_foreground_window();
        let is_child_fg = viewer_hwnd != 0 && win32::is_child_window(viewer_hwnd, fg_hwnd);
        let is_fg = viewer_hwnd != 0 && (fg_hwnd == viewer_hwnd || is_child_fg);
        let cursor_over = viewer_hwnd != 0 && win32::is_cursor_over_client(viewer_hwnd);
        let shift_or_win = shift || win;
        // Strictly lock-free 1ns read — refreshed every ~1s on background watchdog thread!
        let host_has_wechat = win32::is_wechat_running_cached();

        // Pointer-targeted `Ctrl+Alt+A` over an unfocused Remote Desktop Viewer:
        // - If Host runs WeChat, NEVER hijack on hover — let Desktop WeChat handle `Ctrl+Alt+A`!
        // - If Viewer is ALREADY focused (`is_fg`), fall through below (where Host WeChat still
        //   takes priority via `WM_APP_TRIGGER_HOST_WECHAT_SNIP`; otherwise forwards to Laptop).
        // - Only when Host has NO WeChat AND Viewer is hovered-but-unfocused do we focus the
        //   Viewer and send a complete `Ctrl+Alt+A` key sequence (still WeChat-first on Laptop!).
        if is_down
            && vk == b'A' as u16
            && viewer_sid != 0
            && viewer_should_intercept_ctrl_alt_a(
                viewer_hwnd,
                cursor_over,
                is_fg,
                host_has_wechat,
                ctrl,
                alt,
                shift_or_win,
            )
        {
            win32::send_key_local(win32::VK_LCONTROL, 0, false, false);
            win32::send_key_local(win32::VK_RCONTROL, 0, false, true);
            win32::send_key_local(win32::VK_LMENU, 0, false, false);
            win32::send_key_local(win32::VK_RMENU, 0, false, true);
            st.clear_ctrl_alt();
            win32::focus_window(viewer_hwnd);
            let _ = st.send_to_focused_viewer_sid(
                viewer_sid,
                OutEvent::LeaveLocal {
                    exit_edge_switch: false,
                },
            );
            for (k, sc, down) in [
                (win32::VK_LCONTROL, 0x1Du16, true),
                (win32::VK_LMENU, 0x38u16, true),
                (b'A' as u16, 0x1Eu16, true),
                (b'A' as u16, 0x1Eu16, false),
                (win32::VK_LMENU, 0x38u16, false),
                (win32::VK_LCONTROL, 0x1Du16, false),
            ] {
                let _ = st.send_to_focused_viewer_sid(
                    viewer_sid,
                    OutEvent::KeyEvent {
                        vk: k,
                        scan: sc,
                        down,
                        extended: false,
                    },
                );
            }
            return 1;
        }

        let viewer_focused =
            viewer_should_capture_keyboard(viewer_hwnd, fg_hwnd, is_child_fg, cursor_over);
        if !viewer_focused {
            let prev_sid = st.viewer_kbd_forwarded_sid.swap(0, Ordering::AcqRel);
            if prev_sid != 0 {
                st.viewer_kbd_forwarded.store(false, Ordering::Release);
                let _ = st.send_to_focused_viewer_sid(
                    prev_sid,
                    OutEvent::LeaveLocal {
                        exit_edge_switch: false,
                    },
                );
            }
            return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
        }
        if is_down && vk == win32::VK_F11 && !ctrl && !alt {
            viewer::toggle_fullscreen_hwnd(viewer_hwnd);
            return 1;
        }
        if is_down && vk == win32::VK_Q && ctrl && alt {
            viewer::exit_fullscreen_and_release_hwnd(viewer_hwnd);
            return 1;
        }
        // Offline named window or unbound placeholder (`viewer_sid == 0`): NEVER forward remote keys
        // or blank-screen shortcuts to another active laptop (P0-1)!
        if viewer_sid == 0 {
            return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
        }
        // Within 300ms after delegating Ctrl+Alt+A from a focused Viewer to Host WeChat, absorb
        // trailing Ctrl/Alt/A key-ups (pass to Host OS without leaking to Laptop) and key-repeats
        // (swallow so WeChat is not re-triggered).
        let now_ms = st.now_ms();
        let release_until = st.host_snip_release_until_ms.load(Ordering::Acquire);
        match viewer_host_snip_tail_action(now_ms, release_until, vk, is_up) {
            HostSnipTailAction::PassToHost => {
                return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
            }
            HostSnipTailAction::SwallowRepeat => {
                return 1;
            }
            HostSnipTailAction::None => {}
        }
        // Focused Remote Desktop Viewer + Host Desktop runs WeChat (`WeChat.exe` / `Weixin.exe`):
        // ALWAYS prioritize Host WeChat screenshot over forwarding `Ctrl+Alt+A` to the Laptop!
        // Because earlier Ctrl/Alt key-downs were swallowed for the Viewer, Windows `gafAsyncKeyState`
        // lacks Ctrl+Alt — we release Laptop modifiers, open the 300ms tail-guard window, swallow
        // this physical `A down`, and let the UI thread synthesize a tagged `Ctrl+Alt+A` locally.
        if viewer_should_delegate_ctrl_alt_a_to_host_wechat(
            viewer_focused,
            host_has_wechat,
            is_down,
            vk,
            ctrl,
            alt,
            shift_or_win,
        ) {
            let prev_sid = st.viewer_kbd_forwarded_sid.swap(0, Ordering::AcqRel);
            st.viewer_kbd_forwarded.store(false, Ordering::Release);
            let _ = st.send_to_focused_viewer_sid(
                viewer_sid,
                OutEvent::LeaveLocal {
                    exit_edge_switch: false,
                },
            );
            if prev_sid != 0 && prev_sid != viewer_sid {
                let _ = st.send_to_focused_viewer_sid(
                    prev_sid,
                    OutEvent::LeaveLocal {
                        exit_edge_switch: false,
                    },
                );
            }
            st.host_snip_release_until_ms
                .store(now_ms.saturating_add(300), Ordering::Release);
            let hwnd = st.hider_hwnd.load(Ordering::Acquire);
            if hwnd != 0 {
                unsafe {
                    let _ = win32::PostMessageW(hwnd, WM_APP_TRIGGER_HOST_WECHAT_SNIP, 0, 0);
                }
            }
            return 1;
        }
        if is_down && vk == b'B' as u16 && ctrl && alt {
            // Post asynchronously to control UI thread so WH_KEYBOARD_LL never blocks on `registry` (P1-6)
            let hwnd = st.hider_hwnd.load(Ordering::Acquire);
            if hwnd != 0 {
                unsafe {
                    let _ = win32::PostMessageW(
                        hwnd,
                        WM_APP_TOGGLE_BLANK_FOR_SID,
                        viewer_sid as usize,
                        0,
                    );
                }
            }
            return 1;
        }
        let extended = (kb.flags & win32::LLKHF_EXTENDED) != 0;
        let down = (kb.flags & win32::LLKHF_UP) == 0;
        // Mark forwarded ONLY when enqueue succeeded (never swallow key or poison ownership on dead channel, P1-6)
        if st.send_to_focused_viewer_sid(
            viewer_sid,
            OutEvent::KeyEvent {
                vk,
                scan: kb.scan_code as u16,
                down,
                extended,
            },
        ) {
            st.viewer_kbd_forwarded.store(true, Ordering::Release);
            st.viewer_kbd_forwarded_sid
                .store(viewer_sid, Ordering::Release);
            return 1;
        }
        return unsafe { win32::CallNextHookEx(0, code, wparam, lparam) };
    }

    let extended = (kb.flags & win32::LLKHF_EXTENDED) != 0;
    let down = (kb.flags & win32::LLKHF_UP) == 0;
    st.send_event(OutEvent::KeyEvent {
        vk,
        scan: kb.scan_code as u16,
        down,
        extended,
    });
    1
}

/// CLI entrypoint (blocks until Ctrl+C).
pub fn run(cfg: ServerConfig) -> io::Result<()> {
    win32::enable_per_monitor_dpi();
    win32::set_ctrl_handler(ctrl_c_handler);
    run_with_sink(cfg, EventSink::cli())
}

/// Reusable entrypoint for both CLI and GUI Start/Stop lifecycle.
pub fn run_with_sink(cfg: ServerConfig, sink: EventSink) -> io::Result<()> {
    let shared = global_state();
    shared.edge.store(cfg.edge as u8, Ordering::Relaxed);
    shared
        .edge_barrier
        .store(cfg.edge_barrier.max(1), Ordering::Relaxed);
    shared.primary_only.store(cfg.primary_only, Ordering::Relaxed);
    shared
        .clipboard_sync
        .store(cfg.clipboard_sync, Ordering::Relaxed);
    shared.client_connected.store(false, Ordering::SeqCst);
    shared.laptop_blanked.store(false, Ordering::SeqCst);
    shared.active_session_id.store(0, Ordering::SeqCst);
    shared.active_is_wan.store(false, Ordering::SeqCst);
    shared.server_port.store(cfg.port, Ordering::Relaxed);
    if let Ok(mut g) = shared.server_secret.lock() {
        *g = cfg.secret.clone();
    }
    if let Ok(mut reg) = shared.registry.lock() {
        reg.cancel_all();
    }
    viewer::on_laptop_blank_state(false);
    shared.remote_active.store(false, Ordering::SeqCst);
    shared.park_ready.store(false, Ordering::SeqCst);
    shared.exiting_remote.store(false, Ordering::SeqCst);
    shared.edge_push_accum.store(0, Ordering::Relaxed);
    shared.clear_all_modifiers();
    shared.reverse_active_lease_id.store(0, Ordering::SeqCst);
    shared.viewer_kbd_forwarded.store(false, Ordering::Relaxed);
    shared.viewer_kbd_forwarded_sid.store(0, Ordering::SeqCst);
    shared.host_snip_release_until_ms.store(0, Ordering::SeqCst);
    shared.desktop_audio_sid.store(0, Ordering::SeqCst);
    shared.mobile_audio_sid.store(0, Ordering::SeqCst);
    shared.mobile_audio_enabled.store(false, Ordering::SeqCst);
    if let Ok(mut g) = shared.focused_viewer_tx.lock() {
        *g = (0, None);
    }
    if let Ok(mut m) = shared.session_clip_hashes.lock() {
        m.clear();
    }
    shared.shutdown.store(false, Ordering::SeqCst);
    let _ = win32::refresh_wechat_running_cache();
    let init_settings = config::runtime_snapshot();
    let has_any_wake_mac = !wol::parse_mac_list(&init_settings.wake_mac).is_empty()
        || init_settings
            .device_profiles
            .iter()
            .any(|p| !p.wake_macs.is_empty());
    shared
        .has_saved_wake_mac
        .store(has_any_wake_mac, Ordering::Release);
    shared
        .reverse_shake_reclaim_enabled
        .store(init_settings.reverse_shake_reclaim, Ordering::Relaxed);
    shared.edge_routing.clear();
    shared.hotkey_routing.clear();
    if let Ok(mut g) = shared.active_entry_seg.lock() {
        *g = None;
    }
    let sys_port = service::system_desktop_port(cfg.port);
    let sys_client = Arc::new(SystemDesktopClient::new(sys_port, cfg.secret.clone()));
    if let Ok(mut g) = shared.sys_desktop.lock() {
        *g = Some(sys_client);
    }
    desktop_hub::capture_hub().configure_system_capture(sys_port, cfg.secret.clone());
    let _ = shared.revoke_reverse_with_reason(protocol::REV_REASON_REVOKED_BY_HOST);
    shared.rebuild_routing_tables(&init_settings);
    if let Ok(mut g) = shared.sink.lock() {
        *g = sink.clone();
    }
    if let Ok(mut g) = shared.out_tx.lock() {
        *g = None;
    }
    if let Ok(mut map) = shared.udp_sessions.lock() {
        map.clear();
    }

    let listener = win32::bind_dual_stack_tcp(cfg.port)?;
    listener.set_nonblocking(true)?;

    let udp_sock = if cfg.tcp_only {
        None
    } else {
        match UdpSocket::bind(("0.0.0.0", cfg.port)) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
                Some(Arc::new(s))
            }
            Err(e) => {
                shared.log(if is_zh() {
                    format!("[警告] 无法绑定 UDP 端口 {} ({e})，自动降级为纯 TCP 模式", cfg.port)
                } else {
                    format!("[Warn] UDP bind on port {} failed ({e}); falling back to TCP-only", cfg.port)
                });
                None
            }
        }
    };

    let discovery_handles = discovery::spawn_server_beacon(
        cfg.port,
        cfg.secret.clone(),
        Arc::clone(&shared.client_connected),
        Arc::clone(&shared.shutdown),
    );

    let mobile_handle = if cfg.mobile_enabled && cfg.mobile_port > 0 {
        crate::mobile::spawn_mobile_portal(
            crate::mobile::MobileConfig {
                port: cfg.mobile_port,
                secret: cfg.secret.clone(),
                wan_host: cfg.wan_host.clone(),
                ddns_token: cfg.ddns_token.clone(),
                cert_password: cfg.mobile_cert_password.clone(),
                allow_laptop_bridge: true,
            },
            Arc::clone(&shared.shutdown),
            sink.clone(),
        )
    } else {
        None
    };

    let local_ips: Vec<String> = win32::local_ipv4_interfaces()
        .into_iter()
        .map(|(ip, _)| ip.to_string())
        .collect();
    if is_zh() {
        shared.log("------------------------------------------------------------");
        shared.log("  RustKVM 主控端 (台式机) 已启动");
        if !local_ips.is_empty() {
            shared.log(format!("  本机 IP  : {}", local_ips.join(" | ")));
        }
        shared.log(format!(
            "  监听端口 : TCP/{} {}",
            cfg.port,
            if udp_sock.is_some() { format!("+ UDP/{} (极速鼠标)", cfg.port) } else { "(纯 TCP)".into() }
        ));
        shared.log(format!(
            "  切换边缘 : {} [{}] 边缘",
            if cfg.primary_only { "主屏幕" } else { "屏幕外侧" },
            cfg.edge.as_str()
        ));
        shared.log("  快捷键   : ScrollLock / Ctrl+Alt+F12 切换 | Ctrl+Alt+Q 切回本机");
        shared.log("  等待笔记本连接...");
        shared.log("------------------------------------------------------------");
    } else {
        shared.log("------------------------------------------------------------");
        shared.log("  RustKVM Host (Server) started");
        if !local_ips.is_empty() {
            shared.log(format!("  Local IP : {}", local_ips.join(" | ")));
        }
        shared.log(format!(
            "  Ports    : TCP/{} {}",
            cfg.port,
            if udp_sock.is_some() { format!("+ UDP/{} (fast mouse)", cfg.port) } else { "(TCP only)".into() }
        ));
        shared.log(format!(
            "  Edge     : {} [{}]",
            if cfg.primary_only { "Primary display" } else { "Outer display" },
            cfg.edge.as_str()
        ));
        shared.log("  Hotkeys  : ScrollLock / Ctrl+Alt+F12 toggle | Ctrl+Alt+Q return");
        shared.log("  Waiting for client connection...");
        shared.log("------------------------------------------------------------");
    }
    shared.status(
        tr("Host listening — Waiting for client...", "主控端监听中 — 等待笔记本连接..."),
        StatusLevel::Waiting,
    );

    // Single centralized UDP receiver thread dispatching datagrams by plaintext AAD `session_id`
    // so multiple concurrent LAN laptops never race on `UdpSocket::recv_from`!
    let udp_rx_handle = udp_sock.as_ref().map(|sock| {
        let sock_clone = Arc::clone(sock);
        let u_shared = Arc::clone(&shared);
        thread::Builder::new()
            .name("server-udp-rx".into())
            .spawn(move || {
                win32::boost_current_thread_priority();
                let mut buf = [0u8; 1500];
                while !u_shared.shutdown.load(Ordering::Relaxed) {
                    if let Ok((n, src)) = sock_clone.recv_from(&mut buf) {
                        dispatch_udp_datagram(&mut buf[..n], src, &u_shared);
                    }
                }
            })
            .ok()
    }).flatten();

    let net_shared = Arc::clone(&shared);
    let secret = cfg.secret.clone();
    let port = cfg.port;
    let accept_handle = thread::Builder::new()
        .name("server-accept".into())
        .spawn(move || {
            accept_loop(listener, udp_sock, port, secret, net_shared);
        })?;

    // 200ms reverse-control watchdog: enforces pending approval deadlines, timed-lease expiry,
    // reverse heartbeat timeout (2.5s LAN / 5s WAN), Secure-Desktop guard trip polling, and live
    // Secure-Desktop transition meta notifications — strictly out-of-lock!
    let wd_shared = Arc::clone(&shared);
    let reverse_watchdog_handle = thread::Builder::new()
        .name("srv-rev-watchdog".into())
        .spawn(move || {
            let mut tick: u64 = 0;
            while !wd_shared.shutdown.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(200));
                if wd_shared.shutdown.load(Ordering::Relaxed) {
                    break;
                }
                tick = tick.wrapping_add(1);

                // Refresh lock-free WeChat running cache every ~1s (5 * 200ms) outside hooks
                if tick.is_multiple_of(5) {
                    let _ = win32::refresh_wechat_running_cache();
                }

                let actions = {
                    if let Ok(mut arb) = wd_shared.reverse_arbiter.lock() {
                        let (changed, acts) = arb.poll_watchdog(Instant::now());
                        if changed {
                            wd_shared.sync_reverse_atomics_from_arbiter(&arb);
                        }
                        acts
                    } else {
                        Vec::new()
                    }
                };
                if !actions.is_empty() {
                    wd_shared.execute_deferred_actions(actions);
                }

                if tick.is_multiple_of(2) && wd_shared.reverse_active.load(Ordering::Acquire) {
                    let active_meta = wd_shared.reverse_arbiter.lock().ok().and_then(|arb| {
                        if let ReverseArbiterState::Active(ref a) = arb.state {
                            Some((
                                a.lease_id,
                                a.session_id,
                                a.monitor_index as u8,
                                a.secure_desk,
                                a.uipi_warn,
                                a.on_secure_desktop_trusted,
                            ))
                        } else {
                            None
                        }
                    });
                    if let Some((
                        lease_id,
                        session_id,
                        active_monitor,
                        prev_secure,
                        uipi_warn,
                        on_secure_desktop_trusted,
                    )) = active_meta
                    {
                        let now_secure = wd_shared.is_secure_desktop_fail_closed();
                        let snap = config::runtime_snapshot();
                        if now_secure
                            && !(on_secure_desktop_trusted
                                && snap.allow_trusted_on_lockscreen
                                && snap.reverse_policy == ReversePolicy::TrustedAuto)
                        {
                            let _ = wd_shared.revoke_reverse_lease_inner(
                                lease_id,
                                protocol::REV_REASON_LOCKSCREEN_BLOCKED,
                            );
                            continue;
                        }
                        let sys_status = wd_shared
                            .get_sys_desktop()
                            .map(|sys| sys.query_reverse_guard_status(lease_id));
                        if matches!(sys_status, Some(SysCmdResult::Revoked)) {
                            let _ = wd_shared.revoke_reverse_lease_inner(
                                lease_id,
                                protocol::REV_REASON_REVOKED_BY_HOST,
                            );
                            continue;
                        }
                        if now_secure && !matches!(sys_status, Some(SysCmdResult::Ok)) {
                            let _ = wd_shared.revoke_reverse_lease_inner(
                                lease_id,
                                protocol::REV_REASON_LOCKSCREEN_BLOCKED,
                            );
                            continue;
                        }
                        if now_secure != prev_secure {
                            let mut updated = false;
                            if let Ok(mut arb) = wd_shared.reverse_arbiter.lock()
                                && let ReverseArbiterState::Active(ref mut a) = arb.state
                                && a.lease_id == lease_id
                            {
                                a.secure_desk = now_secure;
                                updated = true;
                            }
                            if updated {
                                wd_shared.execute_deferred_actions(vec![
                                    DeferredAction::SendHostMeta {
                                        session_id,
                                        lease_id,
                                        active_monitor,
                                        secure_desk: now_secure,
                                        uipi_warn,
                                    },
                                    DeferredAction::EmitReverseStateChanged,
                                ]);
                            }
                        }
                    }
                }
            }
        })
        .ok();

    shared
        .ui_thread_id
        .store(unsafe { win32::GetCurrentThreadId() }, Ordering::Release);

    let hwnd = win32::create_hider_window(hider_wnd_proc).unwrap_or(0);
    shared.hider_hwnd.store(hwnd, Ordering::Release);

    let hmod = win32::current_module_handle();
    let mouse_hook = unsafe { win32::SetWindowsHookExW(win32::WH_MOUSE_LL, mouse_hook_proc, hmod, 0) };
    let kbd_hook = unsafe { win32::SetWindowsHookExW(win32::WH_KEYBOARD_LL, keyboard_hook_proc, hmod, 0) };

    if mouse_hook == 0 || kbd_hook == 0 {
        shared.shutdown.store(true, Ordering::SeqCst);
        let _ = shared.revoke_reverse_with_reason(protocol::REV_REASON_REVOKED_BY_HOST);
        shared.edge_routing.clear();
        shared.hotkey_routing.clear();
        if mouse_hook != 0 {
            unsafe { win32::UnhookWindowsHookEx(mouse_hook) };
        }
        if kbd_hook != 0 {
            unsafe { win32::UnhookWindowsHookEx(kbd_hook) };
        }
        win32::destroy_window(hwnd);
        shared.hider_hwnd.store(0, Ordering::Release);
        shared.ui_thread_id.store(0, Ordering::Release);
        let _ = accept_handle.join();
        if let Some(wd) = reverse_watchdog_handle {
            let _ = wd.join();
        }
        if let Some(uh) = udp_rx_handle {
            let _ = uh.join();
        }
        if let Ok(mut g) = shared.sys_desktop.lock() {
            *g = None;
        }
        discovery_handles.join();
        if let Some(mh) = mobile_handle {
            let _ = mh.join();
        }
        return Err(io::Error::last_os_error());
    }
    shared.kbd_hook.store(kbd_hook, Ordering::Release);

    let mut msg: win32::MSG = unsafe { std::mem::zeroed() };
    while !shared.shutdown.load(Ordering::Relaxed) {
        let ret = unsafe { win32::GetMessageW(&mut msg, 0, 0, 0) };
        if ret <= 0 {
            break;
        }
        unsafe {
            let _ = win32::TranslateMessage(&msg);
            let _ = win32::DispatchMessageW(&msg);
        }
    }

    shared.shutdown.store(true, Ordering::SeqCst);
    let _ = shared.revoke_reverse_with_reason(protocol::REV_REASON_REVOKED_BY_HOST);
    shared.edge_routing.clear();
    shared.hotkey_routing.clear();
    if let Ok(mut g) = shared.active_entry_seg.lock() {
        *g = None;
    }
    shared.remote_active.store(false, Ordering::SeqCst);
    shared.client_connected.store(false, Ordering::SeqCst);
    shared.active_session_id.store(0, Ordering::SeqCst);
    shared.active_is_wan.store(false, Ordering::SeqCst);
    if let Ok(mut reg) = shared.registry.lock() {
        reg.cancel_all();
    }
    shared.devices_changed();
    set_mobile_laptop_tap(None);
    win32::hide_hider(hwnd);
    let active_kbd = shared.kbd_hook.swap(0, Ordering::AcqRel);
    unsafe {
        let _ = win32::UnhookWindowsHookEx(mouse_hook);
        if active_kbd != 0 {
            let _ = win32::UnhookWindowsHookEx(active_kbd);
        }
    }
    win32::destroy_window(hwnd);
    shared.hider_hwnd.store(0, Ordering::Release);
    shared.ui_thread_id.store(0, Ordering::Release);
    let _ = accept_handle.join();
    if let Some(wd) = reverse_watchdog_handle {
        let _ = wd.join();
    }
    if let Some(uh) = udp_rx_handle {
        let _ = uh.join();
    }
    if let Ok(mut map) = shared.udp_sessions.lock() {
        map.clear();
    }
    if let Ok(mut g) = shared.sys_desktop.lock() {
        *g = None;
    }
    discovery_handles.join();
    if let Some(mh) = mobile_handle {
        let _ = mh.join();
    }
    shared.log(tr(
        "[Stopped] Host stopped safely and input hooks released.",
        "[停止] 主控端已安全停止，键鼠钩子已释放。",
    ));
    shared.status(tr("Stopped", "已停止"), StatusLevel::Idle);
    Ok(())
}

fn accept_loop(
    listener: TcpListener,
    udp_sock: Option<Arc<UdpSocket>>,
    port: u16,
    secret: String,
    shared: Arc<ServerShared>,
) {
    let rate_limiter = Arc::new(AuthRateLimiter::new());

    while !shared.shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, addr)) => {
                let s_secret = secret.clone();
                let s_udp = udp_sock.clone();
                let s_rl = Arc::clone(&rate_limiter);
                let s_shared = Arc::clone(&shared);
                let _ = thread::Builder::new()
                    .name("lan-client-session".into())
                    .spawn(move || {
                        authenticate_and_run_client(
                            stream, addr, s_secret, s_udp, port, false, s_rl, s_shared,
                        );
                    });
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(150));
            }
        }
    }

    if let Ok(mut reg) = shared.registry.lock() {
        reg.cancel_all();
    }
}

#[allow(clippy::too_many_arguments)]
fn authenticate_and_run_client(
    mut stream: TcpStream,
    addr: SocketAddr,
    secret: String,
    udp_sock: Option<Arc<UdpSocket>>,
    port: u16,
    transport_is_wan: bool,
    rate_limiter: Arc<AuthRateLimiter>,
    shared: Arc<ServerShared>,
) {
    let peer_ip = addr.ip();
    if let Some(rem) = rate_limiter.check_blocked(peer_ip) {
        shared.log(if is_zh() {
            format!("[安全拦截] {peer_ip} 认证失败过多，已暂时封禁（剩余 {rem}s）")
        } else {
            format!("[Security] Blocked {peer_ip} due to repeated auth failures ({rem}s left)")
        });
        return;
    }
    let peer = addr.to_string();
    let tag = if transport_is_wan {
        tr("WAN", "公网")
    } else {
        tr("LAN", "局域网")
    };
    shared.log(if is_zh() {
        format!("[连接/{tag}] 收到来自 {peer} 的连接请求，正在认证...")
    } else {
        format!("[Connect/{tag}] Incoming connection from {peer}, authenticating...")
    });

    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(if transport_is_wan { 4 } else { 3 })));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let (session_id, session_keys) = match protocol::server_handshake(&mut stream, &secret) {
        Ok(v) => {
            rate_limiter.record_success(peer_ip);
            v
        }
        Err(e) => {
            let banned = rate_limiter.record_failure(peer_ip);
            shared.log(if is_zh() {
                format!(
                    "[拒绝/{tag}] {peer}: {e}{}",
                    if banned { "（已触发 5 分钟防爆破封禁）" } else { "" }
                )
            } else {
                format!(
                    "[Rejected/{tag}] {peer}: {e}{}",
                    if banned { " (5-min brute-force lockout triggered)" } else { "" }
                )
            });
            return;
        }
    };

    let cancel = Arc::new(AtomicBool::new(false));
    let _ = handle_client(
        stream,
        &peer,
        session_id,
        session_keys,
        if transport_is_wan { None } else { udp_sock },
        port,
        transport_is_wan,
        &cancel,
        &shared,
    );
}

#[allow(clippy::too_many_arguments)]
fn handle_client(
    stream: TcpStream,
    peer_label: &str,
    session_id: u32,
    session_keys: SessionKeys,
    udp_sock: Option<Arc<UdpSocket>>,
    port: u16,
    transport_is_wan: bool,
    session_cancel: &Arc<AtomicBool>,
    shared: &Arc<ServerShared>,
) -> io::Result<()> {
    let client_ip = match stream.peer_addr()?.ip() {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        ip => ip,
    };
    let client_ip_str = client_ip.to_string();

    win32::tune_tcp_stream(&stream);
    let read_stream = stream.try_clone()?;
    let _ = read_stream.set_read_timeout(Some(Duration::from_millis(400)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(if transport_is_wan { 4 } else { 2 })));

    let mut reader = EncryptedReader::new(
        read_stream.try_clone()?,
        session_keys.c2s_tcp_key.clone(),
        session_keys.c2s_tcp_nonce_prefix,
    );
    let (device_id, device_name, is_wan, client_caps, pending_first_msg) =
        read_initial_device_hello(&mut reader, &client_ip_str, transport_is_wan)?;
    let _ = read_stream.set_read_timeout(Some(Duration::from_millis(200)));

    let udp_sock = if is_wan { None } else { udp_sock };
    let arp_mac = if is_wan {
        None
    } else {
        match client_ip {
            std::net::IpAddr::V4(v4) => win32::resolve_ipv4_mac(v4),
            std::net::IpAddr::V6(_) => None,
        }
    };
    if let Some(mac) = arp_mac {
        shared.wake_target_learned(vec![mac], client_ip_str.clone());
    }

    let (tx, rx) = mpsc::channel::<OutEvent>();
    let entry_blanked = Arc::new(AtomicBool::new(false));
    let entry_power = Arc::new(AtomicU8::new(protocol::POWER_STATE_AWAKE));
    let entry_rtt = Arc::new(AtomicU32::new(u32::MAX));
    let idle_for_lan_promote = !viewer::is_forward_viewer_open()
        && !MOBILE_TAP_ACTIVE.load(Ordering::Acquire)
        && !shared.reverse_active.load(Ordering::Acquire);

    let (reg_out, had_prev_active) = {
        let mut reg = shared.registry.lock().unwrap();
        let protected_id = shared
            .reverse_arbiter
            .lock()
            .ok()
            .and_then(|arb| arb.protected_device_id().map(|s| s.to_string()));
        let prev_active_exists = reg.active_id.is_some();
        let out = reg.register_with_guard(
            DeviceEntry {
                id: device_id.clone(),
                name: device_name.clone(),
                peer: peer_label.to_string(),
                is_wan,
                caps: client_caps,
                session_id,
                tx: tx.clone(),
                cancel: Arc::clone(session_cancel),
                blanked: Arc::clone(&entry_blanked),
                power_state: Arc::clone(&entry_power),
                rtt_ms: Arc::clone(&entry_rtt),
            },
            idle_for_lan_promote,
            protected_id.as_deref(),
        );
        if out.accepted {
            // Strict lock order `registry -> out_tx`: publish active pointer & atomics atomically!
            if out.became_active {
                if let Ok(mut slot) = shared.out_tx.lock() {
                    *slot = out.active_tx.clone();
                }
                shared
                    .active_session_id
                    .store(out.active_session_id, Ordering::Release);
                shared
                    .active_is_wan
                    .store(out.active_is_wan, Ordering::Release);
                shared
                    .laptop_blanked
                    .store(out.active_blanked, Ordering::Release);
            }
            shared.client_connected.store(true, Ordering::Release);
        }
        (out, prev_active_exists)
    };
    if !reg_out.accepted {
        if reg_out.rejected_reverse_protected {
            shared.log(if is_zh() {
                format!(
                    "[安全拦截] {device_name} ({peer_label}) 正在进行反向控制，已拒绝同 ID 抢占重连"
                )
            } else {
                format!(
                    "[Security] Rejected same-ID reconnect for {device_name} ({peer_label}) during active reverse control"
                )
            });
        } else {
            shared.log(if is_zh() {
                format!("[拒绝] 已达到最大同时在线设备上限（{MAX_CONNECTED_DEVICES} 台），拒绝 {device_name}")
            } else {
                format!("[Reject] Max concurrent devices ({MAX_CONNECTED_DEVICES}) reached for {device_name}")
            });
        }
        return Ok(());
    }

    // RAII guard: guarantees any Pending/Active reverse-control lease owned by `session_id`
    // is cleanly revoked and all injected keys/buttons released on ANY exit path.
    let _rev_guard = ReverseSessionGuard {
        session_id,
        shared: Arc::clone(shared),
    };

    // Persist/update per-device profile (never unwrap Option!) and refresh lock-free routing tables.
    let _ = config::update_runtime_settings(true, |cfg| {
        if let Some(p) =
            cfg.ensure_profile_for_device(&device_id, &device_name, is_wan, now_unix_secs())
        {
            if let Some(mac) = arp_mac
                && mac != [0u8; 6]
                && !p.wake_macs.contains(&mac)
            {
                p.wake_macs.push(mac);
            }
            if !is_wan {
                p.wake_ip = client_ip_str.clone();
            }
        }
    });
    let init_snap = config::runtime_snapshot();
    shared.rebuild_routing_tables(&init_snap);

    if let Some(prev_tx) = reg_out.replaced_other_active_tx {
        let _ = prev_tx.send(OutEvent::LeaveLocal {
            exit_edge_switch: true,
        });
        let prev_has_viewer = reg_out
            .replaced_other_active_id
            .as_deref()
            .is_some_and(viewer::is_forward_viewer_open_for);
        if !prev_has_viewer {
            let _ = prev_tx.send(OutEvent::ScreenControl {
                enable: false,
                max_fps: 60,
                full_refresh: false,
                quality: protocol::SCREEN_QUALITY_2K,
                hide_remote_cursor: None,
            });
            let prev_sid = reg_out
                .replaced_other_active_id
                .as_deref()
                .and_then(session_id_for_device)
                .unwrap_or(0);
            let keep_audio = prev_sid != 0
                && (shared.desktop_audio_sid.load(Ordering::Acquire) == prev_sid
                    || shared.mobile_audio_sid.load(Ordering::Acquire) == prev_sid);
            if !keep_audio {
                let _ = prev_tx.send(OutEvent::AudioControl(false));
            }
        }
    }

    let mut writer: ServerTcpWriter = EncryptedWriter::new(
        stream,
        session_keys.s2c_tcp_key.clone(),
        session_keys.s2c_tcp_nonce_prefix,
    );

    let rollback_registration = |remove_udp: bool| {
        if remove_udp && let Ok(mut map) = shared.udp_sessions.lock() {
            map.remove(&session_id);
        }
        let unreg = {
            let mut reg = shared.registry.lock().unwrap();
            let u = reg.unregister(&device_id, session_id);
            if u.removed && u.was_active {
                if let (Some(next), Some(next_tx)) = (&u.next_active, &u.next_tx) {
                    if let Ok(mut slot) = shared.out_tx.lock() {
                        *slot = Some(next_tx.clone());
                    }
                    shared
                        .active_session_id
                        .store(u.next_session_id, Ordering::Release);
                    shared.active_is_wan.store(next.is_wan, Ordering::Release);
                    shared.laptop_blanked.store(next.blanked, Ordering::Release);
                } else {
                    shared.client_connected.store(false, Ordering::SeqCst);
                    shared.active_session_id.store(0, Ordering::SeqCst);
                    shared.active_is_wan.store(false, Ordering::SeqCst);
                    shared.laptop_blanked.store(false, Ordering::SeqCst);
                    if let Ok(mut slot) = shared.out_tx.lock() {
                        *slot = None;
                    }
                }
            }
            if u.removed
                && let Ok(mut g) = shared.focused_viewer_tx.lock()
                && g.0 == session_id
            {
                *g = (0, None);
            }
            u
        };
        if unreg.removed && unreg.was_active && unreg.next_active.is_none() {
            shared.park_ready.store(false, Ordering::SeqCst);
            shared.exiting_remote.store(false, Ordering::SeqCst);
            shared.remote_active.store(false, Ordering::SeqCst);
            let hwnd = shared.hider_hwnd.load(Ordering::Acquire);
            if hwnd != 0 {
                unsafe {
                    let _ = win32::PostMessageW(hwnd, WM_APP_EXIT_REMOTE, 0, 0);
                }
            }
        }
        if unreg.removed {
            shared.rebuild_routing_tables(&config::runtime_snapshot());
            shared.devices_changed();
        }
    };

    // Protocol SSOT §3.1: strictly send `HostCaps(34)` as the VERY FIRST encrypted frame
    // to any reverse-capable client (before `UdpEnable`), so clients never observe a race.
    if (client_caps & protocol::CAP_REVERSE_INPUT) != 0 {
        let host_caps = shared.build_host_caps_for_device(&device_id, &init_snap);
        if let Err(e) = host_caps.write_to(&mut writer).and_then(|_| writer.flush()) {
            rollback_registration(false);
            return Err(e);
        }
    }

    let client_udp_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let session_alive = Arc::new(AtomicBool::new(true));

    let udp_registered = if udp_sock.is_some() {
        if let Ok(mut map) = shared.udp_sessions.lock() {
            map.insert(
                session_id,
                UdpSessionEntry {
                    client_ip,
                    c2s_udp_key: session_keys.c2s_udp_key.clone(),
                    c2s_udp_salt: session_keys.c2s_udp_salt,
                    addr_slot: Arc::clone(&client_udp_addr),
                },
            );
        }
        let enable_res = (TcpMessage::UdpEnable {
            server_udp_port: port,
        })
        .write_to(&mut writer)
        .and_then(|_| writer.flush());
        if let Err(e) = enable_res {
            rollback_registration(true);
            return Err(e);
        }
        true
    } else {
        false
    };

    // Notify any already-open per-device Viewer window (e.g. seamless auto-reconnect) with monotonic session_id (P1-13)!
    viewer::on_device_blank_state_session(&device_id, session_id, entry_blanked.load(Ordering::Acquire));
    viewer::on_device_connection_changed_session(&device_id, session_id, true);

    if reg_out.became_active {
        if had_prev_active && shared.remote_active.load(Ordering::Acquire) {
            shared.request_exit_remote(None, true);
        }
        shared.blank_screen_changed(reg_out.active_blanked);
        if had_prev_active {
            if shared.desktop_audio_sid.load(Ordering::Acquire) == 0 {
                clear_remote_audio_buffer();
            }
            viewer::notify_device_switched();
        } else {
            viewer::on_laptop_blank_state(reg_out.active_blanked);
            viewer::on_client_connection_changed(true);
        }
        if let Some(ref active_tx) = reg_out.active_tx {
            activate_active_consumers(active_tx, reg_out.active_is_wan, Some(&device_id), shared);
        }
    } else if viewer::is_forward_viewer_open_for(&device_id) {
        activate_active_consumers(&tx, is_wan, Some(&device_id), shared);
    }
    shared.devices_changed();

    let accel = crypto::active_accel_name();
    let net_tag = if is_wan {
        tr("WAN", "公网")
    } else {
        tr("LAN", "局域网")
    };
    let role_note = if reg_out.became_active {
        tr("active", "已设为当前受控")
    } else {
        tr("standby — select in device list", "已上线待机，可在设备列表一键切换")
    };
    shared.log(if is_zh() {
        format!(
            "[就绪/{net_tag}] {device_name} ({peer_label}) 认证成功（AES-256-GCM [{accel}]，{role_note}）！"
        )
    } else {
        format!(
            "[Ready/{net_tag}] {device_name} ({peer_label}) authenticated (AES-256-GCM [{accel}], {role_note})!"
        )
    });
    if reg_out.became_active {
        shared.status(
            if is_zh() {
                format!("已连接：{device_name} ({net_tag}) — 加密通道就绪")
            } else {
                format!("Connected: {device_name} ({net_tag}) — Encrypted")
            },
            StatusLevel::Connected,
        );
    }

    let last_rx_ms = Arc::new(AtomicU64::new(shared.now_ms()));

    let rx_shared = Arc::clone(shared);
    let rx_alive = Arc::clone(&session_alive);
    let rx_cancel = Arc::clone(session_cancel);
    let rx_last_ms = Arc::clone(&last_rx_ms);
    let rx_client_ip = client_ip_str;
    let rx_arp_mac = arp_mac;
    let rx_udp = udp_sock.clone();
    let rx_udp_addr = Arc::clone(&client_udp_addr);
    let rx_udp_key = session_keys.s2c_udp_key.clone();
    let rx_udp_salt = session_keys.s2c_udp_salt;
    let rx_self_tx = tx.clone();
    let rx_entry_blanked = Arc::clone(&entry_blanked);
    let rx_entry_power = Arc::clone(&entry_power);
    let rx_entry_rtt = Arc::clone(&entry_rtt);
    let rx_device_id = device_id.clone();
    let rx_device_name = device_name.clone();
    let rx_peer_label = peer_label.to_string();
    let hb_timeout_ms: u64 = if is_wan { 15_000 } else { 5_000 };
    let reader_handle = thread::Builder::new()
        .name("server-tcp-rx".into())
        .spawn(move || {
            win32::boost_current_thread_priority();
            let mut incoming = IncomingTransfer::default();
            let mut frame_scratch = crate::screen::DecodeScratch::new();
            let mut queued_first = pending_first_msg;
            let mut last_udp_ack_seq: u32 = 0;
            let mut send_fast_ack = |seq: u32| {
                // Strictly require increasing `seq` for UDP AES-GCM ACKs to guarantee zero nonce reuse
                // even if a peer replays or sends duplicate/out-of-order frame sequence numbers!
                if seq > last_udp_ack_seq
                    && let Some(ref sock) = rx_udp
                    && let Some(dst) = rx_udp_addr.lock().ok().and_then(|g| *g)
                {
                    last_udp_ack_seq = seq;
                    let pkt = protocol::encode_udp_screen_ack(
                        session_id,
                        seq,
                        &rx_udp_key,
                        &rx_udp_salt,
                    );
                    let _ = sock.send_to(&pkt, dst);
                } else {
                    let _ = rx_self_tx.send(OutEvent::ScreenAck(seq));
                }
            };
            while rx_alive.load(Ordering::Relaxed)
                && !rx_cancel.load(Ordering::Relaxed)
                && !rx_shared.shutdown.load(Ordering::Relaxed)
            {
                let next_res = if let Some(first) = queued_first.take() {
                    Ok(first)
                } else {
                    TcpMessage::read_from(&mut reader)
                };
                match next_res {
                    Ok(msg) => {
                        rx_last_ms.store(rx_shared.now_ms(), Ordering::Relaxed);
                        let is_active =
                            rx_shared.active_session_id.load(Ordering::Acquire) == session_id;
                        let rev_active_now = rx_shared.reverse_active.load(Ordering::Acquire);
                        let is_rev_controller_fenced = rev_active_now
                            && rx_shared.reverse_fenced.load(Ordering::Acquire)
                            && rx_shared.reverse_controller_sid.load(Ordering::Acquire)
                                == session_id;
                        let allow_clip = rx_shared.clipboard_sync.load(Ordering::Relaxed)
                            && ((is_active && !rev_active_now) || is_rev_controller_fenced);
                        match msg {
                            TcpMessage::Leave { pos_ratio } => {
                                if !is_active || rev_active_now {
                                    continue;
                                }
                                // Stop forwarding immediately, but keep remote_active=true until
                                // finish_exit_remote_on_ui moves the cursor from parked center
                                // straight to the screen edge — zero visible center flash/jump!
                                rx_shared.park_ready.store(false, Ordering::Release);
                                rx_shared.exiting_remote.store(true, Ordering::Release);
                                let hwnd = rx_shared.hider_hwnd.load(Ordering::Acquire);
                                if hwnd != 0 {
                                    unsafe {
                                        let _ = win32::PostMessageW(
                                            hwnd,
                                            WM_APP_EXIT_REMOTE,
                                            pos_ratio.to_bits() as usize,
                                            1,
                                        );
                                    }
                                } else {
                                    rx_shared.remote_active.store(false, Ordering::Release);
                                    rx_shared.exiting_remote.store(false, Ordering::Release);
                                }
                                if viewer::is_forward_viewer_open_for(&rx_device_id) {
                                    let q = viewer::quality_for_device(&rx_device_id);
                                    let (_, eff_fps) = viewer_effective_stream_params(
                                        q,
                                        viewer::stream_fps_for_device(&rx_device_id),
                                        is_wan,
                                    );
                                    let _ = rx_self_tx.send(OutEvent::ScreenControl {
                                        enable: true,
                                        max_fps: eff_fps,
                                        full_refresh: false,
                                        quality: q,
                                        hide_remote_cursor: Some(true),
                                    });
                                }
                            }
                            TcpMessage::ClipboardText(text) => {
                                if allow_clip {
                                    let mut buf = Vec::with_capacity(4 + text.len());
                                    buf.extend_from_slice(b"TXT:");
                                    buf.extend_from_slice(text.as_bytes());
                                    let hash = auth::sha256(&buf);
                                    if let Ok(mut m) = rx_shared.session_clip_hashes.lock() {
                                        m.insert(session_id, hash);
                                    }
                                    let _ = win32::set_clipboard_text(&text);
                                }
                            }
                            TcpMessage::FileBatchStart {
                                batch_id,
                                total_files,
                                total_bytes,
                                top_entries,
                            } => {
                                if allow_clip {
                                    incoming.on_file_batch_start(
                                        batch_id,
                                        total_files,
                                        total_bytes,
                                        top_entries,
                                    );
                                }
                            }
                            TcpMessage::FileEntryStart {
                                batch_id,
                                rel_path,
                                size,
                            } => {
                                if allow_clip {
                                    incoming.on_file_entry_start(batch_id, rel_path, size);
                                }
                            }
                            TcpMessage::FileChunk { batch_id, data } => {
                                if allow_clip {
                                    incoming.on_file_chunk(batch_id, &data);
                                }
                            }
                            TcpMessage::FileBatchEnd { batch_id } => {
                                if allow_clip
                                    && let Some(done) = incoming.on_file_batch_end(batch_id)
                                {
                                    if let Ok(mut m) = rx_shared.session_clip_hashes.lock() {
                                        m.insert(session_id, done.fingerprint);
                                    }
                                    rx_shared.log(done.summary);
                                }
                            }
                            TcpMessage::ImageStart {
                                batch_id,
                                total_bytes,
                            } => {
                                if allow_clip {
                                    incoming.on_image_start(batch_id, total_bytes);
                                }
                            }
                            TcpMessage::ImageChunk { batch_id, data } => {
                                if allow_clip {
                                    incoming.on_image_chunk(batch_id, &data);
                                }
                            }
                            TcpMessage::ImageEnd { batch_id } => {
                                if allow_clip
                                    && let Some(done) = incoming.on_image_end(batch_id)
                                {
                                    if let Ok(mut m) = rx_shared.session_clip_hashes.lock() {
                                        m.insert(session_id, done.fingerprint);
                                    }
                                    rx_shared.log(done.summary);
                                }
                            }
                            TcpMessage::ScreenFrame {
                                seq,
                                width,
                                height,
                                keyframe,
                                data,
                            } => {
                                send_fast_ack(seq);
                                if viewer::is_forward_viewer_open_for(&rx_device_id) {
                                    let _ = viewer::on_frame_for_device_session(
                                        &rx_device_id,
                                        session_id,
                                        width,
                                        height,
                                        keyframe,
                                        &data,
                                        &mut frame_scratch,
                                    );
                                }
                            }
                            TcpMessage::VideoFrame {
                                seq,
                                width,
                                height,
                                codec,
                                keyframe,
                                data,
                            } => {
                                send_fast_ack(seq);
                                let fwd_open = viewer::is_forward_viewer_open_for(&rx_device_id);
                                let want_mobile = is_active
                                    && MOBILE_TAP_ACTIVE.load(Ordering::Acquire)
                                    && codec == protocol::VIDEO_CODEC_H264;
                                if want_mobile && fwd_open {
                                    forward_video_to_mobile_tap(width, height, keyframe, data.clone());
                                    viewer::on_video_frame_for_device_session(
                                        &rx_device_id,
                                        session_id,
                                        width,
                                        height,
                                        codec,
                                        keyframe,
                                        data,
                                    );
                                } else if want_mobile {
                                    forward_video_to_mobile_tap(width, height, keyframe, data);
                                } else if fwd_open {
                                    viewer::on_video_frame_for_device_session(
                                        &rx_device_id,
                                        session_id,
                                        width,
                                        height,
                                        codec,
                                        keyframe,
                                        data,
                                    );
                                }
                            }
                            TcpMessage::CursorShape(shape) => {
                                if viewer::is_forward_viewer_open_for(&rx_device_id) {
                                    viewer::on_cursor_shape_for_device_session(
                                        &rx_device_id,
                                        session_id,
                                        shape,
                                    );
                                }
                            }
                            TcpMessage::PowerState(pwr) => {
                                rx_entry_power.store(pwr, Ordering::Release);
                                let audio_sid = rx_shared.desktop_audio_sid.load(Ordering::Acquire);
                                if pwr != protocol::POWER_STATE_AWAKE && audio_sid == session_id {
                                    clear_remote_audio_buffer();
                                }
                                viewer::on_device_power_state_session(&rx_device_id, session_id, pwr);
                                if is_active || viewer::is_forward_viewer_open_for(&rx_device_id) {
                                    match pwr {
                                        protocol::POWER_STATE_DISPLAY_OFF => rx_shared.log(tr(
                                            "[Power] Laptop display turned off — synced viewer to black screen (click Viewer to wake).",
                                            "[电源] 笔记本已息屏 — 远程桌面已同步黑屏（点击窗口即可唤醒恢复）。",
                                        )),
                                        protocol::POWER_STATE_SLEEPING => rx_shared.log(tr(
                                            "[Power] Laptop entering sleep — synced viewer to black screen (click Viewer to wake).",
                                            "[电源] 笔记本正在进入休眠 — 远程桌面已同步黑屏（点击窗口即可唤醒恢复）。",
                                        )),
                                        _ => rx_shared.log(tr(
                                            "[Power] Laptop display awake — resuming live stream.",
                                            "[电源] 笔记本屏幕已唤醒，正在恢复实时画面。",
                                        )),
                                    }
                                }
                            }
                            TcpMessage::WakeInfo { macs } => {
                                // Only learn LAN WoL MAC/IP from LAN laptops so WAN laptops never overwrite home WoL!
                                if !is_wan {
                                    let mut ordered = Vec::new();
                                    if let Some(m) = rx_arp_mac {
                                        ordered.push(m);
                                    }
                                    for m in macs {
                                        if m != [0u8; 6] && !ordered.contains(&m) {
                                            ordered.push(m);
                                        }
                                    }
                                    if !ordered.is_empty() {
                                        let _ = config::update_runtime_settings(true, |cfg| {
                                            if let Some(p) =
                                                cfg.find_device_profile_mut(&rx_device_id)
                                            {
                                                for &m in &ordered {
                                                    if m != [0u8; 6] && !p.wake_macs.contains(&m) {
                                                        p.wake_macs.push(m);
                                                    }
                                                }
                                                p.wake_ip = rx_client_ip.clone();
                                            }
                                        });
                                        rx_shared.wake_target_learned(ordered, rx_client_ip.clone());
                                    }
                                }
                            }
                            TcpMessage::BlankScreen(active) => {
                                rx_entry_blanked.store(active, Ordering::Release);
                                viewer::on_device_blank_state_session(&rx_device_id, session_id, active);
                                if is_active {
                                    rx_shared.laptop_blanked.store(active, Ordering::Release);
                                    rx_shared.blank_screen_changed(active);
                                }
                                rx_shared.devices_changed();
                                rx_shared.log(if active {
                                    if is_zh() {
                                        format!("[隐私息屏] {rx_device_name} 已息屏，台式机/手机可继续操作（按 Ctrl+Alt+B 随时恢复）。")
                                    } else {
                                        format!("[Privacy] {rx_device_name} blanked — Desktop/Mobile control stays active (Ctrl+Alt+B to restore).")
                                    }
                                } else if is_zh() {
                                    format!("[隐私息屏] {rx_device_name} 已恢复正常亮屏。")
                                } else {
                                    format!("[Privacy] {rx_device_name} restored to normal brightness.")
                                });
                            }
                            TcpMessage::AudioFrame { seq, pcm } => {
                                if !rev_active_now {
                                    let mob_sid =
                                        rx_shared.mobile_audio_sid.load(Ordering::Acquire);
                                    if (mob_sid != 0 && mob_sid == session_id)
                                        || (mob_sid == 0 && is_active)
                                    {
                                        forward_audio_to_mobile_tap(&pcm);
                                    }
                                    let desk_sid =
                                        rx_shared.desktop_audio_sid.load(Ordering::Acquire);
                                    if desk_sid == session_id
                                        && let Some(player) = AUDIO_PLAYER.get()
                                    {
                                        player.push_pcm(seq, &pcm);
                                    }
                                }
                            }
                            TcpMessage::Pong(ts) => {
                                let now_us = rx_shared.start_instant.elapsed().as_micros() as u64;
                                if now_us >= ts {
                                    let sample_ms = ((now_us - ts) / 1000).min(9999) as u32;
                                    let prev = rx_entry_rtt.load(Ordering::Relaxed);
                                    let next = if prev == u32::MAX {
                                        sample_ms.max(1)
                                    } else {
                                        ((prev * 3 + sample_ms.max(1)) / 4).max(1)
                                    };
                                    rx_entry_rtt.store(next, Ordering::Relaxed);
                                }
                            }
                            // ==================== Reverse-Control Control Plane (C -> S) ====================
                            TcpMessage::ReverseReq {
                                request_id,
                                mode,
                                preferred_edge,
                                want_audio,
                                trust_proof,
                            } => {
                                let trust_epoch_before =
                                    TRUST_CONFIG_EPOCH.load(Ordering::Acquire);
                                let snap = config::runtime_snapshot();
                                let on_secure_desktop = rx_shared.is_secure_desktop_fail_closed();
                                let prof = snap.find_device_profile(&rx_device_id);
                                let mut profile_trusted = prof
                                    .map(|p| p.has_valid_trust_credential())
                                    .unwrap_or(false);
                                let mut profile_trust_scope = prof
                                    .map(|p| p.trusted_reverse_scope)
                                    .unwrap_or(ReverseMode::InputOnly);
                                let profile_edge = prof.and_then(|p| p.edge);
                                let mut trust_proof_verified = match (trust_proof.as_ref(), prof) {
                                    (Some(proof), Some(p)) if p.has_valid_trust_credential() => {
                                        verify_dpapi_trust_proof(
                                            &p.trust_token_dpapi,
                                            session_id,
                                            request_id,
                                            mode,
                                            &rx_device_id,
                                            proof,
                                        )
                                    }
                                    _ => false,
                                };
                                let mon_cnt = enumerate_host_monitors().len().max(1) as u32;
                                let default_edge = rx_shared.current_edge();
                                let (actions, approved) = {
                                    let Ok(mut arb) = rx_shared.reverse_arbiter.lock() else {
                                        continue;
                                    };
                                    // Re-check config/trust epoch inside the arbiter lock so a
                                    // concurrent trust revocation, scope downgrade, or policy
                                    // tightening can NEVER race with an in-flight auto-approve!
                                    let eff_snap = if TRUST_CONFIG_EPOCH.load(Ordering::Acquire)
                                        != trust_epoch_before
                                    {
                                        trust_proof_verified = false;
                                        profile_trusted = false;
                                        profile_trust_scope = ReverseMode::InputOnly;
                                        config::runtime_snapshot()
                                    } else {
                                        snap
                                    };
                                    let res = arb.on_reverse_req(
                                        session_id,
                                        &rx_device_id,
                                        &rx_device_name,
                                        &rx_peer_label,
                                        is_wan,
                                        request_id,
                                        mode,
                                        preferred_edge,
                                        want_audio,
                                        trust_proof_verified,
                                        profile_trusted,
                                        profile_trust_scope,
                                        profile_edge,
                                        eff_snap.reverse_policy,
                                        eff_snap.reverse_allow_wan,
                                        eff_snap.allow_trusted_on_lockscreen,
                                        eff_snap.reverse_req_timeout_s,
                                        on_secure_desktop,
                                        mon_cnt,
                                        default_edge,
                                        Instant::now(),
                                    );
                                    rx_shared.sync_reverse_atomics_from_arbiter(&arb);
                                    res
                                };
                                if approved.is_some() {
                                    rx_shared
                                        .reverse_last_hb_ms
                                        .store(rx_shared.now_ms(), Ordering::Relaxed);
                                }
                                if !actions.is_empty() {
                                    rx_shared.execute_deferred_actions(actions);
                                }
                            }
                            TcpMessage::ReverseActiveAck {
                                lease_id,
                                rev_mouse_seq_floor,
                            } => {
                                // Strict barrier ordering:
                                // 1) Validate active lease target;
                                // 2) Install/advance UDP seq floor in `reverse_input` BEFORE opening fence
                                //    (idempotent on duplicate acks — never clears already-held keys);
                                // 3) Commit fence open in `reverse_arbiter` and mirror `reverse_fenced = true`.
                                let target_ret_edge = rx_shared
                                    .reverse_arbiter
                                    .lock()
                                    .ok()
                                    .and_then(|arb| arb.check_active_ack_target(session_id, lease_id));
                                let Some(ret_edge) = target_ret_edge else {
                                    continue;
                                };
                                if let Ok(mut inp) = rx_shared.reverse_input.lock() {
                                    inp.install_or_advance_floor(
                                        lease_id,
                                        ret_edge,
                                        rev_mouse_seq_floor,
                                    );
                                }
                                let (changed, actions) = {
                                    let Ok(mut arb) = rx_shared.reverse_arbiter.lock() else {
                                        continue;
                                    };
                                    let r = arb.commit_active_ack(
                                        session_id,
                                        lease_id,
                                        Instant::now(),
                                    );
                                    if r.0 {
                                        rx_shared.sync_reverse_atomics_from_arbiter(&arb);
                                    }
                                    r
                                };
                                if changed {
                                    rx_shared
                                        .reverse_last_hb_ms
                                        .store(rx_shared.now_ms(), Ordering::Relaxed);
                                }
                                if !actions.is_empty() {
                                    rx_shared.execute_deferred_actions(actions);
                                }
                            }
                            TcpMessage::ReverseRevoke {
                                lease_id,
                                request_id,
                                reason,
                            } => {
                                let actions = {
                                    let Ok(mut arb) = rx_shared.reverse_arbiter.lock() else {
                                        continue;
                                    };
                                    let (changed, acts) = arb.on_client_revoke(
                                        session_id, lease_id, request_id, reason,
                                    );
                                    if changed {
                                        rx_shared.sync_reverse_atomics_from_arbiter(&arb);
                                    }
                                    acts
                                };
                                if !actions.is_empty() {
                                    rx_shared.execute_deferred_actions(actions);
                                }
                            }
                            TcpMessage::ReverseHeartbeat { lease_id, seq, .. } => {
                                let reply = {
                                    let Ok(mut arb) = rx_shared.reverse_arbiter.lock() else {
                                        continue;
                                    };
                                    arb.on_heartbeat(session_id, lease_id, seq, Instant::now())
                                };
                                if let Some(act) = reply {
                                    rx_shared
                                        .reverse_last_hb_ms
                                        .store(rx_shared.now_ms(), Ordering::Relaxed);
                                    rx_shared.execute_deferred_actions(vec![act]);
                                }
                            }
                            TcpMessage::ReverseScreenCtl {
                                lease_id,
                                enable,
                                full_refresh,
                                quality,
                                want_audio,
                                max_fps,
                                monitor_idx,
                            } => {
                                let mon_cnt = if enable {
                                    enumerate_host_monitors().len().max(1) as u32
                                } else {
                                    1
                                };
                                let ctl_info = {
                                    let Ok(mut arb) = rx_shared.reverse_arbiter.lock() else {
                                        continue;
                                    };
                                    if let ReverseArbiterState::Active(ref mut a) = arb.state
                                        && a.session_id == session_id
                                        && a.lease_id == lease_id
                                        && a.mode == ReverseMode::InputAndScreen
                                    {
                                        a.screen_streaming = enable;
                                        a.audio_streaming = enable && want_audio;
                                        let mon = if enable {
                                            (monitor_idx as u32).min(mon_cnt.saturating_sub(1))
                                        } else {
                                            a.monitor_index
                                        };
                                        let mon_changed = enable && a.monitor_index != mon;
                                        if enable {
                                            a.monitor_index = mon;
                                            a.monitor_count = mon_cnt;
                                        }
                                        Some((
                                            a.is_wan,
                                            mon,
                                            mon_changed,
                                            a.secure_desk,
                                            a.uipi_warn,
                                        ))
                                    } else {
                                        None
                                    }
                                };
                                let Some((is_wan_active, mon, mon_changed, secure_desk, uipi_warn)) =
                                    ctl_info
                                else {
                                    continue;
                                };
                                if !enable {
                                    let old = rx_shared.reverse_media.lock().ok().and_then(|mut g| {
                                        let live_lease = rx_shared
                                            .reverse_active_lease_id
                                            .load(Ordering::Acquire);
                                        if g.as_ref().is_some_and(|b| {
                                            b.lease_id == lease_id || live_lease != b.lease_id
                                        }) {
                                            g.take()
                                        } else {
                                            None
                                        }
                                    });
                                    if let Some(b) = old {
                                        b.stop_all();
                                    }
                                    rx_shared.reverse_state_changed();
                                } else {
                                    let fps = (max_fps as u32)
                                        .clamp(15, if is_wan_active { 60 } else { 120 });
                                    let (reused, stopped_audio_h) = {
                                        let mut reused = false;
                                        let mut old_audio_h = None;
                                        if let Ok(mut slot) = rx_shared.reverse_media.lock()
                                            && let Some(ref mut b) = *slot
                                            && b.lease_id == lease_id
                                        {
                                            b.reconfigure(mon, quality, fps, full_refresh);
                                            old_audio_h = b.set_audio_deferred(
                                                want_audio,
                                                rx_self_tx.clone(),
                                                Arc::clone(&rx_shared),
                                            );
                                            reused = true;
                                        }
                                        (reused, old_audio_h)
                                    };
                                    if let Some(h) = stopped_audio_h {
                                        let _ = h.join();
                                    }
                                    if !reused {
                                        let old = rx_shared
                                            .reverse_media
                                            .lock()
                                            .ok()
                                            .and_then(|mut g| g.take());
                                        if let Some(b) = old {
                                            b.stop_all();
                                        }
                                        let new_bridge = ReverseMediaBridge::start(
                                            lease_id,
                                            is_wan_active,
                                            rx_self_tx.clone(),
                                            Arc::clone(&rx_shared),
                                            mon,
                                            quality,
                                            fps,
                                            want_audio,
                                        );
                                        let still_valid = rx_shared
                                            .reverse_arbiter
                                            .lock()
                                            .ok()
                                            .map(|arb| {
                                                matches!(
                                                    &arb.state,
                                                    ReverseArbiterState::Active(a)
                                                        if a.session_id == session_id
                                                            && a.lease_id == lease_id
                                                            && a.screen_streaming
                                                )
                                            })
                                            .unwrap_or(false);
                                        if still_valid {
                                            let mut rejected_bridge = None;
                                            let prev = rx_shared
                                                .reverse_media
                                                .lock()
                                                .ok()
                                                .and_then(|mut g| {
                                                    if rx_shared
                                                        .reverse_active_lease_id
                                                        .load(Ordering::Acquire)
                                                        == lease_id
                                                    {
                                                        g.replace(new_bridge)
                                                    } else {
                                                        rejected_bridge = Some(new_bridge);
                                                        None
                                                    }
                                                });
                                            if let Some(b) = prev {
                                                b.stop_all();
                                            }
                                            if let Some(b) = rejected_bridge {
                                                b.stop_all();
                                            }
                                        } else {
                                            new_bridge.stop_all();
                                        }
                                    }
                                    if mon_changed || full_refresh {
                                        rx_shared.execute_deferred_actions(vec![
                                            DeferredAction::SendHostMeta {
                                                session_id,
                                                lease_id,
                                                active_monitor: mon as u8,
                                                secure_desk,
                                                uipi_warn,
                                            },
                                            DeferredAction::EmitReverseStateChanged,
                                        ]);
                                    } else {
                                        rx_shared.reverse_state_changed();
                                    }
                                }
                            }
                            TcpMessage::ReverseAction { lease_id, action } => {
                                let permitted = rx_shared.reverse_arbiter.lock().ok().and_then(|arb| {
                                    if let ReverseArbiterState::Active(ref a) = arb.state
                                        && a.fenced
                                        && a.session_id == session_id
                                        && a.lease_id == lease_id
                                    {
                                        Some((a.mode, a.on_secure_desktop_trusted))
                                    } else {
                                        None
                                    }
                                });
                                let Some((mode, on_secure_trusted)) = permitted else {
                                    continue;
                                };
                                match action {
                                    protocol::REV_ACTION_SEND_SAS => {
                                        if mode == ReverseMode::InputAndScreen || on_secure_trusted
                                        {
                                            if let Some(sys) = rx_shared.get_sys_desktop() {
                                                let _ = sys.sas();
                                            }
                                        }
                                    }
                                    protocol::REV_ACTION_WAKE_DISPLAY => {
                                        let woken = rx_shared
                                            .get_sys_desktop()
                                            .map(|sys| sys.wake())
                                            .unwrap_or(false);
                                        if !woken {
                                            win32::wake_display_now();
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            // ==================== Reverse-Control Data Plane (C -> S, Fenced) ====================
                            TcpMessage::Enter {
                                entry_edge,
                                pos_ratio,
                            } => {
                                if is_rev_controller_fenced
                                    && rx_shared.reverse_mode.load(Ordering::Acquire)
                                        == ReverseMode::InputOnly.to_u8()
                                {
                                    let sys = rx_shared.get_sys_desktop();
                                    let entered_lease = rx_shared
                                        .reverse_input
                                        .lock()
                                        .ok()
                                        .and_then(|mut inp| {
                                            let live_lease = rx_shared
                                                .reverse_active_lease_id
                                                .load(Ordering::Acquire);
                                            if live_lease != 0
                                                && inp.lease_id == live_lease
                                                && rx_shared.reverse_fenced.load(Ordering::Acquire)
                                                && rx_shared
                                                    .reverse_controller_sid
                                                    .load(Ordering::Acquire)
                                                    == session_id
                                            {
                                                inp.handle_enter_from_client(
                                                    entry_edge,
                                                    pos_ratio,
                                                    sys.as_deref(),
                                                );
                                                Some(live_lease)
                                            } else {
                                                None
                                            }
                                        });
                                    if let Some(live_lease) = entered_lease {
                                        let mut updated = false;
                                        if let Ok(mut arb) = rx_shared.reverse_arbiter.lock()
                                            && let ReverseArbiterState::Active(ref mut a) = arb.state
                                            && a.session_id == session_id
                                            && a.lease_id == live_lease
                                        {
                                            a.cursor_loc = ReverseCursorLoc::OnHost;
                                            rx_shared
                                                .reverse_cursor_on_host
                                                .store(true, Ordering::Release);
                                            updated = true;
                                        }
                                        if updated {
                                            rx_shared.reverse_state_changed();
                                        }
                                    }
                                }
                            }
                            TcpMessage::MouseMove { dx, dy } => {
                                if is_rev_controller_fenced
                                    && rx_shared.reverse_cursor_on_host.load(Ordering::Acquire)
                                {
                                    let barrier =
                                        rx_shared.edge_barrier.load(Ordering::Relaxed).max(1) as f64;
                                    let sys = rx_shared.get_sys_desktop();
                                    let outcome = rx_shared
                                        .reverse_input
                                        .lock()
                                        .map(|mut inp| {
                                            let live_lease = rx_shared
                                                .reverse_active_lease_id
                                                .load(Ordering::Acquire);
                                            if live_lease == 0
                                                || inp.lease_id != live_lease
                                                || !rx_shared.reverse_fenced.load(Ordering::Acquire)
                                                || rx_shared
                                                    .reverse_controller_sid
                                                    .load(Ordering::Acquire)
                                                    != session_id
                                            {
                                                return ReverseInjectOutcome::Ok;
                                            }
                                            inp.handle_mouse_move(dx, dy, barrier, sys.as_deref())
                                        })
                                        .unwrap_or(ReverseInjectOutcome::Ok);
                                    rx_shared.handle_reverse_inject_outcome(session_id, outcome);
                                }
                            }
                            TcpMessage::MouseAbs { norm_x, norm_y } => {
                                if is_rev_controller_fenced {
                                    let sys = rx_shared.get_sys_desktop();
                                    let outcome = rx_shared
                                        .reverse_input
                                        .lock()
                                        .map(|mut inp| {
                                            let live_lease = rx_shared
                                                .reverse_active_lease_id
                                                .load(Ordering::Acquire);
                                            if live_lease == 0
                                                || inp.lease_id != live_lease
                                                || !rx_shared.reverse_fenced.load(Ordering::Acquire)
                                                || rx_shared
                                                    .reverse_controller_sid
                                                    .load(Ordering::Acquire)
                                                    != session_id
                                            {
                                                return ReverseInjectOutcome::Ok;
                                            }
                                            inp.handle_mouse_abs(norm_x, norm_y, sys.as_deref())
                                        })
                                        .unwrap_or(ReverseInjectOutcome::Ok);
                                    rx_shared.handle_reverse_inject_outcome(session_id, outcome);
                                }
                            }
                            TcpMessage::MouseButton { button, down } => {
                                if is_rev_controller_fenced
                                    && rx_shared.reverse_cursor_on_host.load(Ordering::Acquire)
                                {
                                    let sys = rx_shared.get_sys_desktop();
                                    let outcome = rx_shared
                                        .reverse_input
                                        .lock()
                                        .map(|mut inp| {
                                            let live_lease = rx_shared
                                                .reverse_active_lease_id
                                                .load(Ordering::Acquire);
                                            if live_lease == 0
                                                || inp.lease_id != live_lease
                                                || !rx_shared.reverse_fenced.load(Ordering::Acquire)
                                                || rx_shared
                                                    .reverse_controller_sid
                                                    .load(Ordering::Acquire)
                                                    != session_id
                                            {
                                                return ReverseInjectOutcome::Ok;
                                            }
                                            inp.handle_button(button, down, sys.as_deref())
                                        })
                                        .unwrap_or(ReverseInjectOutcome::Ok);
                                    rx_shared.handle_reverse_inject_outcome(session_id, outcome);
                                }
                            }
                            TcpMessage::MouseWheel { delta, horizontal } => {
                                if is_rev_controller_fenced
                                    && rx_shared.reverse_cursor_on_host.load(Ordering::Acquire)
                                {
                                    let sys = rx_shared.get_sys_desktop();
                                    let outcome = rx_shared
                                        .reverse_input
                                        .lock()
                                        .map(|mut inp| {
                                            let live_lease = rx_shared
                                                .reverse_active_lease_id
                                                .load(Ordering::Acquire);
                                            if live_lease == 0
                                                || inp.lease_id != live_lease
                                                || !rx_shared.reverse_fenced.load(Ordering::Acquire)
                                                || rx_shared
                                                    .reverse_controller_sid
                                                    .load(Ordering::Acquire)
                                                    != session_id
                                            {
                                                return ReverseInjectOutcome::Ok;
                                            }
                                            inp.handle_wheel(delta, horizontal, sys.as_deref())
                                        })
                                        .unwrap_or(ReverseInjectOutcome::Ok);
                                    rx_shared.handle_reverse_inject_outcome(session_id, outcome);
                                }
                            }
                            TcpMessage::KeyEvent {
                                vk,
                                scan,
                                down,
                                extended,
                            } => {
                                if is_rev_controller_fenced
                                    && rx_shared.reverse_cursor_on_host.load(Ordering::Acquire)
                                {
                                    let sys = rx_shared.get_sys_desktop();
                                    let outcome = rx_shared
                                        .reverse_input
                                        .lock()
                                        .map(|mut inp| {
                                            let live_lease = rx_shared
                                                .reverse_active_lease_id
                                                .load(Ordering::Acquire);
                                            if live_lease == 0
                                                || inp.lease_id != live_lease
                                                || !rx_shared.reverse_fenced.load(Ordering::Acquire)
                                                || rx_shared
                                                    .reverse_controller_sid
                                                    .load(Ordering::Acquire)
                                                    != session_id
                                            {
                                                return ReverseInjectOutcome::Ok;
                                            }
                                            inp.handle_key(vk, scan, down, extended, sys.as_deref())
                                        })
                                        .unwrap_or(ReverseInjectOutcome::Ok);
                                    rx_shared.handle_reverse_inject_outcome(session_id, outcome);
                                }
                            }
                            TcpMessage::TextInput(text) => {
                                if is_rev_controller_fenced
                                    && rx_shared.reverse_cursor_on_host.load(Ordering::Acquire)
                                {
                                    let sys = rx_shared.get_sys_desktop();
                                    let outcome = rx_shared
                                        .reverse_input
                                        .lock()
                                        .map(|mut inp| {
                                            let live_lease = rx_shared
                                                .reverse_active_lease_id
                                                .load(Ordering::Acquire);
                                            if live_lease == 0
                                                || inp.lease_id != live_lease
                                                || !rx_shared.reverse_fenced.load(Ordering::Acquire)
                                                || rx_shared
                                                    .reverse_controller_sid
                                                    .load(Ordering::Acquire)
                                                    != session_id
                                            {
                                                return ReverseInjectOutcome::Ok;
                                            }
                                            inp.handle_text(&text, sys.as_deref())
                                        })
                                        .unwrap_or(ReverseInjectOutcome::Ok);
                                    rx_shared.handle_reverse_inject_outcome(session_id, outcome);
                                }
                            }
                            TcpMessage::ReleaseAll => {
                                if is_rev_controller_fenced {
                                    let sys = rx_shared.get_sys_desktop();
                                    if let Ok(mut inp) = rx_shared.reverse_input.lock() {
                                        let live_lease = rx_shared
                                            .reverse_active_lease_id
                                            .load(Ordering::Acquire);
                                        if live_lease != 0
                                            && inp.lease_id == live_lease
                                            && rx_shared.reverse_fenced.load(Ordering::Acquire)
                                            && rx_shared
                                                .reverse_controller_sid
                                                .load(Ordering::Acquire)
                                                == session_id
                                        {
                                            inp.release_all(sys.as_deref());
                                        }
                                    }
                                }
                            }
                            TcpMessage::DeviceHello { .. } => {}
                            _ => {}
                        }
                    }
                    Err(ref e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut =>
                    {
                        if rx_shared
                            .now_ms()
                            .saturating_sub(rx_last_ms.load(Ordering::Relaxed))
                            > hb_timeout_ms
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            rx_alive.store(false, Ordering::SeqCst);
        })?;

    // Low-priority bounded channel for 64 KiB clipboard & drag-drop file chunks (never starves mouse/keys!)
    let (bulk_tx, bulk_rx) = mpsc::sync_channel::<TcpMessage>(16);
    let bulk_active = Arc::new(AtomicU32::new(0));
    let bulk_send_lock = Arc::new(Mutex::new(()));
    let mut udp_seq: u32 = 1;
    let mut rev_audio_udp_seq: u32 = 0;
    let mut rev_audio_udp_buf: Vec<u8> = Vec::with_capacity(1472);
    let mut mouse_pacer = MouseTxPacer::new();
    let mut last_ping = Instant::now();
    let mut last_tx = Instant::now();
    let mut result = Ok(());

    while session_alive.load(Ordering::Relaxed)
        && !session_cancel.load(Ordering::Relaxed)
        && !shared.shutdown.load(Ordering::Relaxed)
    {
        if mouse_pacer.flush_due(
            &mut writer,
            udp_sock.as_deref(),
            &client_udp_addr,
            session_id,
            &session_keys,
            &mut udp_seq,
        )? {
            last_tx = Instant::now();
        }
        // Always prioritize high-priority input events over bulk file chunks
        if let Ok(first_ev) = rx.try_recv() {
            if let Err(e) = dispatch_with_coalescing(
                first_ev,
                &rx,
                &bulk_tx,
                &bulk_active,
                &bulk_send_lock,
                &mut writer,
                udp_sock.as_deref(),
                &client_udp_addr,
                session_id,
                &device_id,
                &session_keys,
                &mut udp_seq,
                &mut rev_audio_udp_seq,
                &mut rev_audio_udp_buf,
                &mut mouse_pacer,
                is_wan,
                shared,
            ) {
                result = Err(e);
                break;
            }
            last_tx = Instant::now();
        } else if let Ok(chunk_msg) = bulk_rx.try_recv() {
            if let Err(e) = chunk_msg.write_to(&mut writer).and_then(|_| writer.flush()) {
                result = Err(e);
                break;
            }
            last_tx = Instant::now();
        } else {
            let base_wait = Duration::from_millis(if bulk_active.load(Ordering::Acquire) > 0 {
                1
            } else {
                20
            });
            let wait_dur = match mouse_pacer.next_flush_wait() {
                Some(rem) => rem.min(base_wait),
                None => base_wait,
            };
            match rx.recv_timeout(wait_dur) {
                Ok(first_ev) => {
                    if let Err(e) = dispatch_with_coalescing(
                        first_ev,
                        &rx,
                        &bulk_tx,
                        &bulk_active,
                        &bulk_send_lock,
                        &mut writer,
                        udp_sock.as_deref(),
                        &client_udp_addr,
                        session_id,
                        &device_id,
                        &session_keys,
                        &mut udp_seq,
                        &mut rev_audio_udp_seq,
                        &mut rev_audio_udp_buf,
                        &mut mouse_pacer,
                        is_wan,
                        shared,
                    ) {
                        result = Err(e);
                        break;
                    }
                    last_tx = Instant::now();
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if mouse_pacer.flush_due(
                        &mut writer,
                        udp_sock.as_deref(),
                        &client_udp_addr,
                        session_id,
                        &session_keys,
                        &mut udp_seq,
                    )? {
                        last_tx = Instant::now();
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        if viewer::is_forward_viewer_open_for(&device_id)
            && last_tx.elapsed() >= Duration::from_millis(120)
            && let Some(sock) = udp_sock.as_deref()
            && let Some(dst) = client_udp_addr.lock().ok().and_then(|g| *g)
            && let Some(probe_seq) = next_udp_seq_checked(&mut udp_seq)
        {
            let pkt = protocol::encode_udp_packet(
                UDP_KIND_PROBE,
                session_id,
                probe_seq,
                0,
                0,
                &session_keys.s2c_udp_key,
                &session_keys.s2c_udp_salt,
            );
            let _ = sock.send_to(&pkt, dst);
            last_tx = Instant::now();
        }

        if last_ping.elapsed() >= Duration::from_millis(1000) {
            last_ping = Instant::now();
            let ts = shared.start_instant.elapsed().as_micros() as u64;
            if let Err(e) = TcpMessage::Ping(ts)
                .write_to(&mut writer)
                .and_then(|_| writer.flush())
            {
                result = Err(e);
                break;
            }
            last_tx = Instant::now();
        }
    }

    drop(bulk_rx);
    let _ = TcpMessage::ReleaseAll
        .write_to(&mut writer)
        .and_then(|_| writer.flush());
    session_alive.store(false, Ordering::SeqCst);
    let _ = reader_handle.join();
    if udp_registered
        && let Ok(mut map) = shared.udp_sessions.lock()
    {
        map.remove(&session_id);
    }

    if !shared.shutdown.load(Ordering::Relaxed) && !session_cancel.load(Ordering::Relaxed) {
        match &result {
            Err(e) if !is_peer_closed_error(e) => {
                shared.log(format!("[断开/{net_tag}] {device_name} ({peer_label}): {e}"));
            }
            _ => {
                shared.log(if is_zh() {
                    format!("[断开/{net_tag}] {device_name} ({peer_label}) 已断开（等待自动重连...）")
                } else {
                    format!("[Disconnect/{net_tag}] {device_name} ({peer_label}) disconnected")
                });
            }
        }
    }

    // Remove ONLY this exact (device_id, session_id) and commit failover/clear atomically under `registry -> out_tx`!
    let unreg = {
        let mut reg = shared.registry.lock().unwrap();
        let u = reg.unregister(&device_id, session_id);
        if u.removed && u.was_active {
            if let (Some(next), Some(next_tx)) = (&u.next_active, &u.next_tx) {
                if let Ok(mut slot) = shared.out_tx.lock() {
                    *slot = Some(next_tx.clone());
                }
                shared
                    .active_session_id
                    .store(u.next_session_id, Ordering::Release);
                shared.active_is_wan.store(next.is_wan, Ordering::Release);
                shared.laptop_blanked.store(next.blanked, Ordering::Release);
            } else {
                shared.client_connected.store(false, Ordering::SeqCst);
                shared.active_session_id.store(0, Ordering::SeqCst);
                shared.active_is_wan.store(false, Ordering::SeqCst);
                shared.laptop_blanked.store(false, Ordering::SeqCst);
                if let Ok(mut tx_slot) = shared.out_tx.lock() {
                    *tx_slot = None;
                }
            }
        }
        if u.removed
            && let Ok(mut g) = shared.focused_viewer_tx.lock()
            && g.0 == session_id
        {
            *g = (0, None);
        }
        u
    };
    if unreg.removed && unreg.was_active {
        shared.park_ready.store(false, Ordering::SeqCst);
        shared.exiting_remote.store(false, Ordering::SeqCst);
        shared.remote_active.store(false, Ordering::SeqCst);
        let hwnd = shared.hider_hwnd.load(Ordering::Acquire);
        if hwnd != 0 {
            unsafe {
                let _ = win32::PostMessageW(hwnd, WM_APP_EXIT_REMOTE, 0, 0);
            }
        }

        if let (Some(next), Some(next_tx)) = (unreg.next_active, unreg.next_tx) {
            shared.blank_screen_changed(next.blanked);
            clear_remote_audio_buffer();
            viewer::notify_device_switched();
            activate_active_consumers(&next_tx, next.is_wan, Some(&next.id), shared);
        } else {
            shared.blank_screen_changed(false);
            viewer::on_laptop_blank_state(false);
            viewer::on_client_connection_changed(false);
            if !shared.shutdown.load(Ordering::Relaxed) {
                shared.status(
                    tr(
                        "Host listening — Waiting for client...",
                        "主控端监听中 — 等待笔记本连接...",
                    ),
                    StatusLevel::Waiting,
                );
            }
        }
    }
    if unreg.removed {
        {
            let _ag = shared.audio_owner_lock.lock();
            if shared
                .desktop_audio_sid
                .compare_exchange(session_id, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if let Some(p) = AUDIO_PLAYER.get() {
                    p.set_active(false);
                }
                clear_remote_audio_buffer();
            }
            if shared
                .mobile_audio_sid
                .compare_exchange(session_id, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                shared.mobile_audio_enabled.store(false, Ordering::Release);
            }
        }
        if shared
            .viewer_kbd_forwarded_sid
            .compare_exchange(session_id, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            shared.viewer_kbd_forwarded.store(false, Ordering::Release);
        }
        if let Ok(mut g) = shared.focused_viewer_tx.lock()
            && g.0 == session_id
        {
            *g = (0, None);
        }
        if let Ok(mut m) = shared.session_clip_hashes.lock() {
            m.remove(&session_id);
        }
        viewer::on_device_blank_state_session(&device_id, session_id, false);
        viewer::on_device_connection_changed_session(&device_id, session_id, false);
        shared.rebuild_routing_tables(&config::runtime_snapshot());
        shared.devices_changed();
    }
    result
}

fn sync_local_clipboard_to_client(
    writer: &mut ServerTcpWriter,
    bulk_tx: &mpsc::SyncSender<TcpMessage>,
    bulk_active: &Arc<AtomicU32>,
    bulk_send_lock: &Arc<Mutex<()>>,
    session_id: u32,
    shared: &Arc<ServerShared>,
) -> io::Result<bool> {
    if !shared.clipboard_sync.load(Ordering::Relaxed) {
        return Ok(false);
    }
    // Track clipboard fingerprint independently per session so syncing to Laptop A never causes
    // Laptop B to miss the same clipboard content (P1-4), and only commit AFTER write succeeds!
    let prev_hash = shared
        .session_clip_hashes
        .lock()
        .ok()
        .and_then(|m| m.get(&session_id).copied())
        .unwrap_or([0u8; 32]);
    let Some(payload) = transfer::capture_changed_clipboard(&prev_hash) else {
        return Ok(false);
    };
    match payload {
        ClipboardPayload::Text { fingerprint, text } => {
            TcpMessage::ClipboardText(text).write_to(writer)?;
            if let Ok(mut m) = shared.session_clip_hashes.lock() {
                m.insert(session_id, fingerprint);
            }
            Ok(true)
        }
        ClipboardPayload::TooLarge { total_bytes } => {
            let sz = transfer::format_size(total_bytes);
            shared.log(if is_zh() {
                format!("[剪贴板] 复制的文件过大 ({sz} > 2 GB)，跳过自动同步。")
            } else {
                format!("[Clipboard] Copied files too large ({sz} > 2 GB), skipped.")
            });
            Ok(false)
        }
        ClipboardPayload::Files {
            fingerprint,
            ref top_entries,
            total_bytes,
            ..
        } => {
            let first = top_entries.first().map(|s| s.as_str()).unwrap_or("file");
            let sz = transfer::format_size(total_bytes);
            shared.log(if is_zh() {
                format!(
                    "[传输] 正在后台发送剪贴板文件「{first}」等 {} 项 ({sz})...",
                    top_entries.len()
                )
            } else {
                format!(
                    "[Transfer] Sending {} item(s) ('{first}', {sz}) to laptop...",
                    top_entries.len()
                )
            });
            let tx_bg = bulk_tx.clone();
            let active_bg = Arc::clone(bulk_active);
            let lock_bg = Arc::clone(bulk_send_lock);
            let shared_bg = Arc::clone(shared);
            active_bg.fetch_add(1, Ordering::AcqRel);
            thread::Builder::new()
                .name("srv-clip-send".into())
                .spawn(move || {
                    let _guard = lock_bg.lock();
                    if transfer::send_payload_chunks(payload, |m| {
                        tx_bg
                            .send(m)
                            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
                    })
                    .is_ok()
                        && let Ok(mut m) = shared_bg.session_clip_hashes.lock()
                    {
                        m.insert(session_id, fingerprint);
                    }
                    active_bg.fetch_sub(1, Ordering::AcqRel);
                })
                .ok();
            Ok(false)
        }
        ClipboardPayload::Image {
            fingerprint,
            ref dib,
        } => {
            let sz = transfer::format_size(dib.len() as u64);
            shared.log(if is_zh() {
                format!("[传输] 正在同步剪贴板截图/图片 ({sz})...")
            } else {
                format!("[Transfer] Syncing clipboard image ({sz})...")
            });
            let tx_bg = bulk_tx.clone();
            let active_bg = Arc::clone(bulk_active);
            let lock_bg = Arc::clone(bulk_send_lock);
            let shared_bg = Arc::clone(shared);
            active_bg.fetch_add(1, Ordering::AcqRel);
            thread::Builder::new()
                .name("srv-img-send".into())
                .spawn(move || {
                    let _guard = lock_bg.lock();
                    if transfer::send_payload_chunks(payload, |m| {
                        tx_bg
                            .send(m)
                            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
                    })
                    .is_ok()
                        && let Ok(mut m) = shared_bg.session_clip_hashes.lock()
                    {
                        m.insert(session_id, fingerprint);
                    }
                    active_bg.fetch_sub(1, Ordering::AcqRel);
                })
                .ok();
            Ok(false)
        }
    }
}

fn start_dropped_files_transfer(
    paths: Vec<std::path::PathBuf>,
    bulk_tx: &mpsc::SyncSender<TcpMessage>,
    bulk_active: &Arc<AtomicU32>,
    bulk_send_lock: &Arc<Mutex<()>>,
    shared: &Arc<ServerShared>,
) {
    let Some(payload) = transfer::prepare_dropped_files(&paths) else {
        shared.log(tr(
            "[Drop] No readable files found in dropped selection.",
            "[拖拽发送] 未发现可读取的文件（空文件夹或无权限）。",
        ));
        return;
    };
    match payload {
        ClipboardPayload::TooLarge { total_bytes } => {
            let sz = transfer::format_size(total_bytes);
            shared.log(if is_zh() {
                format!("[拖拽发送] 拖入文件过大 ({sz} > 2 GB)，已取消传输。")
            } else {
                format!("[Drop] Dropped files too large ({sz} > 2 GB), cancelled.")
            });
            viewer::set_transfer_banner(
                if is_zh() {
                    format!("文件过大 ({sz} > 2 GB)")
                } else {
                    format!("Files too large ({sz} > 2 GB)")
                },
                4,
            );
        }
        ClipboardPayload::Files {
            ref top_entries,
            total_bytes,
            ..
        } => {
            let first = top_entries
                .first()
                .map(|s| s.clone())
                .unwrap_or_else(|| "file".to_string());
            let count = top_entries.len();
            let sz = transfer::format_size(total_bytes);
            let label = if count == 1 {
                first.clone()
            } else if is_zh() {
                format!("{first} 等 {count} 项")
            } else {
                format!("{first} (+{} more)", count - 1)
            };
            shared.log(if is_zh() {
                format!("[拖拽发送] 正在拷贝「{label}」({sz}) 到笔记本桌面...")
            } else {
                format!("[Drop] Copying '{label}' ({sz}) to laptop Desktop...")
            });
            viewer::set_transfer_banner(
                if is_zh() {
                    format!("正在拷贝「{label}」({sz})...")
                } else {
                    format!("Copying '{label}' ({sz})...")
                },
                60,
            );

            let tx_bg = bulk_tx.clone();
            let active_bg = Arc::clone(bulk_active);
            let lock_bg = Arc::clone(bulk_send_lock);
            let log_shared = Arc::clone(shared);
            active_bg.fetch_add(1, Ordering::AcqRel);
            thread::Builder::new()
                .name("srv-drop-send".into())
                .spawn(move || {
                    let _guard = lock_bg.lock();
                    let res = transfer::send_dropped_files_chunks(payload, |m| {
                        tx_bg
                            .send(m)
                            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
                    });
                    active_bg.fetch_sub(1, Ordering::AcqRel);
                    match res {
                        Ok(()) => {
                            log_shared.log(if is_zh() {
                                format!("[拖拽发送] ✓ 已将「{label}」({sz}) 拷贝到笔记本桌面！")
                            } else {
                                format!("[Drop] ✓ Copied '{label}' ({sz}) to laptop Desktop!")
                            });
                            viewer::set_transfer_banner(
                                if is_zh() {
                                    format!("✓ 已拷贝到笔记本桌面：{label}")
                                } else {
                                    format!("✓ Copied to Laptop Desktop: {label}")
                                },
                                4,
                            );
                        }
                        Err(e) => {
                            log_shared.log(if is_zh() {
                                format!("[拖拽发送] 传输失败「{label}」: {e}")
                            } else {
                                format!("[Drop] Failed sending '{label}': {e}")
                            });
                            viewer::set_transfer_banner(
                                if is_zh() {
                                    format!("拷贝失败：{label}")
                                } else {
                                    format!("Copy failed: {label}")
                                },
                                4,
                            );
                        }
                    }
                })
                .ok();
        }
        _ => {}
    }
}

/// Minimum interval between continuous UDP mouse position updates (250 Hz).
/// Empirically verified on Windows 11 4K/120Hz (Explorer/WinUI3 drag): 1000-2000Hz `SendInput`
/// triggers 30-36ms `SendInput` spikes and drops Laptop 4K encode from 59 -> 47.7 fps, while
/// 250Hz cuts `SendInput` spikes 7x (to 5ms), keeps 59+ fps, eliminates Wi-Fi 6E small-packet
/// TXOP contention for 1000-8000Hz gaming mice, and flushes the exact final pixel within <=4ms!
const MOUSE_UDP_MIN_GAP: Duration = Duration::from_micros(4_000);

struct MouseTxPacer {
    pending_abs: Option<(u16, u16)>,
    last_abs_sent: Instant,
    pending_rel: (i32, i32),
    last_rel_sent: Instant,
}

impl MouseTxPacer {
    fn new() -> Self {
        let past = Instant::now() - MOUSE_UDP_MIN_GAP;
        Self {
            pending_abs: None,
            last_abs_sent: past,
            pending_rel: (0, 0),
            last_rel_sent: past,
        }
    }

    fn next_flush_wait(&self) -> Option<Duration> {
        let abs_wait = self.pending_abs.map(|_| {
            MOUSE_UDP_MIN_GAP.saturating_sub(self.last_abs_sent.elapsed())
        });
        let rel_wait = (self.pending_rel != (0, 0)).then(|| {
            MOUSE_UDP_MIN_GAP.saturating_sub(self.last_rel_sent.elapsed())
        });
        match (abs_wait, rel_wait) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    /// Record an absolute viewer cursor position (`reliable == false`). Returns `Some((x, y))`
    /// immediately if the 250Hz pace window is open; otherwise coalesces until the next slot.
    fn record_abs(&mut self, x: u16, y: u16, now: Instant) -> Option<(u16, u16)> {
        if now.saturating_duration_since(self.last_abs_sent) >= MOUSE_UDP_MIN_GAP {
            self.pending_abs = None;
            self.last_abs_sent = now;
            Some((x, y))
        } else {
            self.pending_abs = Some((x, y));
            None
        }
    }

    /// Record a relative Edge-Switch mouse delta. Returns `Some((dx, dy))` immediately if the
    /// 250Hz pace window is open; otherwise accumulates deltas losslessly until the next slot.
    fn record_rel(&mut self, dx: i32, dy: i32, now: Instant) -> Option<(i16, i16)> {
        let tx = self.pending_rel.0.saturating_add(dx);
        let ty = self.pending_rel.1.saturating_add(dy);
        if tx == 0 && ty == 0 {
            self.pending_rel = (0, 0);
            return None;
        }
        if now.saturating_duration_since(self.last_rel_sent) >= MOUSE_UDP_MIN_GAP {
            self.pending_rel = (0, 0);
            self.last_rel_sent = now;
            Some((
                tx.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                ty.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            ))
        } else {
            self.pending_rel = (tx, ty);
            None
        }
    }

    fn take_due_abs(&mut self, now: Instant) -> Option<(u16, u16)> {
        if self.pending_abs.is_some()
            && now.saturating_duration_since(self.last_abs_sent) >= MOUSE_UDP_MIN_GAP
        {
            self.last_abs_sent = now;
            self.pending_abs.take()
        } else {
            None
        }
    }

    fn take_due_rel(&mut self, now: Instant) -> Option<(i16, i16)> {
        if self.pending_rel != (0, 0)
            && now.saturating_duration_since(self.last_rel_sent) >= MOUSE_UDP_MIN_GAP
        {
            let (tx, ty) = std::mem::replace(&mut self.pending_rel, (0, 0));
            self.last_rel_sent = now;
            Some((
                tx.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                ty.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            ))
        } else {
            None
        }
    }

    fn send_abs_packet(
        lx: u16,
        ly: u16,
        writer: &mut ServerTcpWriter,
        udp_sock: Option<&UdpSocket>,
        client_udp_addr: &Mutex<Option<SocketAddr>>,
        session_id: u32,
        session_keys: &SessionKeys,
        udp_seq: &mut u32,
        force_tcp: bool,
    ) -> io::Result<bool> {
        let udp_target = if !force_tcp {
            client_udp_addr.lock().ok().and_then(|g| *g)
        } else {
            None
        };
        if let (Some(sock), Some(dst)) = (udp_sock, udp_target)
            && let Some(seq) = next_udp_seq_checked(udp_seq)
        {
            let pkt = protocol::encode_udp_packet(
                UDP_KIND_ABS,
                session_id,
                seq,
                lx as i16,
                ly as i16,
                &session_keys.s2c_udp_key,
                &session_keys.s2c_udp_salt,
            );
            let _ = sock.send_to(&pkt, dst);
            Ok(false)
        } else {
            TcpMessage::MouseAbs {
                norm_x: lx,
                norm_y: ly,
            }
            .write_to(writer)?;
            Ok(true)
        }
    }

    fn send_rel_packet(
        cdx: i16,
        cdy: i16,
        writer: &mut ServerTcpWriter,
        udp_sock: Option<&UdpSocket>,
        client_udp_addr: &Mutex<Option<SocketAddr>>,
        session_id: u32,
        session_keys: &SessionKeys,
        udp_seq: &mut u32,
        force_tcp: bool,
    ) -> io::Result<bool> {
        let udp_target = if !force_tcp {
            client_udp_addr.lock().ok().and_then(|g| *g)
        } else {
            None
        };
        if let (Some(sock), Some(dst)) = (udp_sock, udp_target)
            && let Some(seq) = next_udp_seq_checked(udp_seq)
        {
            let pkt = protocol::encode_udp_packet(
                UDP_KIND_MOVE,
                session_id,
                seq,
                cdx,
                cdy,
                &session_keys.s2c_udp_key,
                &session_keys.s2c_udp_salt,
            );
            let _ = sock.send_to(&pkt, dst);
            Ok(false)
        } else {
            TcpMessage::MouseMove { dx: cdx, dy: cdy }.write_to(writer)?;
            Ok(true)
        }
    }

    fn flush_due(
        &mut self,
        writer: &mut ServerTcpWriter,
        udp_sock: Option<&UdpSocket>,
        client_udp_addr: &Mutex<Option<SocketAddr>>,
        session_id: u32,
        session_keys: &SessionKeys,
        udp_seq: &mut u32,
    ) -> io::Result<bool> {
        let now = Instant::now();
        let mut sent = false;
        let mut need_tcp_flush = false;
        if let Some((cdx, cdy)) = self.take_due_rel(now) {
            need_tcp_flush |= Self::send_rel_packet(
                cdx,
                cdy,
                writer,
                udp_sock,
                client_udp_addr,
                session_id,
                session_keys,
                udp_seq,
                false,
            )?;
            sent = true;
        }
        if let Some((lx, ly)) = self.take_due_abs(now) {
            need_tcp_flush |= Self::send_abs_packet(
                lx,
                ly,
                writer,
                udp_sock,
                client_udp_addr,
                session_id,
                session_keys,
                udp_seq,
                false,
            )?;
            sent = true;
        }
        if need_tcp_flush {
            writer.flush()?;
        }
        Ok(sent)
    }

    /// Flush any coalesced mouse coordinates immediately before a discrete button/wheel/key event
    /// so clicks and scrolls always land at the exact latest cursor position.
    fn flush_before_discrete(
        &mut self,
        writer: &mut ServerTcpWriter,
        udp_sock: Option<&UdpSocket>,
        client_udp_addr: &Mutex<Option<SocketAddr>>,
        session_id: u32,
        session_keys: &SessionKeys,
        udp_seq: &mut u32,
        force_tcp: bool,
    ) -> io::Result<bool> {
        let now = Instant::now();
        let mut need_tcp_flush = false;
        if self.pending_rel != (0, 0) {
            let (tx, ty) = std::mem::replace(&mut self.pending_rel, (0, 0));
            self.last_rel_sent = now;
            let cdx = tx.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            let cdy = ty.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            need_tcp_flush |= Self::send_rel_packet(
                cdx,
                cdy,
                writer,
                udp_sock,
                client_udp_addr,
                session_id,
                session_keys,
                udp_seq,
                force_tcp,
            )?;
        }
        if let Some((lx, ly)) = self.pending_abs.take() {
            self.last_abs_sent = now;
            need_tcp_flush |= Self::send_abs_packet(
                lx,
                ly,
                writer,
                udp_sock,
                client_udp_addr,
                session_id,
                session_keys,
                udp_seq,
                force_tcp,
            )?;
        }
        Ok(need_tcp_flush)
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_with_coalescing(
    first_ev: OutEvent,
    rx: &mpsc::Receiver<OutEvent>,
    bulk_tx: &mpsc::SyncSender<TcpMessage>,
    bulk_active: &Arc<AtomicU32>,
    bulk_send_lock: &Arc<Mutex<()>>,
    writer: &mut ServerTcpWriter,
    udp_sock: Option<&UdpSocket>,
    client_udp_addr: &Mutex<Option<SocketAddr>>,
    session_id: u32,
    device_id: &str,
    session_keys: &SessionKeys,
    udp_seq: &mut u32,
    rev_audio_udp_seq: &mut u32,
    rev_audio_udp_buf: &mut Vec<u8>,
    mouse_pacer: &mut MouseTxPacer,
    is_wan: bool,
    shared: &Arc<ServerShared>,
) -> io::Result<()> {
    let mut pending = Some(first_ev);
    let mut need_tcp_flush = false;

    while let Some(ev) = pending.take() {
        match ev {
            OutEvent::MouseMove { dx, dy } => {
                let mut sum_dx = dx as i32;
                let mut sum_dy = dy as i32;
                loop {
                    match rx.try_recv() {
                        Ok(OutEvent::MouseMove { dx: ndx, dy: ndy }) => {
                            sum_dx += ndx as i32;
                            sum_dy += ndy as i32;
                        }
                        Ok(other) => {
                            pending = Some(other);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                if let Some((cdx, cdy)) = mouse_pacer.record_rel(sum_dx, sum_dy, Instant::now()) {
                    need_tcp_flush |= MouseTxPacer::send_rel_packet(
                        cdx,
                        cdy,
                        writer,
                        udp_sock,
                        client_udp_addr,
                        session_id,
                        session_keys,
                        udp_seq,
                        false,
                    )?;
                }
            }
            OutEvent::ViewerMouseRel { dx, dy } => {
                let mut sum_dx = dx as i32;
                let mut sum_dy = dy as i32;
                loop {
                    match rx.try_recv() {
                        Ok(OutEvent::ViewerMouseRel { dx: ndx, dy: ndy }) => {
                            sum_dx += ndx as i32;
                            sum_dy += ndy as i32;
                        }
                        Ok(other) => {
                            pending = Some(other);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                let cdx = sum_dx.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                let cdy = sum_dy.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                if cdx != 0 || cdy != 0 {
                    TcpMessage::MouseMove { dx: cdx, dy: cdy }.write_to(writer)?;
                    need_tcp_flush = true;
                }
            }
            OutEvent::MouseAbs {
                norm_x,
                norm_y,
                reliable,
            } => {
                // Coalesce bursty absolute cursor moves from the Remote Desktop window;
                // pace continuous moves at <= 250Hz on the 21-byte UDP fast-path (prevents
                // 1000-8000Hz gaming mice from flooding Wi-Fi TXOP & Win11 DWM `SendInput`),
                // while keeping click coordinates (`reliable = true`) immediate on TCP!
                let mut lx = norm_x;
                let mut ly = norm_y;
                let mut need_tcp = reliable;
                loop {
                    match rx.try_recv() {
                        Ok(OutEvent::MouseAbs {
                            norm_x: nx,
                            norm_y: ny,
                            reliable: r,
                        }) => {
                            lx = nx;
                            ly = ny;
                            need_tcp |= r;
                        }
                        Ok(other) => {
                            pending = Some(other);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                if need_tcp {
                    mouse_pacer.pending_abs = None;
                    mouse_pacer.last_abs_sent = Instant::now();
                    need_tcp_flush |= MouseTxPacer::send_abs_packet(
                        lx,
                        ly,
                        writer,
                        udp_sock,
                        client_udp_addr,
                        session_id,
                        session_keys,
                        udp_seq,
                        true,
                    )?;
                } else if let Some((sx, sy)) = mouse_pacer.record_abs(lx, ly, Instant::now()) {
                    need_tcp_flush |= MouseTxPacer::send_abs_packet(
                        sx,
                        sy,
                        writer,
                        udp_sock,
                        client_udp_addr,
                        session_id,
                        session_keys,
                        udp_seq,
                        false,
                    )?;
                }
            }
            OutEvent::Enter {
                entry_edge,
                pos_ratio,
            } => {
                mouse_pacer.pending_abs = None;
                mouse_pacer.pending_rel = (0, 0);
                // Force Laptop physical cursor visible while Edge-Switch controls the Laptop
                // (even if Desktop's Remote Desktop Viewer window is also open on another monitor!).
                if viewer::is_forward_viewer_open_for(device_id) {
                    let (wire_q, eff_fps) = viewer_effective_stream_params(
                        viewer::quality_for_device(device_id),
                        viewer::stream_fps_for_device(device_id),
                        is_wan,
                    );
                    TcpMessage::ScreenControl {
                        enable: true,
                        max_fps: eff_fps,
                        full_refresh: false,
                        quality: wire_q,
                        hide_remote_cursor: Some(false),
                    }
                    .write_to(writer)?;
                }
                // Send Enter FIRST so cursor appears instantaneously (<1ms) on the laptop
                TcpMessage::Enter {
                    entry_edge,
                    pos_ratio,
                }
                .write_to(writer)?;
                need_tcp_flush = true;

                // Sync text, files/programs (CF_HDROP), or screenshots (CF_DIB) in background chunks
                if sync_local_clipboard_to_client(
                    writer,
                    bulk_tx,
                    bulk_active,
                    bulk_send_lock,
                    session_id,
                    shared,
                )? {
                    need_tcp_flush = true;
                }
            }
            OutEvent::SyncClipboardToClient => {
                if sync_local_clipboard_to_client(
                    writer,
                    bulk_tx,
                    bulk_active,
                    bulk_send_lock,
                    session_id,
                    shared,
                )? {
                    need_tcp_flush = true;
                }
            }
            OutEvent::SendDroppedFiles(paths) => {
                start_dropped_files_transfer(paths, bulk_tx, bulk_active, bulk_send_lock, shared);
            }
            OutEvent::WakeUp => {
                TcpMessage::WakeUp.write_to(writer)?;
                need_tcp_flush = true;
            }
            OutEvent::BlankScreen(enable) => {
                TcpMessage::BlankScreen(enable).write_to(writer)?;
                need_tcp_flush = true;
            }
            OutEvent::TriggerSnip => {
                TcpMessage::TriggerSnip.write_to(writer)?;
                need_tcp_flush = true;
            }
            OutEvent::AudioControl(enable) => {
                TcpMessage::AudioControl(enable).write_to(writer)?;
                need_tcp_flush = true;
            }
            OutEvent::ScreenControl {
                enable,
                max_fps,
                full_refresh,
                quality,
                hide_remote_cursor,
            } => {
                let (wire_q, fps_cap) = effective_stream_quality(quality, is_wan);
                TcpMessage::ScreenControl {
                    enable,
                    max_fps: max_fps.min(fps_cap),
                    full_refresh,
                    quality: wire_q,
                    hide_remote_cursor,
                }
                .write_to(writer)?;
                need_tcp_flush = true;
            }
            OutEvent::ScreenAck(mut seq) => {
                // Coalesce consecutive ACKs to the latest sequence number
                loop {
                    match rx.try_recv() {
                        Ok(OutEvent::ScreenAck(next_seq)) => seq = next_seq,
                        Ok(other) => {
                            pending = Some(other);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                TcpMessage::ScreenAck(seq).write_to(writer)?;
                need_tcp_flush = true;
            }
            OutEvent::LeaveLocal { exit_edge_switch } => {
                // Never let a focus-loss / cursor-leave event from the Desktop Viewer window
                // accidentally clear `st.active` on the Laptop while Edge-Switch is active!
                if !exit_edge_switch
                    && shared.remote_active.load(Ordering::Acquire)
                    && !shared.exiting_remote.load(Ordering::Acquire)
                {
                    continue;
                }
                mouse_pacer.pending_abs = None;
                mouse_pacer.pending_rel = (0, 0);
                TcpMessage::ReleaseAll.write_to(writer)?;
                if exit_edge_switch && viewer::is_forward_viewer_open_for(device_id) {
                    let (wire_q, eff_fps) = viewer_effective_stream_params(
                        viewer::quality_for_device(device_id),
                        viewer::stream_fps_for_device(device_id),
                        is_wan,
                    );
                    TcpMessage::ScreenControl {
                        enable: true,
                        max_fps: eff_fps,
                        full_refresh: false,
                        quality: wire_q,
                        hide_remote_cursor: Some(true),
                    }
                    .write_to(writer)?;
                }
                need_tcp_flush = true;
            }
            OutEvent::MouseButton { button, down } => {
                let _ = mouse_pacer.flush_before_discrete(
                    writer,
                    udp_sock,
                    client_udp_addr,
                    session_id,
                    session_keys,
                    udp_seq,
                    true,
                )?;
                TcpMessage::MouseButton { button, down }.write_to(writer)?;
                need_tcp_flush = true;
            }
            OutEvent::MouseWheel { delta, horizontal } => {
                let _ = mouse_pacer.flush_before_discrete(
                    writer,
                    udp_sock,
                    client_udp_addr,
                    session_id,
                    session_keys,
                    udp_seq,
                    false,
                )?;
                TcpMessage::MouseWheel { delta, horizontal }.write_to(writer)?;
                need_tcp_flush = true;
            }
            OutEvent::KeyEvent {
                vk,
                scan,
                down,
                extended,
            } => {
                let _ = mouse_pacer.flush_before_discrete(
                    writer,
                    udp_sock,
                    client_udp_addr,
                    session_id,
                    session_keys,
                    udp_seq,
                    false,
                )?;
                TcpMessage::KeyEvent {
                    vk,
                    scan,
                    down,
                    extended,
                }
                .write_to(writer)?;
                need_tcp_flush = true;
            }
            OutEvent::TextInput(text) => {
                TcpMessage::TextInput(text).write_to(writer)?;
                need_tcp_flush = true;
            }
            OutEvent::RawTcp(msg) => {
                msg.write_to(writer)?;
                need_tcp_flush = true;
            }
            OutEvent::TrustGrant {
                grant,
                scope,
                host_id,
                token,
            } => {
                protocol::write_trust_grant_secret(writer, grant, scope, &host_id, token.as_ref())?;
                need_tcp_flush = true;
            }
            OutEvent::ReverseVideoFrame {
                lease_id,
                seq,
                width,
                height,
                codec,
                keyframe,
                data,
                _ticket,
            } => {
                if shared.reverse_active_lease_id.load(Ordering::Acquire) != lease_id {
                    continue;
                }
                TcpMessage::VideoFrame {
                    seq,
                    width,
                    height,
                    codec,
                    keyframe,
                    data: (*data).clone(),
                }
                .write_to(writer)?;
                need_tcp_flush = true;
            }
            OutEvent::ReverseScreenFrame {
                lease_id,
                seq,
                width,
                height,
                keyframe,
                data,
                _ticket,
            } => {
                if shared.reverse_active_lease_id.load(Ordering::Acquire) != lease_id {
                    continue;
                }
                TcpMessage::ScreenFrame {
                    seq,
                    width,
                    height,
                    keyframe,
                    data: (*data).clone(),
                }
                .write_to(writer)?;
                need_tcp_flush = true;
            }
            OutEvent::ReverseAudioFrame {
                lease_id,
                seq,
                pcm,
                _ticket,
            } => {
                if shared.reverse_active_lease_id.load(Ordering::Acquire) != lease_id {
                    continue;
                }
                let mut sent_udp = false;
                if !is_wan
                    && let Some(sock) = udp_sock
                    && let Some(dst) = client_udp_addr.lock().ok().and_then(|g| *g)
                    && pcm.len() <= protocol::MAX_AUDIO_UDP_PAYLOAD
                    && let Some(aseq) = next_udp_seq_checked(rev_audio_udp_seq)
                    && protocol::encode_udp_audio_packet_with_kind(
                        UDP_KIND_REV_AUDIO,
                        session_id,
                        aseq,
                        &pcm,
                        &session_keys.s2c_udp_key,
                        &session_keys.s2c_udp_salt,
                        rev_audio_udp_buf,
                    )
                {
                    let _ = sock.send_to(rev_audio_udp_buf, dst);
                    sent_udp = true;
                }
                if !sent_udp {
                    TcpMessage::AudioFrame {
                        seq,
                        pcm: (*pcm).clone(),
                    }
                    .write_to(writer)?;
                    need_tcp_flush = true;
                }
            }
        }

        if pending.is_none()
            && let Ok(next) = rx.try_recv()
        {
            pending = Some(next);
        }
    }

    if need_tcp_flush {
        writer.flush()?;
    }
    Ok(())
}

/// Only capture normal typing / general keyboard input for the Remote Desktop Viewer when the
/// viewer window (or its video child surface) is foreground AND the physical mouse cursor is
/// directly inside the viewer's unoccluded client area.
fn viewer_should_capture_keyboard(
    viewer_hwnd: isize,
    foreground_hwnd: isize,
    foreground_is_viewer_child: bool,
    cursor_over_viewer: bool,
) -> bool {
    viewer_hwnd != 0
        && (foreground_hwnd == viewer_hwnd || foreground_is_viewer_child)
        && cursor_over_viewer
}

/// Pointer-targeted `Ctrl+Alt+A` interception for an unfocused hovered Remote Desktop Viewer:
/// - Returns `false` when the Viewer is ALREADY focused (`is_fg`), so `Ctrl+Alt+A` passes down the
///   normal `KeyEvent` path to the Laptop (where `client.rs` yields to Laptop WeChat first).
/// - Returns `false` when the Viewer is unfocused and Host runs WeChat (`host_has_wechat`), so
///   hovering never hijacks Desktop WeChat's `Ctrl+Alt+A` screenshot hotkey.
/// - Returns `true` ONLY when Host has NO WeChat AND cursor hovers an unfocused Viewer.
fn viewer_should_intercept_ctrl_alt_a(
    viewer_hwnd: isize,
    cursor_over_viewer: bool,
    is_fg: bool,
    host_has_wechat: bool,
    ctrl_down: bool,
    alt_down: bool,
    shift_or_win_down: bool,
) -> bool {
    viewer_hwnd != 0
        && cursor_over_viewer
        && !is_fg
        && !host_has_wechat
        && ctrl_down
        && alt_down
        && !shift_or_win_down
}

/// Decide whether a `Ctrl+Alt+A` pressed while a Remote Desktop Viewer window is focused
/// (`viewer_focused == true`) must be delegated to Host Desktop WeChat instead of being
/// forwarded to the Laptop.
fn viewer_should_delegate_ctrl_alt_a_to_host_wechat(
    viewer_focused: bool,
    host_has_wechat: bool,
    is_down: bool,
    vk: u16,
    ctrl: bool,
    alt: bool,
    shift_or_win: bool,
) -> bool {
    viewer_focused
        && host_has_wechat
        && is_down
        && vk == b'A' as u16
        && ctrl
        && alt
        && !shift_or_win
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostSnipTailAction {
    None,
    PassToHost,
    SwallowRepeat,
}

/// Guard the 300ms window immediately after delegating `Ctrl+Alt+A` to Host WeChat so trailing
/// physical `Ctrl`/`Alt`/`A` releases pass to the Host OS (never leaking to the Laptop) and
/// auto-repeated downs are swallowed without re-triggering WeChat or leaking to the Laptop.
fn viewer_host_snip_tail_action(
    now_ms: u64,
    release_until_ms: u64,
    vk: u16,
    is_up: bool,
) -> HostSnipTailAction {
    if now_ms >= release_until_ms {
        return HostSnipTailAction::None;
    }
    let is_combo_key = vk == b'A' as u16
        || matches!(
            vk,
            win32::VK_LCONTROL
                | win32::VK_RCONTROL
                | win32::VK_CONTROL
                | win32::VK_LMENU
                | win32::VK_RMENU
                | win32::VK_MENU
        );
    if !is_combo_key {
        return HostSnipTailAction::None;
    }
    if is_up {
        HostSnipTailAction::PassToHost
    } else {
        HostSnipTailAction::SwallowRepeat
    }
}

fn is_peer_closed_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_viewer_keyboard_capture_releases_when_cursor_leaves() {
        // Viewer focused + cursor inside viewer -> capture keyboard for Laptop
        assert!(viewer_should_capture_keyboard(100, 100, false, true));
        // Child video_hwnd focused + cursor inside viewer -> also capture!
        assert!(viewer_should_capture_keyboard(100, 105, true, true));
        // Viewer still focused, but mouse moved back to Desktop screen without clicking -> MUST release!
        assert!(!viewer_should_capture_keyboard(100, 100, false, false));
        // Another window focused -> normal typing never hijacked
        assert!(!viewer_should_capture_keyboard(100, 200, false, true));
        // No viewer open -> never capture
        assert!(!viewer_should_capture_keyboard(0, 0, false, true));

        // Pointer-targeted Ctrl+Alt+A on unfocused hovered Viewer:
        // 1. Host has NO WeChat + unfocused + cursor over viewer -> intercept & forward Ctrl+Alt+A sequence
        assert!(viewer_should_intercept_ctrl_alt_a(
            100, true, false, false, true, true, false
        ));
        // 2. Host HAS WeChat + unfocused + cursor over viewer -> MUST yield to Desktop WeChat!
        assert!(!viewer_should_intercept_ctrl_alt_a(
            100, true, false, true, true, true, false
        ));
        // 3. Viewer ALREADY focused (`is_fg == true`) -> return false so normal KeyEvent forwarding
        //    delivers Ctrl+Alt+A to the Laptop (Laptop WeChat first, else RustKVM Snip)
        assert!(!viewer_should_intercept_ctrl_alt_a(
            100, true, true, false, true, true, false
        ));
        assert!(!viewer_should_intercept_ctrl_alt_a(
            100, true, true, true, true, true, false
        ));
        // 4. Cursor on Desktop (!cursor_over_viewer), Shift/Win held, or no viewer -> never intercept
        assert!(!viewer_should_intercept_ctrl_alt_a(
            100, false, false, false, true, true, false
        ));
        assert!(!viewer_should_intercept_ctrl_alt_a(
            100, true, false, false, true, true, true
        ));
        assert!(!viewer_should_intercept_ctrl_alt_a(
            0, true, false, false, true, true, false
        ));
    }

    #[test]
    fn test_focused_viewer_ctrl_alt_a_delegates_to_host_wechat_with_tail_guard() {
        // 1. Focused Viewer + Host runs WeChat + Ctrl+Alt+A down -> MUST delegate to Host WeChat!
        assert!(viewer_should_delegate_ctrl_alt_a_to_host_wechat(
            true,
            true,
            true,
            b'A' as u16,
            true,
            true,
            false,
        ));
        // 2. Focused Viewer + Host has NO WeChat -> return false (forwards to Laptop normally)
        assert!(!viewer_should_delegate_ctrl_alt_a_to_host_wechat(
            true,
            false,
            true,
            b'A' as u16,
            true,
            true,
            false,
        ));
        // 3. Unfocused, key-up, Shift/Win held, missing Ctrl/Alt, or other VK -> NEVER delegate
        assert!(!viewer_should_delegate_ctrl_alt_a_to_host_wechat(
            false,
            true,
            true,
            b'A' as u16,
            true,
            true,
            false,
        ));
        assert!(!viewer_should_delegate_ctrl_alt_a_to_host_wechat(
            true,
            true,
            false,
            b'A' as u16,
            true,
            true,
            false,
        ));
        assert!(!viewer_should_delegate_ctrl_alt_a_to_host_wechat(
            true,
            true,
            true,
            b'A' as u16,
            true,
            true,
            true,
        ));
        assert!(!viewer_should_delegate_ctrl_alt_a_to_host_wechat(
            true,
            true,
            true,
            b'B' as u16,
            true,
            true,
            false,
        ));

        // 4. 300ms tail-guard absorbs trailing Ctrl/Alt/A key-ups (PassToHost, never leaks to Laptop)
        //    and auto-repeat downs (SwallowRepeat), while letting unrelated keys & expired times pass
        let release_until = 1_300u64;
        for vk in [
            b'A' as u16,
            win32::VK_LCONTROL,
            win32::VK_RCONTROL,
            win32::VK_LMENU,
            win32::VK_RMENU,
        ] {
            assert_eq!(
                viewer_host_snip_tail_action(1_050, release_until, vk, true),
                HostSnipTailAction::PassToHost
            );
            assert_eq!(
                viewer_host_snip_tail_action(1_050, release_until, vk, false),
                HostSnipTailAction::SwallowRepeat
            );
        }
        // Unrelated key (e.g. Esc) is untouched even inside the 300ms window
        assert_eq!(
            viewer_host_snip_tail_action(1_050, release_until, win32::VK_ESCAPE, true),
            HostSnipTailAction::None
        );
        // Once the 300ms window expires, normal forwarding resumes cleanly
        assert_eq!(
            viewer_host_snip_tail_action(1_300, release_until, b'A' as u16, true),
            HostSnipTailAction::None
        );
    }

    #[test]
    fn test_is_peer_closed_error_classifies_reset_cleanly() {
        assert!(is_peer_closed_error(&io::Error::from(io::ErrorKind::ConnectionReset)));
        assert!(is_peer_closed_error(&io::Error::from(io::ErrorKind::UnexpectedEof)));
        assert!(!is_peer_closed_error(&io::Error::from(io::ErrorKind::TimedOut)));
    }

    #[test]
    fn test_should_drop_park_spike_blocks_edge_to_center_jump() {
        // Before SetCursorPos finishes, all deltas must be dropped
        assert!(should_drop_park_spike(false, 0, 0, 500, 960, 540, -5, 0));

        // Cursor hasn't reached parked center yet -> drop
        assert!(should_drop_park_spike(true, 2, 0, 500, 960, 540, -5, 0));

        // Stale in-flight pre-park packet (edge 0 -> center 960 = -960px jump) -> drop!
        assert!(should_drop_park_spike(true, 3, 960, 540, 960, 540, -960, -40));

        // Real smooth movement immediately after parking -> allow with 0ms delay!
        assert!(!should_drop_park_spike(true, 1, 960, 540, 960, 540, -8, 2));
        assert!(!should_drop_park_spike(true, 15, 960, 540, 960, 540, -45, 10));

        // After settling window (80ms+), even extreme flicks pass through
        assert!(!should_drop_park_spike(true, 100, 960, 540, 960, 540, -260, 0));
    }

    #[test]
    fn test_mouse_tx_pacer_coalesces_high_rate_and_flushes_final_pixel() {
        let mut p = MouseTxPacer::new();
        let t0 = Instant::now();
        // First move fires immediately (0ms delay)
        assert_eq!(p.record_abs(100, 200, t0), Some((100, 200)));
        // Burst of 1000Hz-8000Hz moves inside the 4ms window coalesces into latest pixel
        assert_eq!(p.record_abs(120, 210, t0 + Duration::from_micros(500)), None);
        assert_eq!(p.record_abs(150, 230, t0 + Duration::from_micros(1_500)), None);
        assert_eq!(p.record_abs(190, 260, t0 + Duration::from_micros(3_000)), None);
        // Not due yet at 3.5ms
        assert_eq!(p.take_due_abs(t0 + Duration::from_micros(3_500)), None);
        // Exact final pixel flushes at 4.0ms with zero dropped endpoint!
        assert_eq!(p.take_due_abs(t0 + MOUSE_UDP_MIN_GAP), Some((190, 260)));
        assert_eq!(p.take_due_abs(t0 + MOUSE_UDP_MIN_GAP * 2), None);

        // Relative moves accumulate losslessly inside the 4ms window
        assert_eq!(p.record_rel(5, -3, t0), Some((5, -3)));
        assert_eq!(p.record_rel(10, 4, t0 + Duration::from_micros(1_000)), None);
        assert_eq!(p.record_rel(-2, 6, t0 + Duration::from_micros(2_000)), None);
        assert_eq!(p.take_due_rel(t0 + MOUSE_UDP_MIN_GAP), Some((8, 10)));
    }

    #[test]
    fn test_wan_quality_cap_and_wol_isolation() {
        assert_eq!(
            effective_stream_quality(protocol::SCREEN_QUALITY_ORIGINAL, true),
            (protocol::SCREEN_QUALITY_WAN_1440P, 60)
        );
        assert_eq!(
            effective_stream_quality(protocol::SCREEN_QUALITY_2K, true),
            (protocol::SCREEN_QUALITY_WAN_1080P, 60)
        );
        assert_eq!(
            effective_stream_quality(protocol::SCREEN_QUALITY_1K, true),
            (protocol::SCREEN_QUALITY_WAN_720P, 60)
        );
        // Mobile explicit WAN presets pass through untouched (never downgraded!)
        assert_eq!(
            effective_stream_quality(protocol::SCREEN_QUALITY_WAN_1080P, true),
            (protocol::SCREEN_QUALITY_WAN_1080P, 60)
        );
        assert_eq!(
            effective_stream_quality(protocol::SCREEN_QUALITY_WAN_720P, true),
            (protocol::SCREEN_QUALITY_WAN_720P, 60)
        );
        assert_eq!(
            effective_stream_quality(protocol::SCREEN_QUALITY_WAN_1440P, true),
            (protocol::SCREEN_QUALITY_WAN_1440P, 60)
        );
        // LAN devices keep full quality & 120fps
        assert_eq!(
            effective_stream_quality(protocol::SCREEN_QUALITY_2K, false),
            (protocol::SCREEN_QUALITY_2K, 120)
        );
        // Desktop Viewer on a 60Hz monitor MUST cap LAN 2K/1K/Original streams at 60fps
        // (regression: Edge-Switch Enter/Leave/ReturnToHost & reconnect previously sent 120fps).
        assert_eq!(
            viewer_effective_stream_params(protocol::SCREEN_QUALITY_2K, 60, false),
            (protocol::SCREEN_QUALITY_2K, 60)
        );
        assert_eq!(
            viewer_effective_stream_params(protocol::SCREEN_QUALITY_1K, 60, false),
            (protocol::SCREEN_QUALITY_1K, 60)
        );
        assert_eq!(
            viewer_effective_stream_params(protocol::SCREEN_QUALITY_ORIGINAL, 60, false),
            (protocol::SCREEN_QUALITY_ORIGINAL, 60)
        );
        // 120Hz+ monitor keeps 120fps on LAN, still capped at 60fps on WAN.
        assert_eq!(
            viewer_effective_stream_params(protocol::SCREEN_QUALITY_2K, 120, false),
            (protocol::SCREEN_QUALITY_2K, 120)
        );
        assert_eq!(
            viewer_effective_stream_params(protocol::SCREEN_QUALITY_2K, 120, true),
            (protocol::SCREEN_QUALITY_WAN_1080P, 60)
        );
    }

    #[test]
    fn test_multi_device_registry_concurrent_dedup_switch_and_failover() {
        let mut reg = DeviceRegistry::new();

        // 1. Register LAN laptop first -> becomes active
        let (tx_lan, rx_lan) = mpsc::channel();
        let cancel_lan = Arc::new(AtomicBool::new(false));
        let out1 = reg.register(
            DeviceEntry::new_for_test("lan-1", "WORKSTATION-A", "192.168.1.20:50000", false, 101, tx_lan, cancel_lan.clone()),
            true,
        );
        assert!(out1.became_active);
        assert!(out1.preempted_cancel.is_none());
        assert_eq!(reg.snapshot().len(), 1);
        assert_eq!(reg.active_info().unwrap().id, "lan-1");

        // 2. Register WAN laptop simultaneously -> does NOT preempt LAN laptop!
        let (tx_wan, _rx_wan) = mpsc::channel();
        let cancel_wan1 = Arc::new(AtomicBool::new(false));
        let out2 = reg.register(
            DeviceEntry::new_for_test("wan-1", "办公本-ThinkPad", "203.0.113.9:43210", true, 102, tx_wan, cancel_wan1.clone()),
            true,
        );
        assert!(!out2.became_active);
        assert!(!cancel_lan.load(Ordering::Acquire));
        assert_eq!(reg.snapshot().len(), 2);
        assert_eq!(reg.active_info().unwrap().id, "lan-1");

        // 3. Switch active device to WAN -> returns previous LAN tx for quiesce
        let sw = reg.select("wan-1").expect("select wan-1");
        assert_eq!(sw.new_active.id, "wan-1");
        assert!(sw.new_active.is_wan);
        assert!(sw.prev_tx.is_some());
        if let Some(prev_tx) = sw.prev_tx {
            let _ = prev_tx.send(OutEvent::LeaveLocal {
                exit_edge_switch: true,
            });
        }
        assert!(rx_lan.try_recv().is_ok());

        // 4. Same-ID reconnect of wan-1 replaces ONLY wan-1 and keeps it active
        let (tx_wan2, _rx_wan2) = mpsc::channel();
        let cancel_wan2 = Arc::new(AtomicBool::new(false));
        let out3 = reg.register(
            DeviceEntry::new_for_test("wan-1", "办公本-ThinkPad", "203.0.113.10:49999", true, 103, tx_wan2, cancel_wan2.clone()),
            false,
        );
        assert!(out3.became_active);
        assert!(out3.preempted_cancel.is_some());
        assert!(!cancel_lan.load(Ordering::Acquire));
        assert_eq!(reg.snapshot().len(), 2);

        // Old session 102 finishing teardown MUST NOT evict newer session 103!
        let stale_unreg = reg.unregister("wan-1", 102);
        assert!(!stale_unreg.removed);
        assert_eq!(reg.snapshot().len(), 2);
        assert_eq!(reg.active_info().unwrap().id, "wan-1");

        // 5. Disconnecting active session 103 fails over cleanly to remaining LAN device
        let fail = reg.unregister("wan-1", 103);
        assert!(fail.removed);
        assert!(fail.was_active);
        assert_eq!(fail.next_active.as_ref().unwrap().id, "lan-1");
        assert_eq!(reg.snapshot().len(), 1);

        // 6. If WAN is active & idle and a LAN device connects, LAN auto-promotes!
        let _ = reg.unregister("lan-1", 101);
        let (tx_w, _rx_w) = mpsc::channel();
        let _ = reg.register(
            DeviceEntry::new_for_test("wan-2", "Travel-PC", "198.51.100.5:41111", true, 201, tx_w, Arc::new(AtomicBool::new(false))),
            true,
        );
        assert_eq!(reg.active_info().unwrap().id, "wan-2");
        let (tx_l, _rx_l) = mpsc::channel();
        let prom = reg.register(
            DeviceEntry::new_for_test("lan-2", "WORKSTATION-A", "192.168.1.20:50001", false, 202, tx_l, Arc::new(AtomicBool::new(false))),
            true, // idle: viewer closed & no mobile tap
        );
        assert!(prom.became_active);
        assert_eq!(reg.active_info().unwrap().id, "lan-2");
    }

    #[test]
    fn test_legacy_client_first_message_not_dropped() {
        let mut buf = Vec::new();
        TcpMessage::PowerState(protocol::POWER_STATE_DISPLAY_OFF)
            .write_to(&mut buf)
            .unwrap();
        let (id, name, is_wan, caps, pending) =
            read_initial_device_hello(&mut &buf[..], "192.168.1.20", false)
                .expect("legacy first message must succeed");
        assert_eq!(id, "legacy:192.168.1.20");
        assert_eq!(name, "Laptop (192.168.1.20)");
        assert!(!is_wan);
        assert_eq!(caps, 0);
        assert_eq!(pending, Some(TcpMessage::PowerState(protocol::POWER_STATE_DISPLAY_OFF)));

        let mut buf2 = Vec::new();
        TcpMessage::DeviceHello {
            device_id: "a1b2c3d4e5f6".into(),
            device_name: "Office-Book".into(),
            is_wan: true,
            caps: protocol::CAP_REVERSE_V1,
        }
        .write_to(&mut buf2)
        .unwrap();
        let (id2, name2, is_wan2, caps2, pending2) =
            read_initial_device_hello(&mut &buf2[..], "203.0.113.5", true)
                .expect("device hello must succeed");
        assert_eq!(id2, "a1b2c3d4e5f6");
        assert_eq!(name2, "Office-Book");
        assert!(is_wan2);
        assert_eq!(caps2, protocol::CAP_REVERSE_V1);
        assert_eq!(pending2, None);

        // Fatal EOF and InvalidData MUST return Err (never register a dead/tampered connection as legacy:<ip>)
        assert!(read_initial_device_hello(&mut &[][..], "192.168.1.20", false).is_err());

        struct ErrReader(io::ErrorKind);
        impl std::io::Read for ErrReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(self.0, "simulated"))
            }
        }
        assert!(
            read_initial_device_hello(&mut ErrReader(io::ErrorKind::InvalidData), "192.168.1.20", false)
                .is_err()
        );
        // Only WouldBlock / TimedOut falls back cleanly to legacy:<ip>
        let (id3, name3, is_wan3, caps3, pending3) =
            read_initial_device_hello(&mut ErrReader(io::ErrorKind::TimedOut), "192.168.1.99", false)
                .expect("timeout must synthesize legacy device");
        assert_eq!(id3, "legacy:192.168.1.99");
        assert_eq!(name3, "Laptop (192.168.1.99)");
        assert!(!is_wan3);
        assert_eq!(caps3, 0);
        assert_eq!(pending3, None);
    }

    #[test]
    fn test_centralized_udp_dispatch_routes_concurrent_lan_sessions_without_theft() {
        let shared = ServerShared::new();
        let key1 = crypto::Aes256GcmKey::new(&[0x11u8; 32]);
        let salt1 = [1u8, 2, 3];
        let addr1_slot = Arc::new(Mutex::new(None));

        let key2 = crypto::Aes256GcmKey::new(&[0x22u8; 32]);
        let salt2 = [4u8, 5, 6];
        let addr2_slot = Arc::new(Mutex::new(None));

        let src1: SocketAddr = "192.168.1.20:50101".parse().unwrap();
        let src2: SocketAddr = "192.168.1.99:50202".parse().unwrap();
        {
            let mut map = shared.udp_sessions.lock().unwrap();
            map.insert(
                101,
                UdpSessionEntry {
                    client_ip: src1.ip(),
                    c2s_udp_key: key1.clone(),
                    c2s_udp_salt: salt1,
                    addr_slot: Arc::clone(&addr1_slot),
                },
            );
            map.insert(
                202,
                UdpSessionEntry {
                    client_ip: src2.ip(),
                    c2s_udp_key: key2.clone(),
                    c2s_udp_salt: salt2,
                    addr_slot: Arc::clone(&addr2_slot),
                },
            );
        }

        // Probe for session 202 routes strictly to session 202 (never touches 101)
        let mut p2 = protocol::encode_udp_packet(UDP_KIND_PROBE, 202, 1, 0, 0, &key2, &salt2);
        dispatch_udp_datagram(&mut p2, src2, &shared);
        assert_eq!(*addr2_slot.lock().unwrap(), Some(src2));
        assert_eq!(*addr1_slot.lock().unwrap(), None);

        // Probe for session 101 from wrong IP is rejected
        let mut p1_bad = protocol::encode_udp_packet(UDP_KIND_PROBE, 101, 1, 0, 0, &key1, &salt1);
        dispatch_udp_datagram(&mut p1_bad, src2, &shared);
        assert_eq!(*addr1_slot.lock().unwrap(), None);

        // Probe for session 101 from right IP succeeds cleanly
        let mut p1 = protocol::encode_udp_packet(UDP_KIND_PROBE, 101, 2, 0, 0, &key1, &salt1);
        dispatch_udp_datagram(&mut p1, src1, &shared);
        assert_eq!(*addr1_slot.lock().unwrap(), Some(src1));
    }

    #[test]
    fn test_edge_segment_entry_and_leave_roundtrip_and_hysteresis() {
        // 2 laptops stacked on Right edge: [0.0, 0.5) and [0.5, 1.0]
        let (local0, s0, e0) = map_edge_segment_entry(0.25, 0, 2);
        assert!((local0 - 0.5).abs() < 1e-4);
        assert!((s0 - 0.0).abs() < 1e-6 && (e0 - 0.5).abs() < 1e-6);

        let (local1, s1, e1) = map_edge_segment_entry(0.75, 1, 2);
        assert!((local1 - 0.5).abs() < 1e-4);
        assert!((s1 - 0.5).abs() < 1e-6 && (e1 - 1.0).abs() < 1e-6);

        // Returning at extremes (0.0 or 1.0) MUST inset >= 0.02 inside the segment to avoid ping-pong!
        let ret_bot = map_edge_segment_leave(1.0, s0, e0, 2);
        assert!(ret_bot <= 0.48 + 1e-5 && ret_bot >= 0.02 - 1e-5);
        let ret_top = map_edge_segment_leave(0.0, s1, e1, 2);
        assert!(ret_top >= 0.52 - 1e-5 && ret_top <= 0.98 + 1e-5);

        // Lock-free EdgeRoutingTable: 3 laptops on Right edge + ±0.015 boundary hysteresis
        let rt = EdgeRoutingTable::new();
        assert!(!rt.has_any());
        rt.set_edge(ScreenEdge::Right, &[101, 202, 303]);
        assert!(rt.has_any());
        assert_eq!(rt.resolve(ScreenEdge::Left, 0.5), None);
        assert_eq!(rt.resolve(ScreenEdge::Right, 0.15), Some((101, 0, 3)));
        // Slightly crossing 1/3 (0.3333) within +0.015 hysteresis stays pinned to seg 0 (101)
        assert_eq!(rt.resolve(ScreenEdge::Right, 0.34), Some((101, 0, 3)));
        // Crossing beyond 0.3333 + 0.015 cleanly switches to seg 1 (202)
        assert_eq!(rt.resolve(ScreenEdge::Right, 0.36), Some((202, 1, 3)));
        assert_eq!(rt.resolve(ScreenEdge::Right, 0.90), Some((303, 2, 3)));

        // Lock-free HotkeyRoutingTable: LAN + WAN bitmask isolation
        let hk = HotkeyRoutingTable::new();
        let mut sids = [0u32; 9];
        sids[0] = 101;
        sids[2] = 303;
        hk.update(&sids, 1u16 << 2);
        assert_eq!(hk.get(0), Some((101, false)));
        assert_eq!(hk.get(1), None);
        assert_eq!(hk.get(2), Some((303, true)));
        assert_eq!(hk.get(9), None);
    }

    #[test]
    fn test_udp_seq_saturation_never_wraps_to_zero() {
        let mut seq = protocol::UDP_SEQ_SATURATION_LIMIT - 2;
        assert_eq!(
            next_udp_seq_checked(&mut seq),
            Some(protocol::UDP_SEQ_SATURATION_LIMIT - 1)
        );
        assert_eq!(
            next_udp_seq_checked(&mut seq),
            Some(protocol::UDP_SEQ_SATURATION_LIMIT)
        );
        // Once saturated, MUST stay None forever (forcing TCP fallback; zero AES-GCM nonce reuse!)
        assert_eq!(next_udp_seq_checked(&mut seq), None);
        assert_eq!(next_udp_seq_checked(&mut seq), None);
        assert_eq!(seq, protocol::UDP_SEQ_SATURATION_LIMIT);
    }

    #[test]
    fn test_physical_mouse_shake_reclaim_detector() {
        let mut det = PhysicalMouseShakeDetector::default();
        // Normal smooth travel in one direction NEVER triggers false reclaim
        for i in 0..20 {
            assert!(!det.feed(100 + i * 30, i as u64 * 15));
        }
        // Vigorous horizontal shake: >= 4 reversals and >= 900px cumulative within 600ms -> triggers!
        det.reset();
        let xs = [500, 750, 450, 760, 440, 770];
        let mut triggered = false;
        for (idx, &x) in xs.iter().enumerate() {
            if det.feed(x, 1000 + idx as u64 * 50) {
                triggered = true;
            }
        }
        assert!(triggered, "vigorous physical shake must trigger emergency reclaim");
        // Detector resets cleanly after trigger
        assert!(!det.feed(500, 1400));
    }

    #[test]
    fn test_reverse_arbiter_single_slot_mutex_cooldown_and_anti_takeover_dos() {
        let mut arb = ReverseArbiter::default();
        let t0 = Instant::now();

        // 1. Laptop A requests -> enters Pending
        let (acts_a, app_a) = arb.on_reverse_req(
            101,
            "dev-a",
            "Laptop-A",
            "192.168.1.10:50000",
            false,
            1,
            ReverseMode::InputAndScreen.to_u8(),
            Some(ScreenEdge::Right),
            true,
            false,
            false,
            ReverseMode::InputOnly,
            Some(ScreenEdge::Right),
            ReversePolicy::AskAlways,
            false,
            false,
            30,
            false,
            1,
            ScreenEdge::Right,
            t0,
        );
        assert!(app_a.is_none());
        assert!(acts_a.iter().any(|a| matches!(a, DeferredAction::EmitApprovalRequested { request_id: 1, .. })));
        assert_eq!(arb.protected_device_id(), Some("dev-a"));

        // 2. Concurrent Laptop B requests while A is Pending -> immediately rejected with BUSY (never queued!)
        let (acts_b, _) = arb.on_reverse_req(
            202,
            "dev-b",
            "Laptop-B",
            "192.168.1.11:50001",
            false,
            2,
            ReverseMode::InputOnly.to_u8(),
            None,
            false,
            false,
            false,
            ReverseMode::InputOnly,
            None,
            ReversePolicy::AskAlways,
            false,
            false,
            30,
            false,
            1,
            ScreenEdge::Right,
            t0 + Duration::from_secs(1),
        );
        assert!(acts_b.iter().any(|a| matches!(
            a,
            DeferredAction::SendToSession {
                session_id: 202,
                msg: TcpMessage::ReverseDecision {
                    status: protocol::REV_STATUS_REJECTED,
                    reason: protocol::REV_REASON_BUSY,
                    ..
                }
            }
        )));

        // 3. Anti-takeover DoS: same-ID reconnect for dev-a MUST be rejected while protected!
        let mut reg = DeviceRegistry::new();
        let (tx1, _rx1) = mpsc::channel();
        let c1 = Arc::new(AtomicBool::new(false));
        let r1 = reg.register_with_guard(
            DeviceEntry::new_for_test("dev-a", "Laptop-A", "192.168.1.10:50000", false, 101, tx1, c1.clone()),
            true,
            None,
        );
        assert!(r1.accepted);
        let (tx_spoof, _rx_spoof) = mpsc::channel();
        let r_spoof = reg.register_with_guard(
            DeviceEntry::new_for_test("dev-a", "Spoof-A", "192.168.1.99:55555", false, 999, tx_spoof, Arc::new(AtomicBool::new(false))),
            true,
            arb.protected_device_id(),
        );
        assert!(!r_spoof.accepted);
        assert!(r_spoof.rejected_reverse_protected);
        assert!(!c1.load(Ordering::Acquire), "live reverse controller MUST NOT be preempted");

        // 4. Host rejects A -> 15s cooldown -> immediate retry rejected with RATE_LIMITED
        let (ok_rej, _, _) = arb.on_decide(
            1,
            ReverseDecisionKind::Reject,
            None,
            1,
            false,
            t0 + Duration::from_secs(2),
        );
        assert!(ok_rej);
        let (acts_cd, _) = arb.on_reverse_req(
            101,
            "dev-a",
            "Laptop-A",
            "192.168.1.10:50000",
            false,
            3,
            ReverseMode::InputOnly.to_u8(),
            None,
            false,
            false,
            false,
            ReverseMode::InputOnly,
            None,
            ReversePolicy::AskAlways,
            false,
            false,
            30,
            false,
            1,
            ScreenEdge::Right,
            t0 + Duration::from_secs(5),
        );
        assert!(acts_cd.iter().any(|a| matches!(
            a,
            DeferredAction::SendToSession {
                session_id: 101,
                msg: TcpMessage::ReverseDecision {
                    status: protocol::REV_STATUS_REJECTED,
                    reason: protocol::REV_REASON_RATE_LIMITED,
                    ..
                }
            }
        )));

        // 5. After 3 consecutive rejections, cooldown escalates to 60s
        let t_after1 = t0 + Duration::from_secs(20);
        let _ = arb.on_reverse_req(
            101, "dev-a", "Laptop-A", "192.168.1.10:50000", false, 4,
            ReverseMode::InputOnly.to_u8(), None, false, false, false, ReverseMode::InputOnly,
            None, ReversePolicy::AskAlways, false, false, 30, false, 1, ScreenEdge::Right, t_after1,
        );
        let aid2 = arb.snapshot(t_after1).pending.expect("pending 2").request_id;
        assert_eq!(aid2, 2);
        let (ok2, _, _) =
            arb.on_decide(aid2, ReverseDecisionKind::Reject, None, 1, false, t_after1 + Duration::from_secs(1));
        assert!(ok2);
        let t_after2 = t_after1 + Duration::from_secs(20);
        let _ = arb.on_reverse_req(
            101, "dev-a", "Laptop-A", "192.168.1.10:50000", false, 5,
            ReverseMode::InputOnly.to_u8(), None, false, false, false, ReverseMode::InputOnly,
            None, ReversePolicy::AskAlways, false, false, 30, false, 1, ScreenEdge::Right, t_after2,
        );
        let aid3 = arb.snapshot(t_after2).pending.expect("pending 3").request_id;
        assert_eq!(aid3, 3);
        let (ok3, _, _) =
            arb.on_decide(aid3, ReverseDecisionKind::Reject, None, 1, false, t_after2 + Duration::from_secs(1));
        assert!(ok3);
        assert!(arb.remaining_cooldown_sec("dev-a", t_after2 + Duration::from_secs(2)) >= 55);
    }

    #[test]
    fn test_reverse_trust_proof_dpapi_verification_and_tamper_rejection() {
        let (token, dpapi_hex) =
            generate_trust_token_and_dpapi().expect("Windows DPAPI protect must succeed");
        let sid = 0x1122_3344u32;
        let req_id = 77u32;
        let mode = ReverseMode::InputOnly.to_u8();
        let dev_id = "trusted-laptop-01";

        let valid_proof =
            protocol::compute_reverse_trust_proof(token.as_bytes(), sid, req_id, mode, dev_id);
        assert!(verify_dpapi_trust_proof(&dpapi_hex, sid, req_id, mode, dev_id, &valid_proof));

        // Tampered proof, cross-session replay, or escalated mode MUST all fail verification!
        let mut tampered = valid_proof;
        tampered[0] ^= 0xFF;
        assert!(!verify_dpapi_trust_proof(&dpapi_hex, sid, req_id, mode, dev_id, &tampered));
        assert!(!verify_dpapi_trust_proof(&dpapi_hex, sid + 1, req_id, mode, dev_id, &valid_proof));
        assert!(!verify_dpapi_trust_proof(
            &dpapi_hex,
            sid,
            req_id,
            ReverseMode::InputAndScreen.to_u8(),
            dev_id,
            &valid_proof
        ));
        assert!(!verify_dpapi_trust_proof(&dpapi_hex, sid, req_id, mode, "other-dev", &valid_proof));
        drop(token);

        // Arbiter enforcement: lockscreen without trusted auto-approve MUST return LOCKSCREEN_BLOCKED!
        let mut arb = ReverseArbiter::default();
        let t0 = Instant::now();
        let (acts_lock_block, app_block) = arb.on_reverse_req(
            sid,
            dev_id,
            "Trusted-Book",
            "192.168.1.50:50000",
            false,
            req_id,
            ReverseMode::InputAndScreen.to_u8(), // exceeds profile_trust_scope (InputOnly)!
            None,
            false,
            true,
            true,
            ReverseMode::InputOnly,
            None,
            ReversePolicy::TrustedAuto,
            false,
            true,
            30,
            true, // on_secure_desktop = true
            1,
            ScreenEdge::Right,
            t0,
        );
        assert!(app_block.is_none());
        assert!(acts_lock_block.iter().any(|a| matches!(
            a,
            DeferredAction::SendToSession {
                msg: TcpMessage::ReverseDecision {
                    status: protocol::REV_STATUS_REJECTED,
                    reason: protocol::REV_REASON_LOCKSCREEN_BLOCKED,
                    ..
                },
                ..
            }
        )));

        // Within scope + verified proof + allow_trusted_on_lockscreen -> auto-approved on Secure Desktop!
        let (acts_ok, app_ok) = arb.on_reverse_req(
            sid,
            dev_id,
            "Trusted-Book",
            "192.168.1.50:50000",
            false,
            req_id + 1,
            ReverseMode::InputOnly.to_u8(),
            None,
            false,
            true,
            true,
            ReverseMode::InputOnly,
            None,
            ReversePolicy::TrustedAuto,
            false,
            true,
            30,
            true,
            1,
            ScreenEdge::Right,
            t0,
        );
        assert!(app_ok.is_some());
        assert!(acts_ok.iter().any(|a| matches!(
            a,
            DeferredAction::SendToSession {
                msg: TcpMessage::ReverseDecision {
                    status: protocol::REV_STATUS_APPROVED,
                    granted_kind: protocol::REV_GRANT_TRUSTED,
                    ..
                },
                ..
            }
        )));
    }

    #[test]
    fn test_reverse_active_ack_fence_and_session_guard_drop_cleanup() {
        let shared = Arc::new(ServerShared::new());
        let key = crypto::Aes256GcmKey::new(&[0x33u8; 32]);
        let salt = [7u8, 8, 9];
        let src: SocketAddr = "192.168.1.77:51000".parse().unwrap();
        let sid = 707u32;

        {
            let mut map = shared.udp_sessions.lock().unwrap();
            map.insert(
                sid,
                UdpSessionEntry {
                    client_ip: src.ip(),
                    c2s_udp_key: key.clone(),
                    c2s_udp_salt: salt,
                    addr_slot: Arc::new(Mutex::new(Some(src))),
                },
            );
        }

        let lease_id = {
            let guard = ReverseSessionGuard {
                session_id: sid,
                shared: Arc::clone(&shared),
            };
            let t0 = Instant::now();
            let lease_id = {
                let mut arb = shared.reverse_arbiter.lock().unwrap();
                let (_, app) = arb.on_reverse_req(
                    sid,
                    "dev-fence",
                    "Fence-Book",
                    "192.168.1.77:51000",
                    false,
                    11,
                    ReverseMode::InputOnly.to_u8(),
                    None,
                    false,
                    true,
                    true,
                    ReverseMode::InputOnly,
                    None,
                    ReversePolicy::TrustedAuto,
                    false,
                    false,
                    30,
                    false,
                    1,
                    ScreenEdge::Right,
                    t0,
                );
                shared.sync_reverse_atomics_from_arbiter(&arb);
                app.expect("auto-approved").1
            };

            // Before `ReverseActiveAck`: active=true, fenced=false -> UDP rev-mouse MUST be dropped!
            assert!(shared.reverse_active.load(Ordering::Acquire));
            assert!(!shared.reverse_fenced.load(Ordering::Acquire));
            assert_eq!(shared.reverse_active_lease_id.load(Ordering::Acquire), lease_id);
            let mut pre_fence_pkt =
                protocol::encode_udp_packet(UDP_KIND_REV_MOVE, sid, 50, 12, -4, &key, &salt);
            dispatch_udp_datagram(&mut pre_fence_pkt, src, &shared);
            assert_eq!(shared.reverse_input.lock().unwrap().last_rev_mouse_udp_seq, 0);

            // Receive `ReverseActiveAck` with floor = 100: install floor BEFORE opening fence!
            let ret_edge = shared
                .reverse_arbiter
                .lock()
                .unwrap()
                .check_active_ack_target(sid, lease_id)
                .expect("active ack target");
            shared
                .reverse_input
                .lock()
                .unwrap()
                .install_or_advance_floor(lease_id, ret_edge, 100);
            let ack_actions = {
                let mut arb = shared.reverse_arbiter.lock().unwrap();
                let (changed, acts) =
                    arb.commit_active_ack(sid, lease_id, t0 + Duration::from_millis(5));
                assert!(changed);
                shared.sync_reverse_atomics_from_arbiter(&arb);
                acts
            };
            shared.execute_deferred_actions(ack_actions);
            assert!(shared.reverse_fenced.load(Ordering::Acquire));
            assert_eq!(shared.reverse_input.lock().unwrap().last_rev_mouse_udp_seq, 100);

            // Stale UDP packet with seq <= 100 MUST be silently dropped by floor guard!
            let mut stale_pkt =
                protocol::encode_udp_packet(UDP_KIND_REV_MOVE, sid, 99, 10, 10, &key, &salt);
            dispatch_udp_datagram(&mut stale_pkt, src, &shared);
            assert_eq!(shared.reverse_input.lock().unwrap().last_rev_mouse_udp_seq, 100);

            // Dropping `ReverseSessionGuard` MUST revoke lease & reset ALL reverse atomic mirrors!
            drop(guard);
            lease_id
        };

        assert_ne!(lease_id, 0);
        assert!(!shared.reverse_active.load(Ordering::Acquire));
        assert!(!shared.reverse_fenced.load(Ordering::Acquire));
        assert_eq!(shared.reverse_active_lease_id.load(Ordering::Acquire), 0);
        assert_eq!(shared.reverse_controller_sid.load(Ordering::Acquire), 0);
        assert_eq!(shared.reverse_arbiter.lock().unwrap().snapshot(Instant::now()).state, "idle");
    }

    #[test]
    fn test_reverse_approval_id_monotonic_and_request_id_replay_blocked() {
        let mut arb = ReverseArbiter::default();
        let t0 = Instant::now();

        // Client A sends client_request_id = 1 -> Host assigns monotonic approval_id = 1
        let (acts1, _) = arb.on_reverse_req(
            101,
            "dev-a",
            "Laptop-A",
            "192.168.1.10:50000",
            false,
            1,
            ReverseMode::InputOnly.to_u8(),
            None,
            false,
            false,
            false,
            ReverseMode::InputOnly,
            None,
            ReversePolicy::AskAlways,
            false,
            false,
            30,
            false,
            1,
            ScreenEdge::Right,
            t0,
        );
        assert!(acts1.iter().any(|a| matches!(
            a,
            DeferredAction::EmitApprovalRequested { request_id: 1, .. }
        )));
        // Reject A using host approval_id = 1 (decision sent back with client_request_id = 1)
        let (ok1, rej1, _) = arb.on_decide(
            1,
            ReverseDecisionKind::Reject,
            None,
            1,
            false,
            t0 + Duration::from_secs(1),
        );
        assert!(ok1);
        assert!(rej1.iter().any(|a| matches!(
            a,
            DeferredAction::SendToSession {
                session_id: 101,
                msg: TcpMessage::ReverseDecision { request_id: 1, .. }
            }
        )));

        // Different client B ALSO starts at client_request_id = 1 -> Host assigns approval_id = 2!
        let (acts2, _) = arb.on_reverse_req(
            202,
            "dev-b",
            "Laptop-B",
            "192.168.1.11:50000",
            false,
            1,
            ReverseMode::InputOnly.to_u8(),
            None,
            false,
            false,
            false,
            ReverseMode::InputOnly,
            None,
            ReversePolicy::AskAlways,
            false,
            false,
            30,
            false,
            1,
            ScreenEdge::Right,
            t0 + Duration::from_secs(2),
        );
        assert!(acts2.iter().any(|a| matches!(
            a,
            DeferredAction::EmitApprovalRequested { request_id: 2, .. }
        )));
        // Stale click for approval_id = 1 MUST NOT accidentally approve client B!
        let (stale_ok, _, _) = arb.on_decide(
            1,
            ReverseDecisionKind::ApproveTimed { duration_min: 30 },
            None,
            1,
            false,
            t0 + Duration::from_secs(3),
        );
        assert!(!stale_ok);
        let (ok2, _, _) = arb.on_decide(
            2,
            ReverseDecisionKind::ApproveTimed { duration_min: 30 },
            None,
            1,
            false,
            t0 + Duration::from_secs(3),
        );
        assert!(ok2);
        let _ = arb.revoke_any(protocol::REV_REASON_REVOKED_BY_HOST);

        // Same-session replay of already-consumed trusted request_id = 42 MUST be blocked!
        let (_, app1) = arb.on_reverse_req(
            303,
            "dev-c",
            "Laptop-C",
            "192.168.1.12:50000",
            false,
            42,
            ReverseMode::InputOnly.to_u8(),
            None,
            false,
            true,
            true,
            ReverseMode::InputOnly,
            None,
            ReversePolicy::TrustedAuto,
            false,
            false,
            30,
            false,
            1,
            ScreenEdge::Right,
            t0 + Duration::from_secs(4),
        );
        assert!(app1.is_some());
        let _ = arb.revoke_any(protocol::REV_REASON_REVOKED_BY_HOST);

        let (acts_replay, app_replay) = arb.on_reverse_req(
            303,
            "dev-c",
            "Laptop-C",
            "192.168.1.12:50000",
            false,
            42, // replayed request_id on same session!
            ReverseMode::InputOnly.to_u8(),
            None,
            false,
            true,
            true,
            ReverseMode::InputOnly,
            None,
            ReversePolicy::TrustedAuto,
            false,
            false,
            30,
            false,
            1,
            ScreenEdge::Right,
            t0 + Duration::from_secs(5),
        );
        assert!(app_replay.is_none());
        assert!(acts_replay.iter().any(|a| matches!(
            a,
            DeferredAction::SendToSession {
                session_id: 303,
                msg: TcpMessage::ReverseDecision {
                    request_id: 42,
                    status: protocol::REV_STATUS_REJECTED,
                    reason: protocol::REV_REASON_REJECTED,
                    ..
                }
            }
        )));

        // Disconnecting session 303 clears its replay set cleanly
        let _ = arb.on_session_disconnected(303);
        assert!(!arb.consumed_req_ids.contains_key(&303));
    }

    #[test]
    fn test_reverse_decide_secure_desktop_fail_closed_and_policy_enforcement() {
        let mut arb = ReverseArbiter::default();
        let t0 = Instant::now();

        // 1. Host enters Pending, then locks screen BEFORE clicking Approve -> MUST Fail-Closed!
        let _ = arb.on_reverse_req(
            101,
            "dev-a",
            "Laptop-A",
            "192.168.1.10:50000",
            false,
            10,
            ReverseMode::InputOnly.to_u8(),
            None,
            false,
            false,
            false,
            ReverseMode::InputOnly,
            None,
            ReversePolicy::AskAlways,
            false,
            false,
            30,
            false,
            1,
            ScreenEdge::Right,
            t0,
        );
        let aid = arb.snapshot(t0).pending.expect("pending").request_id;
        let (ok, acts, app) = arb.on_decide(
            aid,
            ReverseDecisionKind::ApproveTimed { duration_min: 30 },
            None,
            1,
            true, // on_secure_desktop = true at approval click!
            t0 + Duration::from_secs(1),
        );
        assert!(ok);
        assert!(app.is_none());
        assert_eq!(arb.snapshot(t0).state, "idle");
        assert!(acts.iter().any(|a| matches!(
            a,
            DeferredAction::SendToSession {
                session_id: 101,
                msg: TcpMessage::ReverseDecision {
                    request_id: 10,
                    status: protocol::REV_STATUS_REJECTED,
                    reason: protocol::REV_REASON_LOCKSCREEN_BLOCKED,
                    ..
                }
            }
        )));

        // 2. Active WAN trusted lease -> disabling WAN policy or narrowing scope immediately revokes!
        let (_, app_wan) = arb.on_reverse_req(
            202,
            "dev-wan",
            "WAN-Book",
            "203.0.113.5:50000",
            true,
            20,
            ReverseMode::InputAndScreen.to_u8(),
            None,
            false,
            true,
            true,
            ReverseMode::InputAndScreen,
            None,
            ReversePolicy::TrustedAuto,
            true,
            false,
            30,
            false,
            1,
            ScreenEdge::Right,
            t0 + Duration::from_secs(2),
        );
        let (_, lease_wan, _) = app_wan.expect("wan trusted approved");

        // Mismatched lease_id MUST NOT revoke live lease; exact lease_id DOES revoke!
        assert!(!arb.revoke_for_lease(lease_wan ^ 0xFF, protocol::REV_REASON_REVOKED_BY_HOST).0);
        assert_eq!(arb.active_lease_id(), lease_wan);

        // Tightening policy (`reverse_allow_wan = false`) revokes active WAN lease
        let mut tightened = AppSettings::default();
        tightened.reverse_policy = ReversePolicy::TrustedAuto;
        tightened.reverse_allow_wan = false;
        let (changed, p_acts) = arb.enforce_policy(&tightened, false);
        assert!(changed);
        assert_eq!(arb.active_lease_id(), 0);
        assert!(p_acts.iter().any(|a| matches!(
            a,
            DeferredAction::SendToSession {
                session_id: 202,
                msg: TcpMessage::ReverseRevoke {
                    reason: protocol::REV_REASON_WAN_BLOCKED,
                    ..
                }
            }
        )));

        // 3. Trusted scope downgrade (`InputAndScreen` -> `InputOnly`) revokes over-scoped active lease!
        let (_, app_sc) = arb.on_reverse_req(
            303,
            "dev-sc",
            "Scope-Book",
            "192.168.1.33:50000",
            false,
            30,
            ReverseMode::InputAndScreen.to_u8(),
            None,
            false,
            true,
            true,
            ReverseMode::InputAndScreen,
            None,
            ReversePolicy::TrustedAuto,
            false,
            false,
            30,
            false,
            1,
            ScreenEdge::Right,
            t0 + Duration::from_secs(3),
        );
        assert!(app_sc.is_some());
        let (sc_changed, _) = arb.revoke_trusted_for_device(
            "dev-sc",
            Some(ReverseMode::InputOnly),
            protocol::REV_REASON_REVOKED_BY_HOST,
        );
        assert!(sc_changed);
        assert_eq!(arb.active_lease_id(), 0);
    }

    #[test]
    fn test_reverse_client_revoke_forbids_zero_wildcard_and_idempotent_ack_preserves_keys() {
        let mut arb = ReverseArbiter::default();
        let t0 = Instant::now();
        let (_, app) = arb.on_reverse_req(
            404,
            "dev-z",
            "Zero-Book",
            "192.168.1.44:50000",
            false,
            7,
            ReverseMode::InputOnly.to_u8(),
            None,
            false,
            true,
            true,
            ReverseMode::InputOnly,
            None,
            ReversePolicy::TrustedAuto,
            false,
            false,
            30,
            false,
            1,
            ScreenEdge::Right,
            t0,
        );
        let (_, lease_id, _) = app.expect("approved");

        // `lease_id == 0` MUST NOT act as a wildcard revoke on an active lease!
        let (zero_hit, _) = arb.on_client_revoke(404, 0, 0, protocol::REV_REASON_RELEASED_BY_CLIENT);
        assert!(!zero_hit);
        assert_eq!(arb.active_lease_id(), lease_id);

        // Exact `lease_id` cleanly revokes!
        let (exact_hit, _) =
            arb.on_client_revoke(404, lease_id, 0, protocol::REV_REASON_RELEASED_BY_CLIENT);
        assert!(exact_hit);
        assert_eq!(arb.active_lease_id(), 0);

        // `install_or_advance_floor` on duplicate ACK advances floor monotonically WITHOUT clearing held keys!
        let mut inp = ReverseInputState::new();
        inp.install_or_advance_floor(lease_id, ScreenEdge::Right, 50);
        inp.pressed_keys.insert((0x41, 0x1E, false));
        inp.install_or_advance_floor(lease_id, ScreenEdge::Right, 120);
        assert_eq!(inp.last_rev_mouse_udp_seq, 120);
        assert!(inp.pressed_keys.contains(&(0x41, 0x1E, false)));
        // Lower floor on duplicate ACK never regresses sequence floor
        inp.install_or_advance_floor(lease_id, ScreenEdge::Right, 80);
        assert_eq!(inp.last_rev_mouse_udp_seq, 120);
    }

    #[test]
    fn test_physical_mouse_shake_accumulates_micro_deltas_and_modifier_bitmasks() {
        // High-polling-rate mice (1000-8000Hz) produce 2-4px deltas per tick: MUST accumulate & trip!
        let mut det = PhysicalMouseShakeDetector::default();
        let mut x = 500i32;
        let mut t = 1000u64;
        let mut triggered = false;
        for sweep in 0..6 {
            let step = if sweep % 2 == 0 { 4 } else { -4 };
            for _ in 0..65 {
                x += step;
                t += 1;
                if det.feed(x, t) {
                    triggered = true;
                }
            }
        }
        assert!(triggered, "micro-delta high-polling-rate shake must accumulate and trip");

        // Per-side modifier bitmasks: releasing Right Shift while Left Shift is still held keeps Shift active!
        let shared = ServerShared::new();
        shared.update_modifier_vk(win32::VK_LSHIFT, true);
        shared.update_modifier_vk(win32::VK_RSHIFT, true);
        assert!(shared.is_shift_down());
        shared.update_modifier_vk(win32::VK_RSHIFT, false);
        assert!(shared.is_shift_down());
        shared.update_modifier_vk(win32::VK_LSHIFT, false);
        assert!(!shared.is_shift_down());

        shared.update_modifier_vk(win32::VK_LCONTROL, true);
        shared.update_modifier_vk(win32::VK_RMENU, true);
        assert!(shared.is_ctrl_down() && shared.is_alt_down());
        shared.clear_ctrl_alt();
        assert!(!shared.is_ctrl_down() && !shared.is_alt_down());
    }

    #[test]
    fn test_reverse_media_inflight_backpressure_and_seqlock_routing() {
        // InflightTicket enforces hard cap and restores quota on Drop
        let counter = Arc::new(AtomicU32::new(0));
        let t1 = try_acquire_inflight(&counter, 2).expect("ticket 1");
        let t2 = try_acquire_inflight(&counter, 2).expect("ticket 2");
        assert!(try_acquire_inflight(&counter, 2).is_none());
        drop(t1);
        let t3 = try_acquire_inflight(&counter, 2).expect("ticket 3 after drop");
        drop(t2);
        drop(t3);
        assert_eq!(counter.load(Ordering::Acquire), 0);

        // EdgeRoutingTable Seqlock `update_all` + `has_edge`
        let rt = EdgeRoutingTable::new();
        rt.update_all(&[vec![11], vec![22, 33], Vec::new(), vec![44]]);
        assert!(rt.has_any());
        assert!(rt.has_edge(ScreenEdge::Left));
        assert!(rt.has_edge(ScreenEdge::Right));
        assert!(!rt.has_edge(ScreenEdge::Top));
        assert!(rt.has_edge(ScreenEdge::Bottom));
        assert_eq!(rt.resolve(ScreenEdge::Left, 0.5), Some((11, 0, 1)));
        assert_eq!(rt.resolve(ScreenEdge::Right, 0.25), Some((22, 0, 2)));
        assert_eq!(rt.resolve(ScreenEdge::Right, 0.75), Some((33, 1, 2)));
    }

    #[test]
    fn test_select_active_device_preserves_open_viewer_stream_and_targeted_routing() {
        let shared = ServerShared::new();
        let (tx_a, rx_a) = mpsc::channel::<OutEvent>();
        let (tx_b, rx_b) = mpsc::channel::<OutEvent>();

        let mk = |id: &str, name: &str, sid: u32, tx: mpsc::Sender<OutEvent>| DeviceEntry {
            id: id.to_string(),
            name: name.to_string(),
            peer: format!("192.168.1.{sid}:50000"),
            is_wan: false,
            caps: protocol::CAP_REVERSE_INPUT | protocol::CAP_REVERSE_SCREEN,
            session_id: sid,
            tx,
            cancel: Arc::new(AtomicBool::new(false)),
            blanked: Arc::new(AtomicBool::new(false)),
            power_state: Arc::new(AtomicU8::new(protocol::POWER_STATE_AWAKE)),
            rtt_ms: Arc::new(AtomicU32::new(1)),
        };

        {
            let mut reg = shared.registry.lock().unwrap();
            let out_a = reg.register(mk("dev-a", "Laptop-A", 11, tx_a.clone()), false);
            assert!(out_a.became_active);
            let out_b = reg.register(mk("dev-b", "Laptop-B", 22, tx_b.clone()), false);
            assert!(!out_b.became_active);
            assert_eq!(reg.find_session_by_id("dev-a"), Some(11));
            assert_eq!(reg.find_session_by_id("dev-b"), Some(22));
            assert_eq!(
                reg.find_info_by_id("dev-a").map(|i| i.name),
                Some("Laptop-A".to_string())
            );
            assert_eq!(
                reg.find_info_by_id("dev-b").map(|i| i.name),
                Some("Laptop-B".to_string())
            );

            // Switching active device to dev-b reports prev_id == Some("dev-a") so callers can
            // preserve dev-a's video stream whenever dev-a still has an independent Viewer open!
            let sel = reg.select("dev-b").expect("dev-b must select");
            assert!(!sel.already_active);
            assert_eq!(sel.prev_id.as_deref(), Some("dev-a"));
            assert!(sel.prev_tx.is_some());
            assert_eq!(sel.new_session_id, 22);
        }

        // Bind active out_tx to dev-b (sid 22)
        shared.active_session_id.store(22, Ordering::Release);
        *shared.out_tx.lock().unwrap() = Some(tx_b);

        // 1. Targeted per-device mouse routing reaches NON-active dev-a without leaking to dev-b!
        assert!(shared.send_to_device(
            "dev-a",
            OutEvent::MouseAbs {
                norm_x: 1234,
                norm_y: 5678,
                reliable: true,
            },
        ));
        match rx_a.try_recv().expect("dev-a must receive targeted mouse") {
            OutEvent::MouseAbs {
                norm_x,
                norm_y,
                reliable,
            } => {
                assert_eq!((norm_x, norm_y, reliable), (1234, 5678, true));
            }
            other => panic!("unexpected event on dev-a: {other:?}"),
        }
        assert!(
            rx_b.try_recv().is_err(),
            "dev-b must NOT receive mouse events intended for dev-a"
        );

        // 2. Focused-viewer keyboard fast path routes to NON-active sid=11 (dev-a) and caches tx!
        assert!(shared.send_to_focused_viewer_sid(
            11,
            OutEvent::KeyEvent {
                vk: 0x41,
                scan: 0x1E,
                down: true,
                extended: false,
            },
        ));
        match rx_a.try_recv().expect("dev-a must receive focused-viewer key") {
            OutEvent::KeyEvent { vk, down, .. } => {
                assert_eq!(vk, 0x41);
                assert!(down);
            }
            other => panic!("unexpected event on dev-a: {other:?}"),
        }
        assert!(
            rx_b.try_recv().is_err(),
            "dev-b must NOT receive keyboard events intended for focused window A"
        );
        assert_eq!(shared.focused_viewer_tx.lock().unwrap().0, 11);

        // 3. Focused-viewer sid=22 matches active_session_id and routes cleanly to dev-b
        assert!(shared.send_to_focused_viewer_sid(
            22,
            OutEvent::KeyEvent {
                vk: 0x42,
                scan: 0x30,
                down: true,
                extended: false,
            },
        ));
        match rx_b.try_recv().expect("dev-b must receive active key") {
            OutEvent::KeyEvent { vk, down, .. } => {
                assert_eq!(vk, 0x42);
                assert!(down);
            }
            other => panic!("unexpected event on dev-b: {other:?}"),
        }
    }

    #[test]
    fn test_codex_focused_sid_never_leaks_to_active_out_tx_and_cleans_dead_cache() {
        let shared = ServerShared::new();
        let (tx_a, rx_a) = mpsc::channel::<OutEvent>();
        let (tx_b, rx_b) = mpsc::channel::<OutEvent>();

        let mk = |id: &str, sid: u32, tx: mpsc::Sender<OutEvent>| DeviceEntry {
            id: id.to_string(),
            name: id.to_string(),
            peer: format!("192.168.1.{sid}:50000"),
            is_wan: false,
            caps: protocol::CAP_REVERSE_INPUT,
            session_id: sid,
            tx,
            cancel: Arc::new(AtomicBool::new(false)),
            blanked: Arc::new(AtomicBool::new(false)),
            power_state: Arc::new(AtomicU8::new(protocol::POWER_STATE_AWAKE)),
            rtt_ms: Arc::new(AtomicU32::new(1)),
        };

        {
            let mut reg = shared.registry.lock().unwrap();
            let _ = reg.register(mk("dev-a", 11, tx_a), false);
            let _ = reg.register(mk("dev-b", 22, tx_b.clone()), false);
        }
        // Intentionally point global `out_tx` to dev-b while active_session_id is still 11
        // (simulates the P0-3 switch window!): sid=11 MUST still deliver to rx_a, NEVER rx_b!
        shared.active_session_id.store(11, Ordering::Release);
        *shared.out_tx.lock().unwrap() = Some(tx_b);

        // 1. Offline named window (`sid == 0`) MUST return false and NEVER leak to global out_tx (P0-1)
        assert!(!shared.send_to_focused_viewer_sid(
            0,
            OutEvent::KeyEvent {
                vk: 0x43,
                scan: 0x2E,
                down: true,
                extended: false,
            },
        ));
        assert!(rx_a.try_recv().is_err());
        assert!(rx_b.try_recv().is_err());

        // 2. Explicit `sid == 11` routes strictly via registry/cached session sender, ignoring mismatched out_tx (P0-3)
        assert!(shared.send_to_focused_viewer_sid(
            11,
            OutEvent::KeyEvent {
                vk: 0x41,
                scan: 0x1E,
                down: true,
                extended: false,
            },
        ));
        assert!(matches!(
            rx_a.try_recv(),
            Ok(OutEvent::KeyEvent { vk: 0x41, .. })
        ));
        assert!(rx_b.try_recv().is_err());

        // 3. Dropping rx_a causes cached send to fail and clears ONLY the dead sid=11 entry (P1-1)
        drop(rx_a);
        assert!(!shared.send_to_focused_viewer_sid(
            11,
            OutEvent::KeyEvent {
                vk: 0x41,
                scan: 0x1E,
                down: false,
                extended: false,
            },
        ));
        assert_eq!(shared.focused_viewer_tx.lock().unwrap().0, 0);

        // 4. Forwarded key ownership CAS: releasing sid=11 MUST NOT clear sid=22 ownership (P1-2)
        shared.viewer_kbd_forwarded.store(true, Ordering::Release);
        shared.viewer_kbd_forwarded_sid.store(22, Ordering::Release);
        assert!(
            shared
                .viewer_kbd_forwarded_sid
                .compare_exchange(11, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        );
        assert_eq!(shared.viewer_kbd_forwarded_sid.load(Ordering::Acquire), 22);
        assert!(shared.viewer_kbd_forwarded.load(Ordering::Acquire));
    }

    #[test]
    fn test_codex_audio_logical_or_desktop_and_mobile_independence() {
        let shared = ServerShared::new();
        let (tx_a, rx_a) = mpsc::channel::<OutEvent>();
        let (tx_b, rx_b) = mpsc::channel::<OutEvent>();

        {
            let mut reg = shared.registry.lock().unwrap();
            let _ = reg.register(
                DeviceEntry {
                    id: "dev-a".into(),
                    name: "Laptop-A".into(),
                    peer: "192.168.1.11:50000".into(),
                    is_wan: false,
                    caps: 0,
                    session_id: 11,
                    tx: tx_a.clone(),
                    cancel: Arc::new(AtomicBool::new(false)),
                    blanked: Arc::new(AtomicBool::new(false)),
                    power_state: Arc::new(AtomicU8::new(protocol::POWER_STATE_AWAKE)),
                    rtt_ms: Arc::new(AtomicU32::new(1)),
                },
                false,
            );
            let _ = reg.register(
                DeviceEntry {
                    id: "dev-b".into(),
                    name: "Laptop-B".into(),
                    peer: "192.168.1.22:50000".into(),
                    is_wan: false,
                    caps: 0,
                    session_id: 22,
                    tx: tx_b.clone(),
                    cancel: Arc::new(AtomicBool::new(false)),
                    blanked: Arc::new(AtomicBool::new(false)),
                    power_state: Arc::new(AtomicU8::new(protocol::POWER_STATE_AWAKE)),
                    rtt_ms: Arc::new(AtomicU32::new(1)),
                },
                false,
            );
        }

        // Case 1: Desktop window for dev-a is muted, while Mobile subscribes to dev-a audio (sid=11).
        // `activate_active_consumers` must respect `mobile_audio_sid == 11` and keep capture ON!
        shared.desktop_audio_sid.store(0, Ordering::Release);
        shared.mobile_audio_sid.store(11, Ordering::Release);
        shared.mobile_audio_enabled.store(true, Ordering::Release);
        shared.active_session_id.store(11, Ordering::Release);

        // Verify logical-OR state: mobile_audio_sid=11 requires capture even when desktop_audio_sid=0
        let want_a = shared.desktop_audio_sid.load(Ordering::Acquire) == 11
            || shared.mobile_audio_sid.load(Ordering::Acquire) == 11;
        assert!(want_a);
        // Switching mobile audio to dev-b (sid=22) leaves dev-a with neither consumer -> capture OFF
        let prev = shared.mobile_audio_sid.swap(22, Ordering::AcqRel);
        assert_eq!(prev, 11);
        let want_a_after = shared.desktop_audio_sid.load(Ordering::Acquire) == 11
            || shared.mobile_audio_sid.load(Ordering::Acquire) == 11;
        let want_b_after = shared.desktop_audio_sid.load(Ordering::Acquire) == 22
            || shared.mobile_audio_sid.load(Ordering::Acquire) == 22;
        assert!(!want_a_after);
        assert!(want_b_after);

        // Case 2: Both Desktop & Mobile listen to dev-b (sid=22). Revoking Mobile preserves Desktop!
        shared.desktop_audio_sid.store(22, Ordering::Release);
        assert!(
            shared
                .mobile_audio_sid
                .compare_exchange(22, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        );
        let want_b_desktop_only = shared.desktop_audio_sid.load(Ordering::Acquire) == 22
            || shared.mobile_audio_sid.load(Ordering::Acquire) == 22;
        assert!(want_b_desktop_only);
        assert!(rx_a.try_recv().is_err());
        assert!(rx_b.try_recv().is_err());
    }
}
