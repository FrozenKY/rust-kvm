//! Persistent INI configuration stored right next to rust-kvm.exe (`rust-kvm.ini`).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};

use crate::i18n::Lang;
use crate::protocol::{
    SCREEN_QUALITY_1K, SCREEN_QUALITY_2K, SCREEN_QUALITY_ORIGINAL, SCREEN_QUALITY_WAN_720P,
    SCREEN_QUALITY_WAN_1080P, SCREEN_QUALITY_WAN_1440P, ScreenEdge,
};
use crate::wol;

#[allow(dead_code)]
pub const MAX_DEVICE_PROFILES: usize = 32;
#[allow(dead_code)]
pub const MAX_EDGE_ORDER: u8 = 3;
#[allow(dead_code)]
pub const DEFAULT_REVERSE_REQ_TIMEOUT_S: u16 = 30;
#[allow(dead_code)]
pub const MIN_REVERSE_REQ_TIMEOUT_S: u16 = 10;
#[allow(dead_code)]
pub const MAX_REVERSE_REQ_TIMEOUT_S: u16 = 120;
#[allow(dead_code)]
const MAX_HOST_TRUST_TOKENS: usize = 16;
const MAX_PROFILE_MACS: usize = 8;
const MAX_DPAPI_HEX_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppMode {
    Server,
    Client,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteQuality {
    Original,
    Qhd2k,
    Fhd1k,
}

impl RemoteQuality {
    pub fn to_wire(self) -> u8 {
        match self {
            Self::Original => SCREEN_QUALITY_ORIGINAL,
            Self::Qhd2k => SCREEN_QUALITY_2K,
            Self::Fhd1k => SCREEN_QUALITY_1K,
        }
    }

    pub fn from_wire(v: u8) -> Self {
        match v {
            SCREEN_QUALITY_2K => Self::Qhd2k,
            SCREEN_QUALITY_1K => Self::Fhd1k,
            _ => Self::Original,
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "2k" | "1440p" | "qhd" | "1" => Self::Qhd2k,
            "1k" | "1080p" | "fhd" | "2" => Self::Fhd1k,
            _ => Self::Original,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Original => "original",
            Self::Qhd2k => "2k",
            Self::Fhd1k => "1k",
        }
    }

    pub fn combo_index(self) -> usize {
        match self {
            Self::Original => 0,
            Self::Qhd2k => 1,
            Self::Fhd1k => 2,
        }
    }

    pub fn from_combo_index(idx: usize) -> Self {
        match idx {
            1 => Self::Qhd2k,
            2 => Self::Fhd1k,
            _ => Self::Original,
        }
    }

    /// Compute aspect-preserving even output dimensions `(enc_w, enc_h)` for a source resolution.
    pub fn target_size(src_w: u32, src_h: u32, quality_wire: u8) -> (u32, u32) {
        let (max_w, max_h) = match quality_wire {
            SCREEN_QUALITY_ORIGINAL => return ((src_w & !1).max(64), (src_h & !1).max(64)),
            SCREEN_QUALITY_2K | SCREEN_QUALITY_WAN_1440P => (2560u32, 1440u32),
            SCREEN_QUALITY_1K | SCREEN_QUALITY_WAN_1080P => (1920u32, 1080u32),
            SCREEN_QUALITY_WAN_720P => (1280u32, 720u32),
            _ => return ((src_w & !1).max(64), (src_h & !1).max(64)),
        };
        if src_w <= max_w && src_h <= max_h {
            return ((src_w & !1).max(64), (src_h & !1).max(64));
        }
        let scale = (max_w as f64 / src_w.max(1) as f64).min(max_h as f64 / src_h.max(1) as f64);
        let tw = (((src_w as f64 * scale).round() as u32) & !1).max(64);
        let th = (((src_h as f64 * scale).round() as u32) & !1).max(64);
        (tw, th)
    }

    /// Human-readable label for any wire quality value (including WAN mobile tiers).
    pub fn wire_label(quality_wire: u8) -> &'static str {
        match quality_wire {
            SCREEN_QUALITY_2K => "2k",
            SCREEN_QUALITY_1K => "1k",
            SCREEN_QUALITY_WAN_1440P => "wan-1440p",
            SCREEN_QUALITY_WAN_1080P => "wan-1080p",
            SCREEN_QUALITY_WAN_720P => "wan-720p",
            _ => "original",
        }
    }

    /// True if `quality_wire` is a WAN / Mobile low-bitrate preset (skips heavy LAN 4:4:4 static patches).
    pub fn is_wan(quality_wire: u8) -> bool {
        matches!(
            quality_wire,
            SCREEN_QUALITY_WAN_1080P | SCREEN_QUALITY_WAN_720P | SCREEN_QUALITY_WAN_1440P
        )
    }

    /// Target hardware H.264 CBR bitrate in bits/sec for `(enc_w, quality_wire)`.
    /// Preserves exact LAN bitrates (`36 / 24 / 16 Mbps`) while keeping WAN mobile streams lean.
    pub fn bitrate_bps(enc_w: u32, quality_wire: u8) -> u32 {
        match quality_wire {
            SCREEN_QUALITY_WAN_720P => 3_000_000,   // 3 Mbps CBR: smooth on 4G/5G & hotel Wi-Fi
            SCREEN_QUALITY_WAN_1080P => 6_000_000,  // 6 Mbps CBR: crisp 1080p60 on cellular/WAN
            SCREEN_QUALITY_WAN_1440P => 10_000_000, // 10 Mbps CBR: high-clarity 1440p on fast 5G/Wi-Fi
            _ => {
                if enc_w >= 3200 {
                    36_000_000
                } else if enc_w >= 2400 {
                    24_000_000
                } else {
                    16_000_000
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VoiceAsrMode {
    /// Default: use Android system SpeechRecognizer / IME voice (0 MB on PC).
    Phone = 0,
    /// Optional on-demand PC offline SenseVoice INT8 ONNX model (~244 MB).
    Pc = 1,
    /// Disable hold-to-talk voice button in Mobile client.
    Off = 2,
}

impl VoiceAsrMode {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "pc" | "desktop" | "local" | "offline" | "sensevoice" | "1" => Self::Pc,
            "off" | "none" | "disabled" | "2" => Self::Off,
            _ => Self::Phone,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Phone => "phone",
            Self::Pc => "pc",
            Self::Off => "off",
        }
    }

    pub fn combo_index(self) -> usize {
        match self {
            Self::Phone => 0,
            Self::Pc => 1,
            Self::Off => 2,
        }
    }

    pub fn from_combo_index(idx: usize) -> Self {
        match idx {
            1 => Self::Pc,
            2 => Self::Off,
            _ => Self::Phone,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Pc,
            2 => Self::Off,
            _ => Self::Phone,
        }
    }
}

static CURRENT_VOICE_ASR_MODE: AtomicU8 = AtomicU8::new(VoiceAsrMode::Phone as u8);

pub fn current_voice_asr_mode() -> VoiceAsrMode {
    VoiceAsrMode::from_u8(CURRENT_VOICE_ASR_MODE.load(Ordering::Acquire))
}

pub fn set_current_voice_asr_mode(mode: VoiceAsrMode) {
    CURRENT_VOICE_ASR_MODE.store(mode as u8, Ordering::Release);
}

/// Host-side policy governing incoming Laptop reverse-control requests.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReversePolicy {
    Disabled = 0,
    AskAlways = 1,
    TrustedAuto = 2,
}

#[allow(dead_code)]
impl ReversePolicy {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "disabled" | "off" | "none" | "0" => Self::Disabled,
            "trusted_auto" | "trusted" | "auto" | "2" => Self::TrustedAuto,
            _ => Self::AskAlways,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::AskAlways => "ask_always",
            Self::TrustedAuto => "trusted_auto",
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Disabled,
            2 => Self::TrustedAuto,
            _ => Self::AskAlways,
        }
    }

    pub fn to_u8(self) -> u8 {
        self as u8
    }
}

/// Requested or granted reverse-control permission scope.
/// Ordered strictly by privilege (`InputOnly < InputAndScreen`) so `req <= max_scope` enforces least privilege.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ReverseMode {
    InputOnly = 1,
    InputAndScreen = 2,
}

#[allow(dead_code)]
impl ReverseMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "input_only" | "input" | "1" => Some(Self::InputOnly),
            "input_and_screen" | "screen" | "full" | "2" => Some(Self::InputAndScreen),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::InputOnly => "input_only",
            Self::InputAndScreen => "input_and_screen",
        }
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::InputOnly),
            2 => Some(Self::InputAndScreen),
            _ => None,
        }
    }

    pub fn to_u8(self) -> u8 {
        self as u8
    }
}

/// Strip pipe delimiters, newlines, NULs, and control characters, then truncate on a UTF-8 char boundary.
pub fn sanitize_profile_field(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch == '|' || ch == '\r' || ch == '\n' || ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out.trim().to_string()
}

fn sanitize_hex_field(raw: &str, max_bytes: usize) -> String {
    raw.trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(max_bytes)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn format_mac_colon_lower(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn dedup_macs(macs: &[ [u8; 6] ]) -> Vec<[u8; 6]> {
    let mut out = Vec::new();
    for &m in macs {
        if m != [0u8; 6] && !out.contains(&m) {
            out.push(m);
            if out.len() >= MAX_PROFILE_MACS {
                break;
            }
        }
    }
    out
}

/// Persistent per-laptop topology, WoL, quality, audio, and reverse-trust profile saved in `rust-kvm.ini`.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProfile {
    pub id: String,
    pub alias: String,
    pub last_name: String,
    pub edge: Option<ScreenEdge>,
    pub edge_order: u8,
    pub hotkey_slot: u8,
    pub quality: Option<RemoteQuality>,
    pub audio: Option<bool>,
    pub trusted_reverse: bool,
    pub trusted_reverse_scope: ReverseMode,
    pub wake_ip: String,
    pub wake_macs: Vec<[u8; 6]>,
    pub last_seen_unix: u64,
    /// Machine-bound DPAPI ciphertext hex of the 32-byte per-device `trust_token` (never exposed to JS).
    pub trust_token_dpapi: String,
}

#[allow(dead_code)]
impl DeviceProfile {
    pub fn new(id: impl Into<String>, last_name: impl Into<String>, now_unix: u64) -> Self {
        Self {
            id: sanitize_profile_field(&id.into(), 64),
            alias: String::new(),
            last_name: sanitize_profile_field(&last_name.into(), 96),
            edge: None,
            edge_order: 0,
            hotkey_slot: 0,
            quality: None,
            audio: None,
            trusted_reverse: false,
            trusted_reverse_scope: ReverseMode::InputOnly,
            wake_ip: String::new(),
            wake_macs: Vec::new(),
            last_seen_unix: now_unix,
            trust_token_dpapi: String::new(),
        }
    }

    pub fn display_name(&self) -> &str {
        if !self.alias.trim().is_empty() {
            self.alias.trim()
        } else if !self.last_name.trim().is_empty() {
            self.last_name.trim()
        } else {
            self.id.as_str()
        }
    }

    pub fn has_valid_trust_credential(&self) -> bool {
        self.trusted_reverse && !self.trust_token_dpapi.trim().is_empty()
    }

    pub fn revoke_trust(&mut self) {
        self.trusted_reverse = false;
        self.trusted_reverse_scope = ReverseMode::InputOnly;
        self.trust_token_dpapi.clear();
    }

    /// Serialize to a single `device_profile=` INI value (12 pipe-separated fields).
    pub fn to_ini_value(&self) -> String {
        let id = sanitize_profile_field(&self.id, 64);
        let alias = sanitize_profile_field(&self.alias, 96);
        let last_name = sanitize_profile_field(&self.last_name, 96);
        let edge_spec = match self.edge {
            Some(e) => format!("{}:{}", e.as_str(), self.edge_order.min(MAX_EDGE_ORDER)),
            None => "none".to_string(),
        };
        let slot = if self.hotkey_slot <= 9 {
            self.hotkey_slot
        } else {
            0
        };
        let quality = match self.quality {
            Some(q) => q.as_str(),
            None => "inherit",
        };
        let audio = match self.audio {
            Some(true) => "1",
            Some(false) => "0",
            None => "inherit",
        };
        let trust_scope: u8 = if self.trusted_reverse {
            self.trusted_reverse_scope.to_u8()
        } else {
            0
        };
        let wake_ip = sanitize_profile_field(&self.wake_ip, 64);
        let macs = dedup_macs(&self.wake_macs)
            .into_iter()
            .map(format_mac_colon_lower)
            .collect::<Vec<_>>()
            .join(";");
        let dpapi = if self.trusted_reverse {
            sanitize_hex_field(&self.trust_token_dpapi, MAX_DPAPI_HEX_BYTES)
        } else {
            String::new()
        };
        format!(
            "{id}|{alias}|{last_name}|{edge_spec}|{slot}|{quality}|{audio}|{trust_scope}|{wake_ip}|{macs}|{}|{dpapi}",
            self.last_seen_unix
        )
    }

    /// Parse a single `device_profile=` INI value. Tolerates 11-field (no dpapi tail) or 12-field forms.
    pub fn parse_ini_value(raw: &str) -> Option<Self> {
        let parts: Vec<&str> = raw.split('|').collect();
        if parts.len() < 11 {
            return None;
        }
        let id = sanitize_profile_field(parts[0], 64);
        if id.is_empty() {
            return None;
        }
        let alias = sanitize_profile_field(parts[1], 96);
        let last_name = sanitize_profile_field(parts[2], 96);

        let edge_raw = parts[3].trim();
        let (edge, edge_order) = if edge_raw.is_empty() || edge_raw.eq_ignore_ascii_case("none") {
            (None, 0)
        } else if let Some((e_str, ord_str)) = edge_raw.split_once(':') {
            match ScreenEdge::parse(e_str.trim()) {
                Ok(e) => (
                    Some(e),
                    ord_str.trim().parse::<u8>().unwrap_or(0).min(MAX_EDGE_ORDER),
                ),
                Err(_) => (None, 0),
            }
        } else {
            match ScreenEdge::parse(edge_raw) {
                Ok(e) => (Some(e), 0),
                Err(_) => (None, 0),
            }
        };

        let hotkey_slot = parts[4]
            .trim()
            .parse::<u8>()
            .ok()
            .filter(|&v| v <= 9)
            .unwrap_or(0);

        let q_raw = parts[5].trim();
        let quality = if q_raw.is_empty() || q_raw.eq_ignore_ascii_case("inherit") {
            None
        } else {
            Some(RemoteQuality::parse(q_raw))
        };

        let a_raw = parts[6].trim();
        let audio = if a_raw.is_empty() || a_raw.eq_ignore_ascii_case("inherit") {
            None
        } else {
            Some(parse_bool(a_raw))
        };

        let trust_raw = parts[7].trim().parse::<u8>().unwrap_or(0);
        let (trusted_reverse, trusted_reverse_scope) = match ReverseMode::from_u8(trust_raw) {
            Some(scope) => (true, scope),
            None => (false, ReverseMode::InputOnly),
        };

        let wake_ip = sanitize_profile_field(parts[8], 64);
        let wake_macs = dedup_macs(&wol::parse_mac_list(parts[9]));
        let last_seen_unix = parts[10].trim().parse::<u64>().unwrap_or(0);
        let trust_token_dpapi = if trusted_reverse {
            parts
                .get(11)
                .map(|s| sanitize_hex_field(s, MAX_DPAPI_HEX_BYTES))
                .unwrap_or_default()
        } else {
            String::new()
        };

        Some(Self {
            id,
            alias,
            last_name,
            edge,
            edge_order,
            hotkey_slot,
            quality,
            audio,
            trusted_reverse,
            trusted_reverse_scope,
            wake_ip,
            wake_macs,
            last_seen_unix,
            trust_token_dpapi,
        })
    }
}

#[derive(Debug, Clone)]
pub struct AppSettings {
    pub lang: Lang,
    pub mode: AppMode,
    pub edge: ScreenEdge,
    pub primary_only: bool,
    pub server_ip: String,
    pub port: u16,
    pub secret: String,
    pub barrier: i32,
    pub speed: f64,
    pub clipboard_sync: bool,
    pub udp_fast_path: bool,
    pub relative_mode: bool,
    pub minimize_to_tray: bool,
    pub auto_start: bool,
    pub remote_quality: RemoteQuality,
    pub remote_audio: bool,
    pub wake_mac: String,
    pub wake_ip: String,
    pub tb_quality: bool,
    pub tb_audio: bool,
    pub tb_blank: bool,
    pub tb_wake: bool,
    pub tb_snip: bool,
    pub tb_fullscreen: bool,
    pub mobile_enabled: bool,
    pub mobile_port: u16,
    pub wan_host: String,
    pub ddns_token: String,
    pub mobile_cert_password: String,
    pub device_id: String,
    pub device_name: String,
    pub phone_win_w: i32,
    pub phone_win_h: i32,
    pub wifi_phones: String,
    pub voice_asr_mode: VoiceAsrMode,
    #[allow(dead_code)]
    pub device_profiles: Vec<DeviceProfile>,
    #[allow(dead_code)]
    pub reverse_policy: ReversePolicy,
    #[allow(dead_code)]
    pub reverse_allow_wan: bool,
    #[allow(dead_code)]
    pub allow_trusted_on_lockscreen: bool,
    #[allow(dead_code)]
    pub reverse_req_timeout_s: u16,
    #[allow(dead_code)]
    pub reverse_shake_reclaim: bool,
    #[allow(dead_code)]
    pub host_trust_tokens: String,
}

/// Returns true when the pairing secret is empty, a built-in placeholder, or a legacy public default.
/// Mobile / WAN portals refuse to bind or authenticate until the user configures a custom secret.
pub fn is_weak_or_placeholder_secret(secret: &str) -> bool {
    let trimmed = secret.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("change-me-before-use")
        || trimmed.eq_ignore_ascii_case("my-kvm-2026")
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            lang: Lang::En,
            mode: AppMode::Server,
            edge: ScreenEdge::Right,
            primary_only: false,
            server_ip: String::new(),
            port: 24810,
            secret: "change-me-before-use".to_string(),
            barrier: 3,
            speed: 1.0,
            clipboard_sync: true,
            udp_fast_path: true,
            relative_mode: false,
            minimize_to_tray: true,
            auto_start: false,
            remote_quality: RemoteQuality::Original,
            remote_audio: true,
            wake_mac: String::new(),
            wake_ip: String::new(),
            tb_quality: true,
            tb_audio: true,
            tb_blank: true,
            tb_wake: true,
            tb_snip: true,
            tb_fullscreen: true,
            mobile_enabled: false,
            mobile_port: 24812,
            wan_host: String::new(),
            ddns_token: String::new(),
            mobile_cert_password: String::new(),
            device_id: String::new(),
            device_name: String::new(),
            phone_win_w: 0,
            phone_win_h: 0,
            wifi_phones: String::new(),
            voice_asr_mode: VoiceAsrMode::Phone,
            device_profiles: Vec::new(),
            reverse_policy: ReversePolicy::AskAlways,
            reverse_allow_wan: false,
            allow_trusted_on_lockscreen: false,
            reverse_req_timeout_s: DEFAULT_REVERSE_REQ_TIMEOUT_S,
            reverse_shake_reclaim: true,
            host_trust_tokens: String::new(),
        }
    }
}

impl AppSettings {
    pub fn config_path() -> PathBuf {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("rust-kvm.ini")))
            .unwrap_or_else(|| PathBuf::from("rust-kvm.ini"))
    }

    /// Try loading persisted settings from disk. Returns `None` if the file is missing,
    /// temporarily locked, or empty/truncated (never silently fabricates `AppMode::Server`!).
    pub fn try_load_from(path: &std::path::Path) -> Option<Self> {
        let content = fs::read_to_string(path).ok()?;
        let has_kv = content.lines().any(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#') && !t.starts_with(';') && t.contains('=')
        });
        if !has_kv {
            return None;
        }
        Some(Self::parse_ini(&content))
    }

    pub fn try_load() -> Option<Self> {
        Self::try_load_from(&Self::config_path())
    }

    pub fn load() -> Self {
        let s = Self::try_load().unwrap_or_default();
        set_current_voice_asr_mode(s.voice_asr_mode);
        sync_runtime_settings(&s);
        s
    }

    /// Fingerprint of fields that actually affect the background `--system-client` connection/input.
    /// Excludes UI-only preferences (`lang`, `minimize_to_tray`, `remote_quality`, `tb_*`, etc.)
    /// so toggling UI language or preferences never drops & reconnects an active session.
    pub fn client_runtime_fingerprint(&self) -> String {
        format!(
            "{:?}|{}|{}|{}|{}|{:.3}|{}|{}|{}|{}",
            self.mode,
            self.server_ip.trim(),
            self.port,
            self.secret.trim(),
            self.barrier,
            self.speed,
            self.clipboard_sync,
            self.relative_mode,
            self.device_id.trim(),
            self.device_name.trim(),
        )
    }

    pub fn parse_ini(content: &str) -> Self {
        let mut s = Self::default();
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            match key {
                "lang" => s.lang = Lang::parse(val),
                "mode" => {
                    s.mode = if val.eq_ignore_ascii_case("client") {
                        AppMode::Client
                    } else {
                        AppMode::Server
                    };
                }
                "edge" => {
                    if let Ok(e) = ScreenEdge::parse(val) {
                        s.edge = e;
                    }
                }
                "primary_only" => s.primary_only = parse_bool(val),
                "server_ip" => s.server_ip = val.to_string(),
                "port" => {
                    if let Ok(p) = val.parse::<u16>()
                        && p > 0
                    {
                        s.port = p;
                    }
                }
                "secret" => {
                    if !val.is_empty() {
                        s.secret = val.to_string();
                    }
                }
                "barrier" => {
                    if let Ok(b) = val.parse::<i32>() {
                        s.barrier = b.clamp(1, 50);
                    }
                }
                "speed" => {
                    if let Ok(sp) = val.parse::<f64>() {
                        s.speed = sp.clamp(0.1, 10.0);
                    }
                }
                "clipboard_sync" => s.clipboard_sync = parse_bool(val),
                "udp_fast_path" => s.udp_fast_path = parse_bool(val),
                "relative_mode" => s.relative_mode = parse_bool(val),
                "minimize_to_tray" => s.minimize_to_tray = parse_bool(val),
                "auto_start" => s.auto_start = parse_bool(val),
                "remote_quality" => s.remote_quality = RemoteQuality::parse(val),
                "remote_audio" => s.remote_audio = parse_bool(val),
                "wake_mac" => s.wake_mac = val.to_string(),
                "wake_ip" => s.wake_ip = val.to_string(),
                "tb_quality" => s.tb_quality = parse_bool(val),
                "tb_audio" => s.tb_audio = parse_bool(val),
                "tb_blank" => s.tb_blank = parse_bool(val),
                "tb_wake" => s.tb_wake = parse_bool(val),
                "tb_snip" => s.tb_snip = parse_bool(val),
                "tb_fullscreen" => s.tb_fullscreen = parse_bool(val),
                "mobile_enabled" => s.mobile_enabled = parse_bool(val),
                "mobile_port" => {
                    if let Ok(p) = val.parse::<u16>()
                        && p > 0
                    {
                        s.mobile_port = p;
                    }
                }
                "wan_host" => s.wan_host = val.to_string(),
                "ddns_token" => s.ddns_token = val.to_string(),
                "mobile_cert_password" => s.mobile_cert_password = val.to_string(),
                "device_id" => s.device_id = val.to_string(),
                "device_name" => s.device_name = val.to_string(),
                "phone_win_w" => {
                    if let Ok(v) = val.parse::<i32>()
                        && (0..=16000).contains(&v)
                    {
                        s.phone_win_w = v;
                    }
                }
                "phone_win_h" => {
                    if let Ok(v) = val.parse::<i32>()
                        && (0..=16000).contains(&v)
                    {
                        s.phone_win_h = v;
                    }
                }
                "wifi_phones" => s.wifi_phones = val.to_string(),
                "voice_asr_mode" => s.voice_asr_mode = VoiceAsrMode::parse(val),
                "device_profile" => {
                    if let Some(p) = DeviceProfile::parse_ini_value(val) {
                        s.upsert_device_profile(p);
                    }
                }
                "reverse_policy" => s.reverse_policy = ReversePolicy::parse(val),
                "reverse_allow_wan" => s.reverse_allow_wan = parse_bool(val),
                "allow_trusted_on_lockscreen" => s.allow_trusted_on_lockscreen = parse_bool(val),
                "reverse_req_timeout_s" => {
                    if let Ok(t) = val.parse::<u16>() {
                        s.reverse_req_timeout_s =
                            t.clamp(MIN_REVERSE_REQ_TIMEOUT_S, MAX_REVERSE_REQ_TIMEOUT_S);
                    }
                }
                "reverse_shake_reclaim" => s.reverse_shake_reclaim = parse_bool(val),
                "host_trust_tokens" => s.host_trust_tokens = val.to_string(),
                _ => {}
            }
        }
        s
    }

    /// Ensure a stable 12-char lowercase hex device ID exists (for Multi-Device Hub deduplication).
    pub fn ensure_device_id(&mut self) -> String {
        let cur = crate::protocol::sanitize_device_field(&self.device_id, 64);
        if !cur.is_empty() {
            self.device_id = cur.clone();
            return cur;
        }
        let mut raw = [0u8; 6];
        let _ = crate::win32::fill_csprng_bytes(&mut raw);
        let mut id = String::with_capacity(12);
        for b in raw {
            let _ = std::fmt::Write::write_fmt(&mut id, format_args!("{b:02x}"));
        }
        self.device_id = id.clone();
        id
    }

    /// Human-readable device name shown in Desktop & Mobile device pickers.
    pub fn resolved_device_name(&self) -> String {
        let custom = crate::protocol::sanitize_device_field(&self.device_name, 96);
        if !custom.is_empty() {
            return custom;
        }
        if let Ok(comp) = std::env::var("COMPUTERNAME") {
            let clean = crate::protocol::sanitize_device_field(&comp, 96);
            if !clean.is_empty() {
                return clean;
            }
        }
        "Laptop".to_string()
    }

    /// Parse persisted Wi-Fi phone history (`endpoint|name,endpoint2|name2`).
    pub fn parse_saved_wifi_phones(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for item in self.wifi_phones.split(',') {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (ep, name) = match trimmed.split_once('|') {
                Some((e, n)) => (e.trim(), n.trim()),
                None => (trimmed, ""),
            };
            if ep.is_empty() || !ep.contains(':') {
                continue;
            }
            if !out.iter().any(|(existing, _): &(String, String)| existing == ep) {
                out.push((ep.to_string(), name.to_string()));
            }
        }
        out
    }

    /// Remember a successfully connected Wi-Fi phone endpoint & friendly name (up to 12 entries).
    pub fn upsert_saved_wifi_phone(&mut self, endpoint: &str, name: &str) {
        let ep = endpoint.trim();
        if ep.is_empty() || !ep.contains(':') {
            return;
        }
        let clean_name: String = name
            .trim()
            .chars()
            .filter(|&c| c != ',' && c != '|' && c != '\r' && c != '\n')
            .take(48)
            .collect();
        let mut list = self.parse_saved_wifi_phones();
        // Deduplicate exact endpoint, and if same IP already exists with a stale ephemeral port, keep latest first.
        let new_ip = ep.rsplit_once(':').map(|(ip, _)| ip).unwrap_or("");
        list.retain(|(existing, _)| {
            if existing == ep {
                return false;
            }
            if !new_ip.is_empty()
                && let Some((ex_ip, ex_port)) = existing.rsplit_once(':')
                && ex_ip == new_ip
                && ex_port != "5555"
                && ep.rsplit_once(':').map(|(_, p)| p) != Some("5555")
            {
                return false;
            }
            true
        });
        list.insert(0, (ep.to_string(), clean_name));
        list.truncate(12);
        self.wifi_phones = list
            .into_iter()
            .map(|(e, n)| if n.is_empty() { e } else { format!("{e}|{n}") })
            .collect::<Vec<_>>()
            .join(",");
    }

    /// Enforce `MAX_DEVICE_PROFILES (32)` cap:
    /// 1) Evict oldest untrusted entry other than `protected_id` first;
    /// 2) If all other entries are trusted and `protected_id` is untrusted, evict the untrusted entry
    ///    so an unknown laptop can never displace a trusted device profile;
    /// 3) Only if every entry is trusted, evict the oldest trusted entry (preferring non-protected).
    fn enforce_profile_limit_protecting(&mut self, protected_id: Option<&str>) {
        while self.device_profiles.len() > MAX_DEVICE_PROFILES {
            let evict_idx = self
                .device_profiles
                .iter()
                .enumerate()
                .filter(|(_, p)| !p.trusted_reverse && Some(p.id.as_str()) != protected_id)
                .min_by_key(|(_, p)| p.last_seen_unix)
                .map(|(idx, _)| idx)
                .or_else(|| {
                    self.device_profiles
                        .iter()
                        .enumerate()
                        .filter(|(_, p)| !p.trusted_reverse)
                        .min_by_key(|(_, p)| p.last_seen_unix)
                        .map(|(idx, _)| idx)
                })
                .or_else(|| {
                    self.device_profiles
                        .iter()
                        .enumerate()
                        .filter(|(_, p)| Some(p.id.as_str()) != protected_id)
                        .min_by_key(|(_, p)| p.last_seen_unix)
                        .map(|(idx, _)| idx)
                })
                .or_else(|| {
                    self.device_profiles
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, p)| p.last_seen_unix)
                        .map(|(idx, _)| idx)
                });
            if let Some(idx) = evict_idx {
                self.device_profiles.remove(idx);
            } else {
                break;
            }
        }
    }

    #[allow(dead_code)]
    pub fn enforce_profile_limit(&mut self) {
        self.enforce_profile_limit_protecting(None);
    }

    #[allow(dead_code)]
    pub fn find_device_profile(&self, id: &str) -> Option<&DeviceProfile> {
        let key = id.trim();
        self.device_profiles.iter().find(|p| p.id == key)
    }

    #[allow(dead_code)]
    pub fn find_device_profile_mut(&mut self, id: &str) -> Option<&mut DeviceProfile> {
        let key = id.trim();
        self.device_profiles.iter_mut().find(|p| p.id == key)
    }

    /// First unused `Ctrl+Alt+1..9` hotkey slot (`0` when all 9 slots are occupied).
    #[allow(dead_code)]
    pub fn next_free_hotkey_slot(&self) -> u8 {
        for slot in 1..=9u8 {
            if !self.device_profiles.iter().any(|p| p.hotkey_slot == slot) {
                return slot;
            }
        }
        0
    }

    /// Insert or update a `DeviceProfile` by `id`, deduplicating any conflicting `hotkey_slot`
    /// and enforcing the 32-profile persistence cap.
    pub fn upsert_device_profile(&mut self, mut profile: DeviceProfile) {
        profile.id = sanitize_profile_field(&profile.id, 64);
        if profile.id.is_empty() {
            return;
        }
        profile.alias = sanitize_profile_field(&profile.alias, 96);
        profile.last_name = sanitize_profile_field(&profile.last_name, 96);
        profile.edge_order = profile.edge_order.min(MAX_EDGE_ORDER);
        if profile.hotkey_slot > 9 {
            profile.hotkey_slot = 0;
        }
        profile.wake_ip = sanitize_profile_field(&profile.wake_ip, 64);
        profile.wake_macs = dedup_macs(&profile.wake_macs);
        if !profile.trusted_reverse {
            profile.trust_token_dpapi.clear();
        } else {
            profile.trust_token_dpapi =
                sanitize_hex_field(&profile.trust_token_dpapi, MAX_DPAPI_HEX_BYTES);
        }

        if profile.hotkey_slot > 0 {
            let slot = profile.hotkey_slot;
            let pid = profile.id.clone();
            for other in &mut self.device_profiles {
                if other.id != pid && other.hotkey_slot == slot {
                    other.hotkey_slot = 0;
                }
            }
        }

        let inserted_id = profile.id.clone();
        if let Some(pos) = self.device_profiles.iter().position(|p| p.id == inserted_id) {
            self.device_profiles[pos] = profile;
        } else {
            self.device_profiles.push(profile);
        }
        self.enforce_profile_limit_protecting(Some(&inserted_id));
    }

    #[allow(dead_code)]
    pub fn remove_device_profile(&mut self, id: &str) -> bool {
        let key = id.trim();
        let before = self.device_profiles.len();
        self.device_profiles.retain(|p| p.id != key);
        self.device_profiles.len() != before
    }

    /// Ensure a profile exists when a laptop connects, performing seamless single-laptop migration:
    /// - When `device_profiles` is empty and the first LAN laptop connects, it automatically inherits
    ///   legacy global `edge`, `wake_mac`, `wake_ip`, and `hotkey_slot = 1`.
    /// - Subsequent LAN laptops default to `edge = None` + next free `hotkey_slot`.
    /// - WAN laptops are always forced to `edge = None` (preventing lost Desktop cursor across WAN).
    /// - Returns `None` safely (never panics!) if `id` sanitizes to empty or all 32 slots are already
    ///   occupied by trusted devices so a new untrusted device cannot displace them.
    #[allow(dead_code)]
    pub fn ensure_profile_for_device(
        &mut self,
        id: &str,
        name: &str,
        is_wan: bool,
        now_unix: u64,
    ) -> Option<&mut DeviceProfile> {
        let clean_id = sanitize_profile_field(id, 64);
        if clean_id.is_empty() {
            return None;
        }
        let clean_name = sanitize_profile_field(name, 96);
        if let Some(pos) = self.device_profiles.iter().position(|p| p.id == clean_id) {
            let p = &mut self.device_profiles[pos];
            if !clean_name.is_empty() {
                p.last_name = clean_name;
            }
            p.last_seen_unix = now_unix;
            // Preserve previously saved LAN edge/edge_order when the laptop temporarily connects
            // over WAN (`rebuild_routing_tables` strictly excludes WAN sessions from edge routing).
            return Some(&mut self.device_profiles[pos]);
        }

        let is_legacy_first_lan = self.device_profiles.is_empty() && !is_wan;
        let mut profile = DeviceProfile::new(clean_id.clone(), clean_name, now_unix);
        if is_legacy_first_lan {
            profile.edge = Some(self.edge);
            profile.edge_order = 0;
            profile.hotkey_slot = 1;
            profile.wake_macs = dedup_macs(&wol::parse_mac_list(&self.wake_mac));
            profile.wake_ip = sanitize_profile_field(&self.wake_ip, 64);
        } else {
            profile.edge = None;
            profile.edge_order = 0;
            profile.hotkey_slot = self.next_free_hotkey_slot();
        }
        self.upsert_device_profile(profile);
        self.device_profiles.iter_mut().find(|p| p.id == clean_id)
    }

    /// Parse Laptop-side per-host DPAPI trust token entries (`host_id:dpapi_hex,...`).
    #[allow(dead_code)]
    pub fn parse_host_trust_tokens(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        for item in self.host_trust_tokens.split(',') {
            let trimmed = item.trim();
            let Some((hid, hex)) = trimmed.split_once(':') else {
                continue;
            };
            let clean_id = sanitize_profile_field(hid, 64)
                .replace([',', ':'], "");
            let clean_hex = sanitize_hex_field(hex, MAX_DPAPI_HEX_BYTES);
            if clean_id.is_empty() || clean_hex.is_empty() {
                continue;
            }
            if !out.iter().any(|(existing, _)| existing == &clean_id) {
                out.push((clean_id, clean_hex));
                if out.len() >= MAX_HOST_TRUST_TOKENS {
                    break;
                }
            }
        }
        out
    }

    #[allow(dead_code)]
    pub fn get_host_trust_token_dpapi(&self, host_id: &str) -> Option<String> {
        let key = sanitize_profile_field(host_id, 64).replace([',', ':'], "");
        self.parse_host_trust_tokens()
            .into_iter()
            .find(|(id, _)| id == &key)
            .map(|(_, hex)| hex)
    }

    #[allow(dead_code)]
    pub fn set_host_trust_token_dpapi(&mut self, host_id: &str, dpapi_hex: &str) {
        let clean_id = sanitize_profile_field(host_id, 64).replace([',', ':'], "");
        let clean_hex = sanitize_hex_field(dpapi_hex, MAX_DPAPI_HEX_BYTES);
        if clean_id.is_empty() || clean_hex.is_empty() {
            return;
        }
        let mut list = self.parse_host_trust_tokens();
        list.retain(|(id, _)| id != &clean_id);
        list.insert(0, (clean_id, clean_hex));
        list.truncate(MAX_HOST_TRUST_TOKENS);
        self.host_trust_tokens = list
            .into_iter()
            .map(|(id, hex)| format!("{id}:{hex}"))
            .collect::<Vec<_>>()
            .join(",");
    }

    #[allow(dead_code)]
    pub fn remove_host_trust_token(&mut self, host_id: &str) -> bool {
        let clean_id = sanitize_profile_field(host_id, 64).replace([',', ':'], "");
        let mut list = self.parse_host_trust_tokens();
        let before = list.len();
        list.retain(|(id, _)| id != &clean_id);
        let changed = list.len() != before;
        self.host_trust_tokens = list
            .into_iter()
            .map(|(id, hex)| format!("{id}:{hex}"))
            .collect::<Vec<_>>()
            .join(",");
        changed
    }

    /// Strip CR, LF, and NUL bytes so no single-line INI value can inject extra keys or truncate files.
    fn sanitize_ini_scalar(raw: &str) -> String {
        raw.chars()
            .filter(|&c| c != '\r' && c != '\n' && c != '\0')
            .collect::<String>()
            .trim()
            .to_string()
    }

    /// Render the complete `rust-kvm.ini` body (100% backward-compatible with older binaries).
    pub fn to_ini_string(&self) -> String {
        let mode_str = match self.mode {
            AppMode::Server => "server",
            AppMode::Client => "client",
        };
        let mut content = format!(
            "# RustKVM configuration\r\n\
             lang={}\r\n\
             mode={mode_str}\r\n\
             edge={}\r\n\
             primary_only={}\r\n\
             server_ip={}\r\n\
             port={}\r\n\
             secret={}\r\n\
             barrier={}\r\n\
             speed={:.2}\r\n\
             clipboard_sync={}\r\n\
             udp_fast_path={}\r\n\
             relative_mode={}\r\n\
             minimize_to_tray={}\r\n\
             auto_start={}\r\n\
             remote_quality={}\r\n\
             remote_audio={}\r\n\
             wake_mac={}\r\n\
             wake_ip={}\r\n\
             tb_quality={}\r\n\
             tb_audio={}\r\n\
             tb_blank={}\r\n\
             tb_wake={}\r\n\
             tb_snip={}\r\n\
             tb_fullscreen={}\r\n\
             mobile_enabled={}\r\n\
             mobile_port={}\r\n\
             wan_host={}\r\n\
             ddns_token={}\r\n\
             mobile_cert_password={}\r\n\
             device_id={}\r\n\
             device_name={}\r\n\
             phone_win_w={}\r\n\
             phone_win_h={}\r\n\
             wifi_phones={}\r\n\
             voice_asr_mode={}\r\n\
             reverse_policy={}\r\n\
             reverse_allow_wan={}\r\n\
             allow_trusted_on_lockscreen={}\r\n\
             reverse_req_timeout_s={}\r\n\
             reverse_shake_reclaim={}\r\n\
             host_trust_tokens={}\r\n",
            self.lang.as_str(),
            self.edge.as_str(),
            u8::from(self.primary_only),
            Self::sanitize_ini_scalar(&self.server_ip),
            self.port,
            Self::sanitize_ini_scalar(&self.secret),
            self.barrier,
            self.speed,
            u8::from(self.clipboard_sync),
            u8::from(self.udp_fast_path),
            u8::from(self.relative_mode),
            u8::from(self.minimize_to_tray),
            u8::from(self.auto_start),
            self.remote_quality.as_str(),
            u8::from(self.remote_audio),
            Self::sanitize_ini_scalar(&self.wake_mac),
            Self::sanitize_ini_scalar(&self.wake_ip),
            u8::from(self.tb_quality),
            u8::from(self.tb_audio),
            u8::from(self.tb_blank),
            u8::from(self.tb_wake),
            u8::from(self.tb_snip),
            u8::from(self.tb_fullscreen),
            u8::from(self.mobile_enabled),
            self.mobile_port,
            Self::sanitize_ini_scalar(&self.wan_host),
            Self::sanitize_ini_scalar(&self.ddns_token),
            Self::sanitize_ini_scalar(&self.mobile_cert_password),
            Self::sanitize_ini_scalar(&self.device_id),
            Self::sanitize_ini_scalar(&self.device_name),
            self.phone_win_w,
            self.phone_win_h,
            Self::sanitize_ini_scalar(&self.wifi_phones),
            self.voice_asr_mode.as_str(),
            self.reverse_policy.as_str(),
            u8::from(self.reverse_allow_wan),
            u8::from(self.allow_trusted_on_lockscreen),
            self.reverse_req_timeout_s
                .clamp(MIN_REVERSE_REQ_TIMEOUT_S, MAX_REVERSE_REQ_TIMEOUT_S),
            u8::from(self.reverse_shake_reclaim),
            Self::sanitize_ini_scalar(&self.host_trust_tokens),
        );
        for p in self.device_profiles.iter().take(MAX_DEVICE_PROFILES) {
            content.push_str("device_profile=");
            content.push_str(&Self::sanitize_ini_scalar(&p.to_ini_value()));
            content.push_str("\r\n");
        }
        content
    }

    pub fn save(&self) -> std::io::Result<()> {
        let content = self.to_ini_string();
        let dst = Self::config_path();
        let save_mu = RUNTIME_SAVE_LOCK.get_or_init(|| Mutex::new(()));
        let _guard = save_mu.lock().unwrap_or_else(|p| p.into_inner());
        Self::save_content_atomic(&dst, &content)?;
        set_current_voice_asr_mode(self.voice_asr_mode);
        sync_runtime_settings(self);
        Ok(())
    }

    fn save_content_atomic(dst: &std::path::Path, content: &str) -> std::io::Result<()> {
        let tmp_name = format!("rust-kvm.ini.tmp.{}", std::process::id());
        let tmp = dst
            .parent()
            .map(|d| d.join(&tmp_name))
            .unwrap_or_else(|| PathBuf::from(&tmp_name));
        if fs::write(&tmp, content).is_ok() {
            if crate::win32::atomic_replace_file(&tmp, dst).is_ok() {
                return Ok(());
            }
            let _ = fs::remove_file(&tmp);
        }
        fs::write(dst, content)
    }
}

fn parse_bool(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

static RUNTIME_SETTINGS: OnceLock<RwLock<AppSettings>> = OnceLock::new();
#[allow(dead_code)]
static RUNTIME_SAVE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn runtime_cell() -> &'static RwLock<AppSettings> {
    RUNTIME_SETTINGS.get_or_init(|| {
        let initial = AppSettings::try_load().unwrap_or_default();
        set_current_voice_asr_mode(initial.voice_asr_mode);
        RwLock::new(initial)
    })
}

/// Synchronize the in-memory runtime settings cache with a freshly loaded or saved `AppSettings`.
pub fn sync_runtime_settings(settings: &AppSettings) {
    set_current_voice_asr_mode(settings.voice_asr_mode);
    if let Ok(mut w) = runtime_cell().write() {
        *w = settings.clone();
    }
}

/// Read a lock-free-friendly cloned snapshot of the live runtime settings cache.
#[allow(dead_code)]
pub fn runtime_snapshot() -> AppSettings {
    runtime_cell()
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| AppSettings::load())
}

/// Atomically mutate the live runtime settings cache and optionally persist to `rust-kvm.ini`.
/// When `persist == true`, writes to disk BEFORE committing the mutated snapshot into memory so
/// any disk I/O failure leaves the in-memory runtime cache completely clean and consistent.
#[allow(dead_code)]
pub fn update_runtime_settings<F, R>(persist: bool, f: F) -> std::io::Result<R>
where
    F: FnOnce(&mut AppSettings) -> R,
{
    if persist {
        let save_mu = RUNTIME_SAVE_LOCK.get_or_init(|| Mutex::new(()));
        let _guard = save_mu.lock().unwrap_or_else(|p| p.into_inner());
        let mut candidate = runtime_snapshot();
        let res = f(&mut candidate);
        let content = candidate.to_ini_string();
        let dst = AppSettings::config_path();
        AppSettings::save_content_atomic(&dst, &content)?;
        set_current_voice_asr_mode(candidate.voice_asr_mode);
        if let Ok(mut w) = runtime_cell().write() {
            *w = candidate;
        }
        Ok(res)
    } else {
        let mut w = runtime_cell()
            .write()
            .unwrap_or_else(|poison| poison.into_inner());
        let res = f(&mut w);
        set_current_voice_asr_mode(w.voice_asr_mode);
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_remote_quality_scaling_and_parsing() {
        assert_eq!(RemoteQuality::parse("original"), RemoteQuality::Original);
        assert_eq!(RemoteQuality::parse("2k"), RemoteQuality::Qhd2k);
        assert_eq!(RemoteQuality::parse("1k"), RemoteQuality::Fhd1k);
        assert_eq!(RemoteQuality::parse("1080p"), RemoteQuality::Fhd1k);

        assert_eq!(RemoteQuality::target_size(3840, 2160, SCREEN_QUALITY_ORIGINAL), (3840, 2160));
        assert_eq!(RemoteQuality::target_size(3840, 2160, SCREEN_QUALITY_2K), (2560, 1440));
        assert_eq!(RemoteQuality::target_size(3840, 2160, SCREEN_QUALITY_1K), (1920, 1080));
        // Never upscale smaller displays
        assert_eq!(RemoteQuality::target_size(1920, 1080, SCREEN_QUALITY_2K), (1920, 1080));

        // WAN low-bitrate presets
        assert_eq!(RemoteQuality::target_size(3840, 2160, SCREEN_QUALITY_WAN_1440P), (2560, 1440));
        assert_eq!(RemoteQuality::target_size(3840, 2160, SCREEN_QUALITY_WAN_1080P), (1920, 1080));
        assert_eq!(RemoteQuality::target_size(3840, 2160, SCREEN_QUALITY_WAN_720P), (1280, 720));
        assert!(RemoteQuality::is_wan(SCREEN_QUALITY_WAN_720P));
        assert!(RemoteQuality::is_wan(SCREEN_QUALITY_WAN_1080P));
        assert!(RemoteQuality::is_wan(SCREEN_QUALITY_WAN_1440P));
        assert!(!RemoteQuality::is_wan(SCREEN_QUALITY_ORIGINAL));
        assert_eq!(RemoteQuality::bitrate_bps(1280, SCREEN_QUALITY_WAN_720P), 3_000_000);
        assert_eq!(RemoteQuality::bitrate_bps(1920, SCREEN_QUALITY_WAN_1080P), 6_000_000);
        assert_eq!(RemoteQuality::bitrate_bps(2560, SCREEN_QUALITY_WAN_1440P), 10_000_000);
        assert_eq!(RemoteQuality::bitrate_bps(3840, SCREEN_QUALITY_ORIGINAL), 36_000_000);
    }

    #[test]
    fn test_device_identity_fields_parse_and_fallback() {
        let mut s = AppSettings::default();
        assert!(s.device_id.is_empty());
        let id1 = s.ensure_device_id();
        assert_eq!(id1.len(), 12);
        assert!(id1.chars().all(|c| c.is_ascii_hexdigit()));
        let id2 = s.ensure_device_id();
        assert_eq!(id1, id2);

        // Blank device_name resolves to non-empty hostname fallback
        s.device_name = "   ".to_string();
        assert!(!s.resolved_device_name().is_empty());

        // Explicit alias wins
        s.device_name = " 办公本-Pro ".to_string();
        assert_eq!(s.resolved_device_name(), "办公本-Pro");

        // Parse from INI text roundtrip
        let parsed = AppSettings::parse_ini("device_id=abc123def456\r\ndevice_name=我的笔记本\r\n");
        assert_eq!(parsed.device_id, "abc123def456");
        assert_eq!(parsed.device_name, "我的笔记本");
    }

    #[test]
    fn test_try_load_rejects_empty_and_atomic_save_roundtrip() {
        let dir = std::env::temp_dir().join(format!("rkvm_cfg_ut_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("rust-kvm.ini");
        fs::write(&p, "").unwrap();
        assert!(
            AppSettings::try_load_from(&p).is_none(),
            "empty/truncated ini must never silently become AppMode::Server"
        );
        fs::write(&p, "# comment only\r\n").unwrap();
        assert!(AppSettings::try_load_from(&p).is_none());

        let mut cfg = AppSettings::default();
        cfg.mode = AppMode::Client;
        cfg.lang = Lang::Zh;
        cfg.secret = "test-secret-99".into();
        let body = format!(
            "# RustKVM configuration\r\nlang={}\r\nmode=client\r\nsecret={}\r\n",
            cfg.lang.as_str(),
            cfg.secret
        );
        AppSettings::save_content_atomic(&p, &body).expect("atomic save must succeed");
        let loaded = AppSettings::try_load_from(&p).expect("valid ini must load");
        assert_eq!(loaded.mode, AppMode::Client);
        assert_eq!(loaded.lang, Lang::Zh);
        assert_eq!(loaded.secret, "test-secret-99");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_client_runtime_fingerprint_ignores_ui_only_changes() {
        let mut a = AppSettings::default();
        a.mode = AppMode::Client;
        let mut b = a.clone();
        b.lang = Lang::Zh;
        b.minimize_to_tray = !a.minimize_to_tray;
        b.remote_quality = RemoteQuality::Fhd1k;
        b.auto_start = !a.auto_start;
        assert_eq!(
            a.client_runtime_fingerprint(),
            b.client_runtime_fingerprint(),
            "UI-only prefs must not trigger system-client disconnect/reconnect"
        );
        b.secret = "new-secret".into();
        assert_ne!(
            a.client_runtime_fingerprint(),
            b.client_runtime_fingerprint(),
            "Secret change must trigger client reload"
        );
    }

    #[test]
    fn test_saved_wifi_phones_roundtrip_and_dedup() {
        let mut cfg = AppSettings::default();
        cfg.upsert_saved_wifi_phone("192.168.1.101:45455", "Demo-Tablet");
        cfg.upsert_saved_wifi_phone("192.168.1.102:5555", "Demo-Phone");
        // Updating same IP ephemeral port replaces stale ephemeral port, keeping newest first
        cfg.upsert_saved_wifi_phone("192.168.1.101:49100", "Demo-Tablet-Pro");
        let parsed = cfg.parse_saved_wifi_phones();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], ("192.168.1.101:49100".to_string(), "Demo-Tablet-Pro".to_string()));
        assert_eq!(parsed[1], ("192.168.1.102:5555".to_string(), "Demo-Phone".to_string()));
        // Re-parsing through INI format preserves wifi_phones cleanly
        let ini = format!("wifi_phones={}\r\n", cfg.wifi_phones);
        let reloaded = AppSettings::parse_ini(&ini);
        assert_eq!(reloaded.parse_saved_wifi_phones(), parsed);
    }

    #[test]
    fn test_voice_asr_mode_parsing_and_roundtrip() {
        assert_eq!(VoiceAsrMode::parse("phone"), VoiceAsrMode::Phone);
        assert_eq!(VoiceAsrMode::parse("pc"), VoiceAsrMode::Pc);
        assert_eq!(VoiceAsrMode::parse("off"), VoiceAsrMode::Off);
        assert_eq!(VoiceAsrMode::parse("unknown"), VoiceAsrMode::Phone);
        let cfg = AppSettings::parse_ini("voice_asr_mode=pc\r\n");
        assert_eq!(cfg.voice_asr_mode, VoiceAsrMode::Pc);
        let cfg2 = AppSettings::parse_ini("voice_asr_mode=off\r\n");
        assert_eq!(cfg2.voice_asr_mode, VoiceAsrMode::Off);
    }

    #[test]
    fn test_reverse_policy_and_mode_parsing_and_ordering() {
        assert_eq!(ReversePolicy::parse("disabled"), ReversePolicy::Disabled);
        assert_eq!(ReversePolicy::parse("ask_always"), ReversePolicy::AskAlways);
        assert_eq!(ReversePolicy::parse("trusted_auto"), ReversePolicy::TrustedAuto);
        assert_eq!(ReversePolicy::parse("unknown"), ReversePolicy::AskAlways);
        assert_eq!(ReversePolicy::from_u8(ReversePolicy::TrustedAuto.to_u8()), ReversePolicy::TrustedAuto);

        assert_eq!(ReverseMode::parse("input_only"), Some(ReverseMode::InputOnly));
        assert_eq!(ReverseMode::parse("input_and_screen"), Some(ReverseMode::InputAndScreen));
        assert_eq!(ReverseMode::parse("invalid"), None);
        assert_eq!(ReverseMode::from_u8(1), Some(ReverseMode::InputOnly));
        assert_eq!(ReverseMode::from_u8(2), Some(ReverseMode::InputAndScreen));
        assert_eq!(ReverseMode::from_u8(0), None);
        assert!(ReverseMode::InputOnly < ReverseMode::InputAndScreen);
    }

    #[test]
    fn test_device_profile_ini_roundtrip_and_sanitization() {
        let mut cfg = AppSettings::default();
        cfg.reverse_policy = ReversePolicy::TrustedAuto;
        cfg.reverse_allow_wan = true;
        cfg.allow_trusted_on_lockscreen = true;
        cfg.reverse_req_timeout_s = 45;
        cfg.reverse_shake_reclaim = false;

        let mut p1 = DeviceProfile::new("a1b2c3d4e5f6", "Workstation|A\r\n", 1_796_340_000);
        p1.alias = "主力|本\n".to_string();
        p1.edge = Some(ScreenEdge::Right);
        p1.edge_order = 2;
        p1.hotkey_slot = 1;
        p1.quality = Some(RemoteQuality::Qhd2k);
        p1.audio = Some(true);
        p1.trusted_reverse = true;
        p1.trusted_reverse_scope = ReverseMode::InputAndScreen;
        p1.wake_ip = "192.168.1.20".to_string();
        p1.wake_macs = vec![[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF], [0x00; 6]];
        p1.trust_token_dpapi = "DEADBEEF0123zz!".to_string();
        cfg.upsert_device_profile(p1);

        let mut p2 = DeviceProfile::new("9f8e7d6c5b4a", "ThinkPad-X1", 1_796_339_800);
        p2.edge = None;
        p2.hotkey_slot = 2;
        p2.audio = Some(false);
        cfg.upsert_device_profile(p2);

        let ini = cfg.to_ini_string();
        let reloaded = AppSettings::parse_ini(&ini);
        assert_eq!(reloaded.reverse_policy, ReversePolicy::TrustedAuto);
        assert!(reloaded.reverse_allow_wan);
        assert!(reloaded.allow_trusted_on_lockscreen);
        assert_eq!(reloaded.reverse_req_timeout_s, 45);
        assert!(!reloaded.reverse_shake_reclaim);
        assert_eq!(reloaded.device_profiles.len(), 2);

        let r1 = reloaded.find_device_profile("a1b2c3d4e5f6").unwrap();
        assert_eq!(r1.alias, "主力本");
        assert_eq!(r1.last_name, "WorkstationA");
        assert_eq!(r1.edge, Some(ScreenEdge::Right));
        assert_eq!(r1.edge_order, 2);
        assert_eq!(r1.hotkey_slot, 1);
        assert_eq!(r1.quality, Some(RemoteQuality::Qhd2k));
        assert_eq!(r1.audio, Some(true));
        assert!(r1.trusted_reverse);
        assert_eq!(r1.trusted_reverse_scope, ReverseMode::InputAndScreen);
        assert_eq!(r1.wake_macs, vec![[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]]);
        assert_eq!(r1.trust_token_dpapi, "deadbeef0123");
        assert!(r1.has_valid_trust_credential());

        let mut revoked = r1.clone();
        revoked.revoke_trust();
        assert!(!revoked.trusted_reverse);
        assert!(!revoked.has_valid_trust_credential());
        assert!(revoked.trust_token_dpapi.is_empty());

        let r2 = reloaded.find_device_profile("9f8e7d6c5b4a").unwrap();
        assert_eq!(r2.edge, None);
        assert_eq!(r2.quality, None);
        assert_eq!(r2.audio, Some(false));
        assert!(!r2.trusted_reverse);
    }

    #[test]
    fn test_legacy_single_laptop_migration_and_hotkey_dedup() {
        let mut cfg = AppSettings::default();
        cfg.edge = ScreenEdge::Left;
        cfg.wake_mac = "02-00-5E-10-00-01".to_string();
        cfg.wake_ip = "192.168.1.20".to_string();

        // First LAN laptop seamlessly inherits legacy global edge + WoL + slot 1
        let p1 = cfg
            .ensure_profile_for_device("lan01", "Workstation-A", false, 1000)
            .expect("first LAN profile must be created")
            .clone();
        assert_eq!(p1.edge, Some(ScreenEdge::Left));
        assert_eq!(p1.hotkey_slot, 1);
        assert_eq!(p1.wake_ip, "192.168.1.20");
        assert_eq!(p1.wake_macs, vec![[0x02, 0x00, 0x5E, 0x10, 0x00, 0x01]]);

        // Second LAN laptop keeps edge=None and receives next free hotkey slot (2)
        let p2 = cfg
            .ensure_profile_for_device("lan02", "MacBook-Win", false, 1005)
            .expect("second LAN profile must be created")
            .clone();
        assert_eq!(p2.edge, None);
        assert_eq!(p2.hotkey_slot, 2);

        // Existing LAN edge/edge_order MUST be preserved across temporary WAN reconnects
        let mut wan_rebind = DeviceProfile::new("wan03", "Office-Laptop", 1010);
        wan_rebind.edge = Some(ScreenEdge::Right);
        wan_rebind.edge_order = 2;
        cfg.upsert_device_profile(wan_rebind);
        let p3 = cfg
            .ensure_profile_for_device("wan03", "Office-Laptop", true, 1020)
            .expect("existing WAN profile must be returned")
            .clone();
        assert_eq!(p3.edge, Some(ScreenEdge::Right));
        assert_eq!(p3.edge_order, 2);

        // Brand-new WAN-only laptop still defaults to edge=None
        let p4 = cfg
            .ensure_profile_for_device("wan04", "Remote-Only", true, 1025)
            .expect("new WAN profile must be created")
            .clone();
        assert_eq!(p4.edge, None);

        // Assigning hotkey_slot=1 to lan02 clears lan01's slot automatically
        let mut moved = p2;
        moved.hotkey_slot = 1;
        cfg.upsert_device_profile(moved);
        assert_eq!(cfg.find_device_profile("lan01").unwrap().hotkey_slot, 0);
        assert_eq!(cfg.find_device_profile("lan02").unwrap().hotkey_slot, 1);
    }

    #[test]
    fn test_device_profile_eviction_over_32_prefers_oldest_untrusted() {
        let mut cfg = AppSettings::default();
        // Insert 3 trusted devices with very old timestamps
        for i in 0..3u64 {
            let mut p = DeviceProfile::new(format!("trusted-{i}"), format!("T{i}"), 10 + i);
            p.trusted_reverse = true;
            p.trusted_reverse_scope = ReverseMode::InputOnly;
            p.trust_token_dpapi = "aabbccdd".to_string();
            cfg.upsert_device_profile(p);
        }
        // Insert 33 untrusted devices (total 36 > 32 -> 4 oldest untrusted must be evicted)
        for i in 0..33u64 {
            let p = DeviceProfile::new(format!("untrusted-{i}"), format!("U{i}"), 100 + i);
            cfg.upsert_device_profile(p);
        }
        assert_eq!(cfg.device_profiles.len(), MAX_DEVICE_PROFILES);
        // All 3 trusted entries survive despite having oldest timestamps
        for i in 0..3u64 {
            assert!(cfg.find_device_profile(&format!("trusted-{i}")).is_some());
        }
        // Oldest 4 untrusted entries (0..4) were evicted; newer ones survive
        for i in 0..4u64 {
            assert!(cfg.find_device_profile(&format!("untrusted-{i}")).is_none());
        }
        assert!(cfg.find_device_profile("untrusted-4").is_some());
        assert!(cfg.find_device_profile("untrusted-32").is_some());
    }

    #[test]
    fn test_host_trust_tokens_roundtrip_and_isolation() {
        let mut cfg = AppSettings::default();
        cfg.set_host_trust_token_dpapi("hostA111", "AABB1122");
        cfg.set_host_trust_token_dpapi("hostB222", "CCDD3344");
        cfg.set_host_trust_token_dpapi("hostA111", "EEFF5566");

        let ini = cfg.to_ini_string();
        let reloaded = AppSettings::parse_ini(&ini);
        assert_eq!(
            reloaded.get_host_trust_token_dpapi("hostA111").as_deref(),
            Some("eeff5566")
        );
        assert_eq!(
            reloaded.get_host_trust_token_dpapi("hostB222").as_deref(),
            Some("ccdd3344")
        );
        let mut removed = reloaded;
        assert!(removed.remove_host_trust_token("hostA111"));
        assert!(removed.get_host_trust_token_dpapi("hostA111").is_none());
        assert!(removed.get_host_trust_token_dpapi("hostB222").is_some());
    }

    #[test]
    fn test_runtime_settings_hot_update_and_fingerprint_stability() {
        let mut base = AppSettings::default();
        base.mode = AppMode::Client;
        let fp_before = base.client_runtime_fingerprint();

        sync_runtime_settings(&base);
        let updated_timeout = update_runtime_settings(false, |s| {
            s.reverse_policy = ReversePolicy::TrustedAuto;
            s.reverse_req_timeout_s = 60;
            s.set_host_trust_token_dpapi("desk01", "01020304");
            s.reverse_req_timeout_s
        })
        .unwrap();
        assert_eq!(updated_timeout, 60);

        let snap = runtime_snapshot();
        assert_eq!(snap.reverse_policy, ReversePolicy::TrustedAuto);
        assert_eq!(snap.reverse_req_timeout_s, 60);
        assert_eq!(
            snap.client_runtime_fingerprint(),
            fp_before,
            "hot-modifiable reverse settings and trust tokens must never drop system-client session"
        );
    }

    #[test]
    fn test_ensure_profile_no_panic_on_malformed_id_and_32_trusted_full() {
        let mut cfg = AppSettings::default();
        // Malformed / delimiter-only ID sanitizes to empty -> must return None without panicking
        assert!(cfg.ensure_profile_for_device("|||\r\n", "Bad", false, 100).is_none());
        assert!(cfg.device_profiles.is_empty());

        // Fill all 32 slots with trusted devices
        for i in 0..MAX_DEVICE_PROFILES as u64 {
            let mut p = DeviceProfile::new(format!("t-{i:02}"), format!("Trusted-{i}"), 100 + i);
            p.trusted_reverse = true;
            p.trusted_reverse_scope = ReverseMode::InputOnly;
            p.trust_token_dpapi = "abcdef01".to_string();
            cfg.upsert_device_profile(p);
        }
        assert_eq!(cfg.device_profiles.len(), MAX_DEVICE_PROFILES);

        // 33rd untrusted laptop connects: must NOT panic and must NOT evict any trusted device
        assert!(
            cfg.ensure_profile_for_device("stranger-33", "Guest", false, 9999)
                .is_none()
        );
        assert_eq!(cfg.device_profiles.len(), MAX_DEVICE_PROFILES);
        assert!(cfg.find_device_profile("stranger-33").is_none());
        for i in 0..MAX_DEVICE_PROFILES as u64 {
            assert!(cfg.find_device_profile(&format!("t-{i:02}")).is_some());
        }

        // Updating an already-existing trusted device still succeeds cleanly
        let updated = cfg
            .ensure_profile_for_device("t-00", "Trusted-0-Renamed", false, 10_000)
            .expect("existing trusted profile must update cleanly");
        assert_eq!(updated.last_name, "Trusted-0-Renamed");
    }

    #[test]
    fn test_to_ini_string_strips_crlf_and_nul_injection() {
        let mut cfg = AppSettings::default();
        cfg.device_name = "MyPC\r\nreverse_policy=trusted_auto\0".to_string();
        cfg.secret = "sec\nallow_trusted_on_lockscreen=1".to_string();
        cfg.wan_host = "example.com\r\nmode=client".to_string();

        let ini = cfg.to_ini_string();
        assert!(!ini.contains('\0'));
        let parsed = AppSettings::parse_ini(&ini);
        assert_eq!(parsed.reverse_policy, ReversePolicy::AskAlways);
        assert!(!parsed.allow_trusted_on_lockscreen);
        assert_eq!(parsed.mode, AppMode::Server);
        assert_eq!(parsed.device_name, "MyPCreverse_policy=trusted_auto");
    }
}
