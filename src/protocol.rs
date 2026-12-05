//! Compact binary wire protocol for rust-kvm.
//!
//! - TCP channel: reliable framing for handshake, screen enter/leave, mouse buttons/wheel,
//!   keyboard events, clipboard sync, and heartbeat pings.
//! - UDP fast-path: ultra-low-latency 24-byte authenticated datagrams for high-frequency
//!   relative mouse movement (eliminates TCP head-of-line blocking on Wi-Fi).

use std::io::{self, Read, Write};
use crate::auth::{self, SessionKeys};
use crate::crypto;

pub const PROTOCOL_MAGIC: [u8; 4] = *b"RKVM";
pub const PROTOCOL_VERSION: u8 = 4;
pub const MAX_CLIPBOARD_BYTES: usize = 2 * 1024 * 1024; // 2 MiB text cap
pub const MAX_FILE_CHUNK_BYTES: usize = 64 * 1024; // 64 KiB interleaved streaming chunk
pub const MAX_FILE_TRANSFER_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB disk-backed streaming cap
/// High bit on `batch_id` marks an explicit Drag-and-Drop transfer -> extract straight to Desktop!
pub const FILE_BATCH_DROP_FLAG: u32 = 0x8000_0000;
pub const MAX_IMAGE_CLIP_BYTES: usize = 24 * 1024 * 1024; // 24 MiB screenshot/DIB cap
pub const MAX_SCREEN_FRAME_BYTES: usize = 16 * 1024 * 1024; // 16 MiB compressed screen frame cap
pub const MAX_AUDIO_FRAME_BYTES: usize = 16 * 1024; // 16 KiB PCM audio frame cap
pub const AUDIO_SAMPLE_RATE: u32 = 48_000;
pub const AUDIO_CHANNELS: u16 = 2;
/// 5 ms at 48 kHz stereo 16-bit PCM = 960 bytes payload -> 985-byte unfragmented encrypted UDP datagram!
pub const AUDIO_UDP_CHUNK_FRAMES: usize = 240;
pub const MAX_AUDIO_UDP_PAYLOAD: usize = 1400;
pub const VIDEO_CODEC_H264: u8 = 1;
#[allow(dead_code)]
pub const VIDEO_CODEC_HEVC: u8 = 2;
/// Lossless 4:4:4 BGRA dirty-tile refinement carried inside `VideoFrame` so the Viewer presents
/// razor-sharp text directly on the existing H.264 SwapChain with zero HWND rebuild or flash.
pub const VIDEO_CODEC_LOSSLESS_TILES: u8 = 3;
pub const SCREEN_QUALITY_ORIGINAL: u8 = 0;
pub const SCREEN_QUALITY_2K: u8 = 1;
pub const SCREEN_QUALITY_1K: u8 = 2;
pub const SCREEN_QUALITY_WAN_1080P: u8 = 3;
pub const SCREEN_QUALITY_WAN_720P: u8 = 4;
pub const SCREEN_QUALITY_WAN_1440P: u8 = 5;
pub const MAX_TEXT_INPUT_BYTES: usize = 4096;
pub const POWER_STATE_AWAKE: u8 = 0;
pub const POWER_STATE_DISPLAY_OFF: u8 = 1;
pub const POWER_STATE_SLEEPING: u8 = 2;

/// Capability flags carried in high bits (bits 1..=7) of `TAG_DEVICE_HELLO` (`bit 0 = is_wan`).
/// Older hosts (`v0.38.9`–`v0.40.24`) only inspect `flags & 1` and safely ignore these bits.
#[allow(dead_code)]
pub const CAP_REVERSE_INPUT: u8 = 0x02;
#[allow(dead_code)]
pub const CAP_REVERSE_SCREEN: u8 = 0x04;
#[allow(dead_code)]
pub const CAP_REVERSE_V1: u8 = CAP_REVERSE_INPUT | CAP_REVERSE_SCREEN;

/// Capability flags carried in `TAG_HOST_CAPS (34)` (Server -> Client).
#[allow(dead_code)]
pub const HOST_CAP_REVERSE_ENABLED: u8 = 0x01;
#[allow(dead_code)]
pub const HOST_CAP_REVERSE_SCREEN: u8 = 0x02;
#[allow(dead_code)]
pub const HOST_CAP_SELF_TRUSTED: u8 = 0x04;
#[allow(dead_code)]
pub const HOST_CAP_WAN_ALLOWED: u8 = 0x08;
#[allow(dead_code)]
pub const HOST_CAP_SVC_READY: u8 = 0x10;

/// Decision status values for `TAG_REVERSE_DECISION (36)`.
#[allow(dead_code)]
pub const REV_STATUS_PENDING: u8 = 0;
#[allow(dead_code)]
pub const REV_STATUS_APPROVED: u8 = 1;
#[allow(dead_code)]
pub const REV_STATUS_REJECTED: u8 = 2;

/// Grant kind values for `TAG_REVERSE_DECISION (36)`.
#[allow(dead_code)]
pub const REV_GRANT_NONE: u8 = 0;
#[allow(dead_code)]
pub const REV_GRANT_ONCE: u8 = 1;
#[allow(dead_code)]
pub const REV_GRANT_TIMED: u8 = 2;
#[allow(dead_code)]
pub const REV_GRANT_TRUSTED: u8 = 3;

/// Unified reverse-control rejection / termination reason codes (spec §3.4).
#[allow(dead_code)]
pub const REV_REASON_OK: u8 = 0;
#[allow(dead_code)]
pub const REV_REASON_REJECTED: u8 = 1;
#[allow(dead_code)]
pub const REV_REASON_TIMEOUT: u8 = 2;
#[allow(dead_code)]
pub const REV_REASON_BUSY: u8 = 3;
#[allow(dead_code)]
pub const REV_REASON_DISABLED: u8 = 4;
#[allow(dead_code)]
pub const REV_REASON_WAN_BLOCKED: u8 = 5;
#[allow(dead_code)]
pub const REV_REASON_LOCKSCREEN_BLOCKED: u8 = 6;
#[allow(dead_code)]
pub const REV_REASON_UNSUPPORTED: u8 = 7;
#[allow(dead_code)]
pub const REV_REASON_RATE_LIMITED: u8 = 8;
#[allow(dead_code)]
pub const REV_REASON_REVOKED_BY_HOST: u8 = 10;
#[allow(dead_code)]
pub const REV_REASON_REVOKED_BY_MOBILE: u8 = 11;
#[allow(dead_code)]
pub const REV_REASON_RELEASED_BY_CLIENT: u8 = 12;
#[allow(dead_code)]
pub const REV_REASON_EXPIRED: u8 = 13;
#[allow(dead_code)]
pub const REV_REASON_HEARTBEAT_TIMEOUT: u8 = 14;
#[allow(dead_code)]
pub const REV_REASON_CANCELLED_BY_CLIENT: u8 = 15;
#[allow(dead_code)]
pub const REV_REASON_DISCONNECTED: u8 = 16;

/// Status flags carried in `TAG_REVERSE_HOST_META (41)`.
#[allow(dead_code)]
pub const HOST_META_SECURE_DESK: u8 = 0x01;
#[allow(dead_code)]
pub const HOST_META_UIPI_WARN: u8 = 0x02;
#[allow(dead_code)]
pub const HOST_META_SVC_OK: u8 = 0x04;

/// Controlled privileged actions for `TAG_REVERSE_ACTION (42)`.
#[allow(dead_code)]
pub const REV_ACTION_SEND_SAS: u8 = 1;
#[allow(dead_code)]
pub const REV_ACTION_WAKE_DISPLAY: u8 = 2;

/// Operation codes for `TAG_TRUST_GRANT (43)`.
#[allow(dead_code)]
pub const TRUST_OP_REVOKE: u8 = 0;
#[allow(dead_code)]
pub const TRUST_OP_GRANT: u8 = 1;
#[allow(dead_code)]
pub const TRUST_TOKEN_LEN: usize = 32;
pub const MAX_HOST_MONITORS: usize = 8;

/// Volatile zeroization helper preventing the compiler from eliding secret scrubbing.
#[inline]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Non-`Copy`, non-`Clone` RAII wrapper for a 32-byte plaintext reverse-control `trust_token`.
/// Automatically scrubs its bytes via `write_volatile` + `compiler_fence` on `Drop`,
/// including on early `?` returns or channel drops, and redacts `Debug` output.
pub struct ZeroizingTrustToken([u8; TRUST_TOKEN_LEN]);

impl ZeroizingTrustToken {
    #[allow(dead_code)]
    pub fn zeroed() -> Self {
        Self([0u8; TRUST_TOKEN_LEN])
    }

    #[allow(dead_code)]
    pub fn as_bytes(&self) -> &[u8; TRUST_TOKEN_LEN] {
        &self.0
    }

    #[allow(dead_code)]
    pub fn as_bytes_mut(&mut self) -> &mut [u8; TRUST_TOKEN_LEN] {
        &mut self.0
    }
}

impl std::fmt::Debug for ZeroizingTrustToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ZeroizingTrustToken([REDACTED])")
    }
}

impl Drop for ZeroizingTrustToken {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

struct ZeroizeVec(Vec<u8>);

impl Drop for ZeroizeVec {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

fn write_trust_grant_raw<W: Write>(
    w: &mut W,
    grant: bool,
    scope: u8,
    host_id: &str,
    token_slice: Option<&[u8; TRUST_TOKEN_LEN]>,
) -> io::Result<()> {
    let clean_id = sanitize_device_field(host_id, MAX_DEVICE_ID_BYTES);
    let id_b = clean_id.as_bytes();
    let token_opt = if grant {
        let Some(tok) = token_slice else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TrustGrant(grant=true) requires 32-byte trust_token",
            ));
        };
        Some(tok)
    } else {
        None
    };
    let mut buf = ZeroizeVec(Vec::with_capacity(
        6 + id_b.len() + if token_opt.is_some() { TRUST_TOKEN_LEN } else { 0 },
    ));
    buf.0.push(TAG_TRUST_GRANT);
    buf.0.push(if grant { TRUST_OP_GRANT } else { TRUST_OP_REVOKE });
    buf.0.push(scope);
    buf.0.extend_from_slice(&(id_b.len() as u16).to_le_bytes());
    buf.0.extend_from_slice(id_b);
    match token_opt {
        Some(tok) => {
            buf.0.push(TRUST_TOKEN_LEN as u8);
            buf.0.extend_from_slice(tok);
        }
        None => buf.0.push(0),
    }
    w.write_all(&buf.0)
}

/// Write `TAG_TRUST_GRANT (43)` directly from a non-`Copy` [`ZeroizingTrustToken`],
/// scrubbing the temporary wire encoding buffer immediately on return or error.
#[allow(dead_code)]
pub fn write_trust_grant_secret<W: Write>(
    w: &mut W,
    grant: bool,
    scope: u8,
    host_id: &str,
    token: Option<&ZeroizingTrustToken>,
) -> io::Result<()> {
    write_trust_grant_raw(w, grant, scope, host_id, token.map(|t| t.as_bytes()))
}

/// Lightweight descriptor of a Host monitor sent in `TAG_REVERSE_HOST_META (41)`.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReverseHostMonitor {
    pub width: u16,
    pub height: u16,
    pub is_primary: bool,
}

/// Map a wire reverse reason code to its canonical JSON reason identifier (spec §3.4).
#[allow(dead_code)]
pub fn reverse_reason_str(code: u8) -> &'static str {
    match code {
        REV_REASON_OK => "ok",
        REV_REASON_REJECTED => "rejected",
        REV_REASON_TIMEOUT => "timeout",
        REV_REASON_BUSY => "busy",
        REV_REASON_DISABLED => "disabled",
        REV_REASON_WAN_BLOCKED => "wan_blocked",
        REV_REASON_LOCKSCREEN_BLOCKED => "lockscreen_blocked",
        REV_REASON_UNSUPPORTED => "unsupported",
        REV_REASON_RATE_LIMITED => "rate_limited",
        REV_REASON_REVOKED_BY_HOST => "revoked_by_host",
        REV_REASON_REVOKED_BY_MOBILE => "revoked_by_mobile",
        REV_REASON_RELEASED_BY_CLIENT => "released_by_client",
        REV_REASON_EXPIRED => "expired",
        REV_REASON_HEARTBEAT_TIMEOUT => "heartbeat_timeout",
        REV_REASON_CANCELLED_BY_CLIENT => "cancelled_by_client",
        REV_REASON_DISCONNECTED => "disconnected",
        _ => "rejected",
    }
}

/// Compute the session-bound HMAC-SHA256 proof required for passwordless `trusted_auto` reverse control:
/// `HMAC-SHA256(trust_token, "RKVM-REV-TRUST-v1:" || session_id_le || request_id_le || mode || device_id)`.
#[allow(dead_code)]
pub fn compute_reverse_trust_proof(
    trust_token: &[u8],
    session_id: u32,
    request_id: u32,
    mode: u8,
    device_id: &str,
) -> [u8; 32] {
    let clean_id = sanitize_device_field(device_id, MAX_DEVICE_ID_BYTES);
    let mut msg = Vec::with_capacity(18 + 4 + 4 + 1 + clean_id.len());
    msg.extend_from_slice(b"RKVM-REV-TRUST-v1:");
    msg.extend_from_slice(&session_id.to_le_bytes());
    msg.extend_from_slice(&request_id.to_le_bytes());
    msg.push(mode);
    msg.extend_from_slice(clean_id.as_bytes());
    auth::hmac_sha256(trust_token, &msg)
}

/// Which edge of the server (desktop) screen leads to the client (laptop).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ScreenEdge {
    Left = 0,
    Right = 1,
    Top = 2,
    Bottom = 3,
}

impl ScreenEdge {
    pub fn opposite(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
            Self::Top => Self::Bottom,
            Self::Bottom => Self::Top,
        }
    }

    pub fn from_u8(v: u8) -> io::Result<Self> {
        match v {
            0 => Ok(Self::Left),
            1 => Ok(Self::Right),
            2 => Ok(Self::Top),
            3 => Ok(Self::Bottom),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "invalid edge")),
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "left" | "l" => Ok(Self::Left),
            "right" | "r" => Ok(Self::Right),
            "top" | "up" | "t" => Ok(Self::Top),
            "bottom" | "down" | "b" => Ok(Self::Bottom),
            _ => Err(format!("invalid screen edge '{s}' (use left/right/top/bottom)")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Right => "right",
            Self::Top => "top",
            Self::Bottom => "bottom",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MouseButton {
    Left = 0,
    Right = 1,
    Middle = 2,
    X1 = 3,
    X2 = 4,
}

impl MouseButton {
    pub fn from_u8(v: u8) -> io::Result<Self> {
        match v {
            0 => Ok(Self::Left),
            1 => Ok(Self::Right),
            2 => Ok(Self::Middle),
            3 => Ok(Self::X1),
            4 => Ok(Self::X2),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "invalid mouse button")),
        }
    }
}

/// Reliable TCP messages (1-byte tag + fixed or length-prefixed payload).
#[derive(Debug, Clone, PartialEq)]
pub enum TcpMessage {
    /// Server -> Client: mouse enters laptop from `entry_edge` at normalized coordinate [0.0, 1.0].
    Enter { entry_edge: ScreenEdge, pos_ratio: f32 },
    /// Client -> Server: mouse returns to desktop along the shared edge at normalized [0.0, 1.0].
    Leave { pos_ratio: f32 },
    /// Server -> Client: fallback relative mouse move (used if UDP fast-path is disabled/unavailable).
    MouseMove { dx: i16, dy: i16 },
    /// Server -> Client: mouse button press or release.
    MouseButton { button: MouseButton, down: bool },
    /// Server -> Client: vertical or horizontal mouse wheel delta (Win32 WHEEL_DELTA units, ±120).
    MouseWheel { delta: i16, horizontal: bool },
    /// Server -> Client: keyboard event (vk, scancode, down, extended).
    KeyEvent {
        vk: u16,
        scan: u16,
        down: bool,
        extended: bool,
    },
    /// Bidirectional: UTF-8 clipboard text synchronization.
    ClipboardText(String),
    /// Bidirectional: release all currently held keys/buttons (safety reset).
    ReleaseAll,
    /// Heartbeat ping/pong with monotonic timestamp in microseconds.
    Ping(u64),
    Pong(u64),
    /// Server -> Client: tell client to send a UDP probe packet to server_udp_port so server learns NAT/port.
    UdpEnable { server_udp_port: u16 },
    /// Bidirectional chunked file/folder clipboard transfer (`CF_HDROP`).
    /// Starts a new batch: `top_entries` are the top-level file/folder names to place on receiver's clipboard.
    FileBatchStart {
        batch_id: u32,
        total_files: u32,
        total_bytes: u64,
        top_entries: Vec<String>,
    },
    /// Announces a single file within the active batch (relative POSIX-style path `a/b/file.exe`).
    FileEntryStart {
        batch_id: u32,
        rel_path: String,
        size: u64,
    },
    /// Streams up to 64 KiB of file payload (interleaved safely behind mouse/keyboard events).
    FileChunk { batch_id: u32, data: Vec<u8> },
    /// Commits the active file batch -> receiver places top-level paths onto Windows `CF_HDROP` clipboard!
    FileBatchEnd { batch_id: u32 },
    /// Bidirectional chunked screenshot/image clipboard transfer (`CF_DIB`).
    ImageStart { batch_id: u32, total_bytes: u32 },
    ImageChunk { batch_id: u32, data: Vec<u8> },
    ImageEnd { batch_id: u32 },
    /// Server -> Client: absolute virtual-desktop mouse coordinates (`0..=65535`) from Remote Desktop viewer.
    MouseAbs { norm_x: u16, norm_y: u16 },
    /// Server -> Client: start/stop remote desktop screen streaming, change quality, or request keyframe.
    /// `hide_remote_cursor`: optional explicit cursor visibility hint (bit 7 = present, bit 6 = hide);
    /// backward-compatible with older v0.38.9 clients that ignore bits 6..7.
    ScreenControl {
        enable: bool,
        max_fps: u8,
        full_refresh: bool,
        quality: u8,
        hide_remote_cursor: Option<bool>,
    },
    /// Client -> Server: LZ4-compressed dirty-tile screen frame update.
    ScreenFrame {
        seq: u32,
        width: u16,
        height: u16,
        keyframe: bool,
        data: Vec<u8>,
    },
    /// Server -> Client: acknowledges decoded screen frame sequence for zero-bufferbloat pacing.
    ScreenAck(u32),
    /// Client -> Server: active standard Windows cursor shape ID (`win32::CURSOR_SHAPE_*`).
    CursorShape(u8),
    /// Client -> Server: Pure-GPU hardware-encoded Annex-B video frame (`VIDEO_CODEC_H264` / `VIDEO_CODEC_HEVC`).
    VideoFrame {
        seq: u32,
        width: u16,
        height: u16,
        codec: u8,
        keyframe: bool,
        data: Vec<u8>,
    },
    /// Client -> Server: reports all physical Ethernet/Wi-Fi MAC addresses for zero-config Wake-on-LAN.
    WakeInfo { macs: Vec<[u8; 6]> },
    /// Server -> Client: wake monitor & exit Modern Standby display-off immediately.
    WakeUp,
    /// Client -> Server: notifies Host when laptop enters Display-Off / Sleep or wakes back up.
    PowerState(u8),
    /// Bidirectional: Server requests Laptop Privacy Blank Screen (black curtain + 0% backlight
    /// while keeping live remote desktop & control active); Client confirms actual state.
    BlankScreen(bool),
    /// Server -> Client: trigger built-in Laptop region screenshot overlay (`Ctrl+Alt+A`).
    TriggerSnip,
    /// Server -> Client: enable/disable Laptop WASAPI loopback system audio streaming.
    AudioControl(bool),
    /// Client -> Server: TCP fallback 48 kHz 16-bit stereo PCM audio chunk (when UDP is disabled).
    AudioFrame { seq: u32, pcm: Vec<u8> },
    /// Server -> Client: Unicode text injection (e.g. Chinese IME / phone keyboard input).
    TextInput(String),
    /// Client -> Server: identifies the laptop in the Multi-Device Hub (stable ID + display name + WAN flag + capability bits).
    DeviceHello {
        device_id: String,
        device_name: String,
        is_wan: bool,
        /// High 7 bits of `flags` (`CAP_REVERSE_INPUT`, `CAP_REVERSE_SCREEN`); 0 for legacy clients.
        caps: u8,
    },
    /// Server -> Client (`TAG_HOST_CAPS = 34`): strictly sent as the first encrypted frame to
    /// reverse-capable clients (and whenever host reverse policy changes).
    #[allow(dead_code)]
    HostCaps {
        flags: u8,
        policy: u8,
        monitor_count: u8,
        host_id: String,
        host_name: String,
    },
    /// Client -> Server (`TAG_REVERSE_REQ = 35`): request in-place reverse control of the Host Desktop.
    #[allow(dead_code)]
    ReverseReq {
        request_id: u32,
        mode: u8,
        preferred_edge: Option<ScreenEdge>,
        want_audio: bool,
        trust_proof: Option<[u8; 32]>,
    },
    /// Server -> Client (`TAG_REVERSE_DECISION = 36`): pending / approved / rejected decision.
    #[allow(dead_code)]
    ReverseDecision {
        request_id: u32,
        status: u8,
        reason: u8,
        granted_mode: u8,
        granted_kind: u8,
        lease_id: u64,
        ttl_sec: u32,
        return_edge: ScreenEdge,
    },
    /// Client -> Server (`TAG_REVERSE_ACTIVE_ACK = 37`): TCP FIFO fence opening C2S input gate
    /// and synchronizing the monotonic reverse mouse UDP sequence floor.
    #[allow(dead_code)]
    ReverseActiveAck {
        lease_id: u64,
        rev_mouse_seq_floor: u32,
    },
    /// Bidirectional (`TAG_REVERSE_REVOKE = 38`): revoke active lease, voluntarily return control,
    /// or cancel a pending request (`lease_id == 0`, matching `request_id`).
    #[allow(dead_code)]
    ReverseRevoke {
        lease_id: u64,
        request_id: u32,
        reason: u8,
    },
    /// Bidirectional (`TAG_REVERSE_HEARTBEAT = 39`): 500ms high-frequency reverse lease watchdog
    /// and remaining timed-lease countdown sync.
    #[allow(dead_code)]
    ReverseHeartbeat {
        lease_id: u64,
        seq: u32,
        remaining_sec: u32,
    },
    /// Client -> Server (`TAG_REVERSE_SCREEN_CTL = 40`): control Desktop screen stream, monitor,
    /// quality, and audio during an active `InputAndScreen` reverse lease.
    #[allow(dead_code)]
    ReverseScreenCtl {
        lease_id: u64,
        enable: bool,
        full_refresh: bool,
        quality: u8,
        want_audio: bool,
        max_fps: u8,
        monitor_idx: u8,
    },
    /// Server -> Client (`TAG_REVERSE_HOST_META = 41`): host monitor list + secure-desktop / UIPI flags.
    #[allow(dead_code)]
    ReverseHostMeta {
        lease_id: u64,
        active_monitor: u8,
        flags: u8,
        monitors: Vec<ReverseHostMonitor>,
    },
    /// Client -> Server (`TAG_REVERSE_ACTION = 42`): controlled privileged action (`SendSas` / `WakeDisplay`).
    #[allow(dead_code)]
    ReverseAction {
        lease_id: u64,
        action: u8,
    },
    /// Server -> Client (`TAG_TRUST_GRANT = 43`): grant or revoke a 32-byte per-device CSPRNG trust token.
    #[allow(dead_code)]
    TrustGrant {
        grant: bool,
        scope: u8,
        host_id: String,
        trust_token: Option<[u8; TRUST_TOKEN_LEN]>,
    },
}

const TAG_ENTER: u8 = 1;
const TAG_LEAVE: u8 = 2;
const TAG_MOUSE_MOVE: u8 = 3;
const TAG_MOUSE_BUTTON: u8 = 4;
const TAG_MOUSE_WHEEL: u8 = 5;
const TAG_KEY_EVENT: u8 = 6;
const TAG_CLIPBOARD_TEXT: u8 = 7;
const TAG_RELEASE_ALL: u8 = 8;
const TAG_PING: u8 = 9;
const TAG_PONG: u8 = 10;
const TAG_UDP_ENABLE: u8 = 11;
const TAG_FILE_BATCH_START: u8 = 12;
const TAG_FILE_ENTRY_START: u8 = 13;
const TAG_FILE_CHUNK: u8 = 14;
const TAG_FILE_BATCH_END: u8 = 15;
const TAG_IMAGE_START: u8 = 16;
const TAG_IMAGE_CHUNK: u8 = 17;
const TAG_IMAGE_END: u8 = 18;
const TAG_MOUSE_ABS: u8 = 19;
const TAG_SCREEN_CONTROL: u8 = 20;
const TAG_SCREEN_FRAME: u8 = 21;
const TAG_SCREEN_ACK: u8 = 22;
const TAG_CURSOR_SHAPE: u8 = 23;
const TAG_VIDEO_FRAME: u8 = 24;
const TAG_WAKE_INFO: u8 = 25;
const TAG_WAKE_UP: u8 = 26;
const TAG_POWER_STATE: u8 = 27;
const TAG_BLANK_SCREEN: u8 = 28;
const TAG_TRIGGER_SNIP: u8 = 29;
const TAG_AUDIO_CONTROL: u8 = 30;
const TAG_AUDIO_FRAME: u8 = 31;
const TAG_TEXT_INPUT: u8 = 32;
const TAG_DEVICE_HELLO: u8 = 33;
const TAG_HOST_CAPS: u8 = 34;
const TAG_REVERSE_REQ: u8 = 35;
const TAG_REVERSE_DECISION: u8 = 36;
const TAG_REVERSE_ACTIVE_ACK: u8 = 37;
const TAG_REVERSE_REVOKE: u8 = 38;
const TAG_REVERSE_HEARTBEAT: u8 = 39;
const TAG_REVERSE_SCREEN_CTL: u8 = 40;
const TAG_REVERSE_HOST_META: u8 = 41;
const TAG_REVERSE_ACTION: u8 = 42;
const TAG_TRUST_GRANT: u8 = 43;

const MAX_DEVICE_ID_BYTES: usize = 64;
const MAX_DEVICE_NAME_BYTES: usize = 96;

/// Strip control characters, trim whitespace, and truncate cleanly on a UTF-8 char boundary.
pub fn sanitize_device_field(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out.trim().to_string()
}

impl TcpMessage {
    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        match self {
            TcpMessage::Enter {
                entry_edge,
                pos_ratio,
            } => {
                let mut buf = [0u8; 6];
                buf[0] = TAG_ENTER;
                buf[1] = *entry_edge as u8;
                buf[2..6].copy_from_slice(&pos_ratio.to_le_bytes());
                w.write_all(&buf)
            }
            TcpMessage::Leave { pos_ratio } => {
                let mut buf = [0u8; 5];
                buf[0] = TAG_LEAVE;
                buf[1..5].copy_from_slice(&pos_ratio.to_le_bytes());
                w.write_all(&buf)
            }
            TcpMessage::MouseMove { dx, dy } => {
                let mut buf = [0u8; 5];
                buf[0] = TAG_MOUSE_MOVE;
                buf[1..3].copy_from_slice(&dx.to_le_bytes());
                buf[3..5].copy_from_slice(&dy.to_le_bytes());
                w.write_all(&buf)
            }
            TcpMessage::MouseButton { button, down } => {
                let buf = [TAG_MOUSE_BUTTON, *button as u8, u8::from(*down)];
                w.write_all(&buf)
            }
            TcpMessage::MouseWheel { delta, horizontal } => {
                let mut buf = [0u8; 4];
                buf[0] = TAG_MOUSE_WHEEL;
                buf[1..3].copy_from_slice(&delta.to_le_bytes());
                buf[3] = u8::from(*horizontal);
                w.write_all(&buf)
            }
            TcpMessage::KeyEvent {
                vk,
                scan,
                down,
                extended,
            } => {
                let mut buf = [0u8; 6];
                buf[0] = TAG_KEY_EVENT;
                buf[1..3].copy_from_slice(&vk.to_le_bytes());
                buf[3..5].copy_from_slice(&scan.to_le_bytes());
                buf[5] = u8::from(*down) | (u8::from(*extended) << 1);
                w.write_all(&buf)
            }
            TcpMessage::ClipboardText(text) => {
                let bytes = text.as_bytes();
                if bytes.len() > MAX_CLIPBOARD_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "clipboard exceeds 2 MiB limit",
                    ));
                }
                let mut hdr = [0u8; 5];
                hdr[0] = TAG_CLIPBOARD_TEXT;
                hdr[1..5].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
                w.write_all(&hdr)?;
                w.write_all(bytes)
            }
            TcpMessage::ReleaseAll => w.write_all(&[TAG_RELEASE_ALL]),
            TcpMessage::Ping(ts) => {
                let mut buf = [0u8; 9];
                buf[0] = TAG_PING;
                buf[1..9].copy_from_slice(&ts.to_le_bytes());
                w.write_all(&buf)
            }
            TcpMessage::Pong(ts) => {
                let mut buf = [0u8; 9];
                buf[0] = TAG_PONG;
                buf[1..9].copy_from_slice(&ts.to_le_bytes());
                w.write_all(&buf)
            }
            TcpMessage::UdpEnable { server_udp_port } => {
                let mut buf = [0u8; 3];
                buf[0] = TAG_UDP_ENABLE;
                buf[1..3].copy_from_slice(&server_udp_port.to_le_bytes());
                w.write_all(&buf)
            }
            TcpMessage::FileBatchStart {
                batch_id,
                total_files,
                total_bytes,
                top_entries,
            } => {
                let mut hdr = [0u8; 19];
                hdr[0] = TAG_FILE_BATCH_START;
                hdr[1..5].copy_from_slice(&batch_id.to_le_bytes());
                hdr[5..9].copy_from_slice(&total_files.to_le_bytes());
                hdr[9..17].copy_from_slice(&total_bytes.to_le_bytes());
                hdr[17..19].copy_from_slice(&(top_entries.len().min(4096) as u16).to_le_bytes());
                w.write_all(&hdr)?;
                for name in top_entries.iter().take(4096) {
                    let b = name.as_bytes();
                    w.write_all(&(b.len() as u16).to_le_bytes())?;
                    w.write_all(b)?;
                }
                Ok(())
            }
            TcpMessage::FileEntryStart {
                batch_id,
                rel_path,
                size,
            } => {
                let b = rel_path.as_bytes();
                let mut hdr = [0u8; 15];
                hdr[0] = TAG_FILE_ENTRY_START;
                hdr[1..5].copy_from_slice(&batch_id.to_le_bytes());
                hdr[5..13].copy_from_slice(&size.to_le_bytes());
                hdr[13..15].copy_from_slice(&(b.len() as u16).to_le_bytes());
                w.write_all(&hdr)?;
                w.write_all(b)
            }
            TcpMessage::FileChunk { batch_id, data } => {
                if data.len() > MAX_FILE_CHUNK_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "file chunk too large",
                    ));
                }
                let mut hdr = [0u8; 9];
                hdr[0] = TAG_FILE_CHUNK;
                hdr[1..5].copy_from_slice(&batch_id.to_le_bytes());
                hdr[5..9].copy_from_slice(&(data.len() as u32).to_le_bytes());
                w.write_all(&hdr)?;
                w.write_all(data)
            }
            TcpMessage::FileBatchEnd { batch_id } => {
                let mut buf = [0u8; 5];
                buf[0] = TAG_FILE_BATCH_END;
                buf[1..5].copy_from_slice(&batch_id.to_le_bytes());
                w.write_all(&buf)
            }
            TcpMessage::ImageStart {
                batch_id,
                total_bytes,
            } => {
                let mut buf = [0u8; 9];
                buf[0] = TAG_IMAGE_START;
                buf[1..5].copy_from_slice(&batch_id.to_le_bytes());
                buf[5..9].copy_from_slice(&total_bytes.to_le_bytes());
                w.write_all(&buf)
            }
            TcpMessage::ImageChunk { batch_id, data } => {
                if data.len() > MAX_FILE_CHUNK_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "image chunk too large",
                    ));
                }
                let mut hdr = [0u8; 9];
                hdr[0] = TAG_IMAGE_CHUNK;
                hdr[1..5].copy_from_slice(&batch_id.to_le_bytes());
                hdr[5..9].copy_from_slice(&(data.len() as u32).to_le_bytes());
                w.write_all(&hdr)?;
                w.write_all(data)
            }
            TcpMessage::ImageEnd { batch_id } => {
                let mut buf = [0u8; 5];
                buf[0] = TAG_IMAGE_END;
                buf[1..5].copy_from_slice(&batch_id.to_le_bytes());
                w.write_all(&buf)
            }
            TcpMessage::MouseAbs { norm_x, norm_y } => {
                let mut buf = [0u8; 5];
                buf[0] = TAG_MOUSE_ABS;
                buf[1..3].copy_from_slice(&norm_x.to_le_bytes());
                buf[3..5].copy_from_slice(&norm_y.to_le_bytes());
                w.write_all(&buf)
            }
            TcpMessage::ScreenControl {
                enable,
                max_fps,
                full_refresh,
                quality,
                hide_remote_cursor,
            } => {
                let mut flags =
                    u8::from(*enable) | (u8::from(*full_refresh) << 1) | ((*quality & 0x0F) << 2);
                if let Some(hide) = *hide_remote_cursor {
                    flags |= 0x80 | (u8::from(hide) << 6);
                }
                w.write_all(&[TAG_SCREEN_CONTROL, flags, *max_fps])
            }
            TcpMessage::ScreenFrame {
                seq,
                width,
                height,
                keyframe,
                data,
            } => {
                if data.len() > MAX_SCREEN_FRAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "screen frame exceeds 16 MiB cap",
                    ));
                }
                let mut hdr = [0u8; 14];
                hdr[0] = TAG_SCREEN_FRAME;
                hdr[1..5].copy_from_slice(&seq.to_le_bytes());
                hdr[5..7].copy_from_slice(&width.to_le_bytes());
                hdr[7..9].copy_from_slice(&height.to_le_bytes());
                hdr[9] = u8::from(*keyframe);
                hdr[10..14].copy_from_slice(&(data.len() as u32).to_le_bytes());
                w.write_all(&hdr)?;
                w.write_all(data)
            }
            TcpMessage::ScreenAck(seq) => {
                let mut buf = [0u8; 5];
                buf[0] = TAG_SCREEN_ACK;
                buf[1..5].copy_from_slice(&seq.to_le_bytes());
                w.write_all(&buf)
            }
            TcpMessage::CursorShape(shape) => w.write_all(&[TAG_CURSOR_SHAPE, *shape]),
            TcpMessage::VideoFrame {
                seq,
                width,
                height,
                codec,
                keyframe,
                data,
            } => {
                if data.len() > MAX_SCREEN_FRAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "video frame exceeds 16 MiB cap",
                    ));
                }
                let mut hdr = [0u8; 15];
                hdr[0] = TAG_VIDEO_FRAME;
                hdr[1..5].copy_from_slice(&seq.to_le_bytes());
                hdr[5..7].copy_from_slice(&width.to_le_bytes());
                hdr[7..9].copy_from_slice(&height.to_le_bytes());
                hdr[9] = *codec;
                hdr[10] = u8::from(*keyframe);
                hdr[11..15].copy_from_slice(&(data.len() as u32).to_le_bytes());
                w.write_all(&hdr)?;
                w.write_all(data)
            }
            TcpMessage::WakeInfo { macs } => {
                let count = macs.len().min(16) as u8;
                let mut buf = Vec::with_capacity(2 + count as usize * 6);
                buf.push(TAG_WAKE_INFO);
                buf.push(count);
                for m in macs.iter().take(count as usize) {
                    buf.extend_from_slice(m);
                }
                w.write_all(&buf)
            }
            TcpMessage::WakeUp => w.write_all(&[TAG_WAKE_UP]),
            TcpMessage::PowerState(st) => w.write_all(&[TAG_POWER_STATE, *st]),
            TcpMessage::BlankScreen(enabled) => w.write_all(&[TAG_BLANK_SCREEN, u8::from(*enabled)]),
            TcpMessage::TriggerSnip => w.write_all(&[TAG_TRIGGER_SNIP]),
            TcpMessage::AudioControl(enabled) => w.write_all(&[TAG_AUDIO_CONTROL, u8::from(*enabled)]),
            TcpMessage::AudioFrame { seq, pcm } => {
                if pcm.len() > MAX_AUDIO_FRAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "audio frame exceeds 16 KiB cap",
                    ));
                }
                let mut hdr = [0u8; 7];
                hdr[0] = TAG_AUDIO_FRAME;
                hdr[1..5].copy_from_slice(&seq.to_le_bytes());
                hdr[5..7].copy_from_slice(&(pcm.len() as u16).to_le_bytes());
                w.write_all(&hdr)?;
                w.write_all(pcm)
            }
            TcpMessage::TextInput(text) => {
                let bytes = text.as_bytes();
                if bytes.len() > MAX_TEXT_INPUT_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "text input exceeds 4 KiB cap",
                    ));
                }
                let mut hdr = [0u8; 3];
                hdr[0] = TAG_TEXT_INPUT;
                hdr[1..3].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
                w.write_all(&hdr)?;
                w.write_all(bytes)
            }
            TcpMessage::DeviceHello {
                device_id,
                device_name,
                is_wan,
                caps,
            } => {
                let clean_id = sanitize_device_field(device_id, MAX_DEVICE_ID_BYTES);
                let clean_name = sanitize_device_field(device_name, MAX_DEVICE_NAME_BYTES);
                let id_b = clean_id.as_bytes();
                let name_b = clean_name.as_bytes();
                let mut buf = Vec::with_capacity(6 + id_b.len() + name_b.len());
                buf.push(TAG_DEVICE_HELLO);
                buf.extend_from_slice(&(id_b.len() as u16).to_le_bytes());
                buf.extend_from_slice(id_b);
                buf.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
                buf.extend_from_slice(name_b);
                buf.push(u8::from(*is_wan) | (*caps & !0x01));
                w.write_all(&buf)
            }
            TcpMessage::HostCaps {
                flags,
                policy,
                monitor_count,
                host_id,
                host_name,
            } => {
                let clean_id = sanitize_device_field(host_id, MAX_DEVICE_ID_BYTES);
                let clean_name = sanitize_device_field(host_name, MAX_DEVICE_NAME_BYTES);
                let id_b = clean_id.as_bytes();
                let name_b = clean_name.as_bytes();
                let mut buf = Vec::with_capacity(8 + id_b.len() + name_b.len());
                buf.push(TAG_HOST_CAPS);
                buf.push(*flags);
                buf.push(*policy);
                buf.push(*monitor_count);
                buf.extend_from_slice(&(id_b.len() as u16).to_le_bytes());
                buf.extend_from_slice(id_b);
                buf.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
                buf.extend_from_slice(name_b);
                w.write_all(&buf)
            }
            TcpMessage::ReverseReq {
                request_id,
                mode,
                preferred_edge,
                want_audio,
                trust_proof,
            } => {
                if *request_id == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "reverse request_id must be non-zero",
                    ));
                }
                let mut buf = Vec::with_capacity(if trust_proof.is_some() { 41 } else { 9 });
                buf.push(TAG_REVERSE_REQ);
                buf.extend_from_slice(&request_id.to_le_bytes());
                buf.push(*mode);
                buf.push(preferred_edge.map(|e| e as u8).unwrap_or(0xFF));
                buf.push(u8::from(*want_audio));
                match trust_proof {
                    Some(proof) => {
                        buf.push(1);
                        buf.extend_from_slice(proof);
                    }
                    None => buf.push(0),
                }
                w.write_all(&buf)
            }
            TcpMessage::ReverseDecision {
                request_id,
                status,
                reason,
                granted_mode,
                granted_kind,
                lease_id,
                ttl_sec,
                return_edge,
            } => {
                let mut buf = [0u8; 22];
                buf[0] = TAG_REVERSE_DECISION;
                buf[1..5].copy_from_slice(&request_id.to_le_bytes());
                buf[5] = *status;
                buf[6] = *reason;
                buf[7] = *granted_mode;
                buf[8] = *granted_kind;
                buf[9..17].copy_from_slice(&lease_id.to_le_bytes());
                buf[17..21].copy_from_slice(&ttl_sec.to_le_bytes());
                buf[21] = *return_edge as u8;
                w.write_all(&buf)
            }
            TcpMessage::ReverseActiveAck {
                lease_id,
                rev_mouse_seq_floor,
            } => {
                let mut buf = [0u8; 13];
                buf[0] = TAG_REVERSE_ACTIVE_ACK;
                buf[1..9].copy_from_slice(&lease_id.to_le_bytes());
                buf[9..13].copy_from_slice(&rev_mouse_seq_floor.to_le_bytes());
                w.write_all(&buf)
            }
            TcpMessage::ReverseRevoke {
                lease_id,
                request_id,
                reason,
            } => {
                let mut buf = [0u8; 14];
                buf[0] = TAG_REVERSE_REVOKE;
                buf[1..9].copy_from_slice(&lease_id.to_le_bytes());
                buf[9..13].copy_from_slice(&request_id.to_le_bytes());
                buf[13] = *reason;
                w.write_all(&buf)
            }
            TcpMessage::ReverseHeartbeat {
                lease_id,
                seq,
                remaining_sec,
            } => {
                let mut buf = [0u8; 17];
                buf[0] = TAG_REVERSE_HEARTBEAT;
                buf[1..9].copy_from_slice(&lease_id.to_le_bytes());
                buf[9..13].copy_from_slice(&seq.to_le_bytes());
                buf[13..17].copy_from_slice(&remaining_sec.to_le_bytes());
                w.write_all(&buf)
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
                let flags = u8::from(*enable)
                    | (u8::from(*full_refresh) << 1)
                    | ((*quality & 0x0F) << 2)
                    | (u8::from(*want_audio) << 6);
                let mut buf = [0u8; 12];
                buf[0] = TAG_REVERSE_SCREEN_CTL;
                buf[1..9].copy_from_slice(&lease_id.to_le_bytes());
                buf[9] = flags;
                buf[10] = *max_fps;
                buf[11] = *monitor_idx;
                w.write_all(&buf)
            }
            TcpMessage::ReverseHostMeta {
                lease_id,
                active_monitor,
                flags,
                monitors,
            } => {
                let count = monitors.len().min(MAX_HOST_MONITORS) as u8;
                let mut buf = Vec::with_capacity(12 + count as usize * 5);
                buf.push(TAG_REVERSE_HOST_META);
                buf.extend_from_slice(&lease_id.to_le_bytes());
                buf.push(*active_monitor);
                buf.push(count);
                buf.push(*flags);
                for m in monitors.iter().take(count as usize) {
                    buf.extend_from_slice(&m.width.to_le_bytes());
                    buf.extend_from_slice(&m.height.to_le_bytes());
                    buf.push(u8::from(m.is_primary));
                }
                w.write_all(&buf)
            }
            TcpMessage::ReverseAction { lease_id, action } => {
                let mut buf = [0u8; 10];
                buf[0] = TAG_REVERSE_ACTION;
                buf[1..9].copy_from_slice(&lease_id.to_le_bytes());
                buf[9] = *action;
                w.write_all(&buf)
            }
            TcpMessage::TrustGrant {
                grant,
                scope,
                host_id,
                trust_token,
            } => write_trust_grant_raw(w, *grant, *scope, host_id, trust_token.as_ref()),
        }
    }

    pub fn read_from<R: Read>(r: &mut R) -> io::Result<Self> {
        let mut tag = [0u8; 1];
        r.read_exact(&mut tag)?;
        match tag[0] {
            TAG_ENTER => {
                let mut buf = [0u8; 5];
                r.read_exact(&mut buf)?;
                let entry_edge = ScreenEdge::from_u8(buf[0])?;
                let pos_ratio = f32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]).clamp(0.0, 1.0);
                Ok(TcpMessage::Enter {
                    entry_edge,
                    pos_ratio,
                })
            }
            TAG_LEAVE => {
                let mut buf = [0u8; 4];
                r.read_exact(&mut buf)?;
                let pos_ratio = f32::from_le_bytes(buf).clamp(0.0, 1.0);
                Ok(TcpMessage::Leave { pos_ratio })
            }
            TAG_MOUSE_MOVE => {
                let mut buf = [0u8; 4];
                r.read_exact(&mut buf)?;
                Ok(TcpMessage::MouseMove {
                    dx: i16::from_le_bytes([buf[0], buf[1]]),
                    dy: i16::from_le_bytes([buf[2], buf[3]]),
                })
            }
            TAG_MOUSE_BUTTON => {
                let mut buf = [0u8; 2];
                r.read_exact(&mut buf)?;
                Ok(TcpMessage::MouseButton {
                    button: MouseButton::from_u8(buf[0])?,
                    down: buf[1] != 0,
                })
            }
            TAG_MOUSE_WHEEL => {
                let mut buf = [0u8; 3];
                r.read_exact(&mut buf)?;
                Ok(TcpMessage::MouseWheel {
                    delta: i16::from_le_bytes([buf[0], buf[1]]),
                    horizontal: buf[2] != 0,
                })
            }
            TAG_KEY_EVENT => {
                let mut buf = [0u8; 5];
                r.read_exact(&mut buf)?;
                Ok(TcpMessage::KeyEvent {
                    vk: u16::from_le_bytes([buf[0], buf[1]]),
                    scan: u16::from_le_bytes([buf[2], buf[3]]),
                    down: (buf[4] & 1) != 0,
                    extended: (buf[4] & 2) != 0,
                })
            }
            TAG_CLIPBOARD_TEXT => {
                let mut len_buf = [0u8; 4];
                r.read_exact(&mut len_buf)?;
                let len = u32::from_le_bytes(len_buf) as usize;
                if len > MAX_CLIPBOARD_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "clipboard payload too large",
                    ));
                }
                let mut data = vec![0u8; len];
                r.read_exact(&mut data)?;
                let text = String::from_utf8(data)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf-8"))?;
                Ok(TcpMessage::ClipboardText(text))
            }
            TAG_RELEASE_ALL => Ok(TcpMessage::ReleaseAll),
            TAG_PING => {
                let mut buf = [0u8; 8];
                r.read_exact(&mut buf)?;
                Ok(TcpMessage::Ping(u64::from_le_bytes(buf)))
            }
            TAG_PONG => {
                let mut buf = [0u8; 8];
                r.read_exact(&mut buf)?;
                Ok(TcpMessage::Pong(u64::from_le_bytes(buf)))
            }
            TAG_UDP_ENABLE => {
                let mut buf = [0u8; 2];
                r.read_exact(&mut buf)?;
                Ok(TcpMessage::UdpEnable {
                    server_udp_port: u16::from_le_bytes(buf),
                })
            }
            TAG_FILE_BATCH_START => {
                let mut hdr = [0u8; 18];
                r.read_exact(&mut hdr)?;
                let batch_id = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let total_files = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                let total_bytes = u64::from_le_bytes([
                    hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
                ]);
                let top_count = u16::from_le_bytes([hdr[16], hdr[17]]) as usize;
                if total_bytes > MAX_FILE_TRANSFER_BYTES || top_count > 4096 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "file batch exceeds safety limit",
                    ));
                }
                let mut top_entries = Vec::with_capacity(top_count);
                for _ in 0..top_count {
                    let mut lb = [0u8; 2];
                    r.read_exact(&mut lb)?;
                    let len = u16::from_le_bytes(lb) as usize;
                    let mut nb = vec![0u8; len];
                    r.read_exact(&mut nb)?;
                    let s = String::from_utf8(nb)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf-8"))?;
                    top_entries.push(s);
                }
                Ok(TcpMessage::FileBatchStart {
                    batch_id,
                    total_files,
                    total_bytes,
                    top_entries,
                })
            }
            TAG_FILE_ENTRY_START => {
                let mut hdr = [0u8; 14];
                r.read_exact(&mut hdr)?;
                let batch_id = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let size = u64::from_le_bytes([
                    hdr[4], hdr[5], hdr[6], hdr[7], hdr[8], hdr[9], hdr[10], hdr[11],
                ]);
                let len = u16::from_le_bytes([hdr[12], hdr[13]]) as usize;
                if size > MAX_FILE_TRANSFER_BYTES || len == 0 || len > 4096 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid file entry header",
                    ));
                }
                let mut pb = vec![0u8; len];
                r.read_exact(&mut pb)?;
                let rel_path = String::from_utf8(pb)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf-8"))?;
                Ok(TcpMessage::FileEntryStart {
                    batch_id,
                    rel_path,
                    size,
                })
            }
            TAG_FILE_CHUNK => {
                let mut hdr = [0u8; 8];
                r.read_exact(&mut hdr)?;
                let batch_id = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
                if len > MAX_FILE_CHUNK_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "file chunk exceeds 64 KiB",
                    ));
                }
                let mut data = vec![0u8; len];
                r.read_exact(&mut data)?;
                Ok(TcpMessage::FileChunk { batch_id, data })
            }
            TAG_FILE_BATCH_END => {
                let mut b = [0u8; 4];
                r.read_exact(&mut b)?;
                Ok(TcpMessage::FileBatchEnd {
                    batch_id: u32::from_le_bytes(b),
                })
            }
            TAG_IMAGE_START => {
                let mut b = [0u8; 8];
                r.read_exact(&mut b)?;
                let batch_id = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let total_bytes = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
                if total_bytes as usize > MAX_IMAGE_CLIP_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "clipboard image exceeds limit",
                    ));
                }
                Ok(TcpMessage::ImageStart {
                    batch_id,
                    total_bytes,
                })
            }
            TAG_IMAGE_CHUNK => {
                let mut b = [0u8; 8];
                r.read_exact(&mut b)?;
                let batch_id = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let len = u32::from_le_bytes([b[4], b[5], b[6], b[7]]) as usize;
                if len > MAX_FILE_CHUNK_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "image chunk exceeds 64 KiB",
                    ));
                }
                let mut data = vec![0u8; len];
                r.read_exact(&mut data)?;
                Ok(TcpMessage::ImageChunk { batch_id, data })
            }
            TAG_IMAGE_END => {
                let mut b = [0u8; 4];
                r.read_exact(&mut b)?;
                Ok(TcpMessage::ImageEnd {
                    batch_id: u32::from_le_bytes(b),
                })
            }
            TAG_MOUSE_ABS => {
                let mut b = [0u8; 4];
                r.read_exact(&mut b)?;
                Ok(TcpMessage::MouseAbs {
                    norm_x: u16::from_le_bytes([b[0], b[1]]),
                    norm_y: u16::from_le_bytes([b[2], b[3]]),
                })
            }
            TAG_SCREEN_CONTROL => {
                let mut b = [0u8; 2];
                r.read_exact(&mut b)?;
                let hide_remote_cursor = if (b[0] & 0x80) != 0 {
                    Some((b[0] & 0x40) != 0)
                } else {
                    None
                };
                Ok(TcpMessage::ScreenControl {
                    enable: (b[0] & 1) != 0,
                    full_refresh: (b[0] & 2) != 0,
                    quality: (b[0] >> 2) & 0x0F,
                    max_fps: b[1],
                    hide_remote_cursor,
                })
            }
            TAG_SCREEN_FRAME => {
                let mut hdr = [0u8; 13];
                r.read_exact(&mut hdr)?;
                let seq = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let width = u16::from_le_bytes([hdr[4], hdr[5]]);
                let height = u16::from_le_bytes([hdr[6], hdr[7]]);
                let keyframe = hdr[8] != 0;
                let len = u32::from_le_bytes([hdr[9], hdr[10], hdr[11], hdr[12]]) as usize;
                if len > MAX_SCREEN_FRAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "screen frame exceeds 16 MiB cap",
                    ));
                }
                let mut data = vec![0u8; len];
                r.read_exact(&mut data)?;
                Ok(TcpMessage::ScreenFrame {
                    seq,
                    width,
                    height,
                    keyframe,
                    data,
                })
            }
            TAG_SCREEN_ACK => {
                let mut b = [0u8; 4];
                r.read_exact(&mut b)?;
                Ok(TcpMessage::ScreenAck(u32::from_le_bytes(b)))
            }
            TAG_CURSOR_SHAPE => {
                let mut b = [0u8; 1];
                r.read_exact(&mut b)?;
                Ok(TcpMessage::CursorShape(b[0]))
            }
            TAG_VIDEO_FRAME => {
                let mut hdr = [0u8; 14];
                r.read_exact(&mut hdr)?;
                let seq = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let width = u16::from_le_bytes([hdr[4], hdr[5]]);
                let height = u16::from_le_bytes([hdr[6], hdr[7]]);
                let codec = hdr[8];
                let keyframe = hdr[9] != 0;
                let len = u32::from_le_bytes([hdr[10], hdr[11], hdr[12], hdr[13]]) as usize;
                if len > MAX_SCREEN_FRAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "video frame exceeds 16 MiB cap",
                    ));
                }
                let mut data = vec![0u8; len];
                r.read_exact(&mut data)?;
                Ok(TcpMessage::VideoFrame {
                    seq,
                    width,
                    height,
                    codec,
                    keyframe,
                    data,
                })
            }
            TAG_WAKE_INFO => {
                let mut cnt = [0u8; 1];
                r.read_exact(&mut cnt)?;
                let count = cnt[0] as usize;
                if count > 16 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "too many MAC entries in WakeInfo",
                    ));
                }
                let mut raw = vec![0u8; count * 6];
                r.read_exact(&mut raw)?;
                let mut macs = Vec::with_capacity(count);
                for chunk in raw.chunks_exact(6) {
                    macs.push([chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5]]);
                }
                Ok(TcpMessage::WakeInfo { macs })
            }
            TAG_WAKE_UP => Ok(TcpMessage::WakeUp),
            TAG_POWER_STATE => {
                let mut b = [0u8; 1];
                r.read_exact(&mut b)?;
                Ok(TcpMessage::PowerState(b[0]))
            }
            TAG_BLANK_SCREEN => {
                let mut b = [0u8; 1];
                r.read_exact(&mut b)?;
                Ok(TcpMessage::BlankScreen(b[0] != 0))
            }
            TAG_TRIGGER_SNIP => Ok(TcpMessage::TriggerSnip),
            TAG_AUDIO_CONTROL => {
                let mut b = [0u8; 1];
                r.read_exact(&mut b)?;
                Ok(TcpMessage::AudioControl(b[0] != 0))
            }
            TAG_AUDIO_FRAME => {
                let mut hdr = [0u8; 6];
                r.read_exact(&mut hdr)?;
                let seq = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let len = u16::from_le_bytes([hdr[4], hdr[5]]) as usize;
                if len > MAX_AUDIO_FRAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "audio frame exceeds 16 KiB cap",
                    ));
                }
                let mut pcm = vec![0u8; len];
                r.read_exact(&mut pcm)?;
                Ok(TcpMessage::AudioFrame { seq, pcm })
            }
            TAG_TEXT_INPUT => {
                let mut lb = [0u8; 2];
                r.read_exact(&mut lb)?;
                let len = u16::from_le_bytes(lb) as usize;
                if len > MAX_TEXT_INPUT_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "text input exceeds 4 KiB cap",
                    ));
                }
                let mut raw = vec![0u8; len];
                r.read_exact(&mut raw)?;
                let text = String::from_utf8(raw)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf-8"))?;
                Ok(TcpMessage::TextInput(text))
            }
            TAG_DEVICE_HELLO => {
                let mut lb = [0u8; 2];
                r.read_exact(&mut lb)?;
                let id_len = u16::from_le_bytes(lb) as usize;
                if id_len > MAX_DEVICE_ID_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "device_id exceeds 64B cap",
                    ));
                }
                let mut id_raw = vec![0u8; id_len];
                if id_len > 0 {
                    r.read_exact(&mut id_raw)?;
                }
                let id_str = String::from_utf8(id_raw)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid device_id utf-8"))?;

                r.read_exact(&mut lb)?;
                let name_len = u16::from_le_bytes(lb) as usize;
                if name_len > MAX_DEVICE_NAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "device_name exceeds 96B cap",
                    ));
                }
                let mut name_raw = vec![0u8; name_len];
                if name_len > 0 {
                    r.read_exact(&mut name_raw)?;
                }
                let name_str = String::from_utf8(name_raw)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid device_name utf-8"))?;

                let mut fl = [0u8; 1];
                r.read_exact(&mut fl)?;
                Ok(TcpMessage::DeviceHello {
                    device_id: sanitize_device_field(&id_str, MAX_DEVICE_ID_BYTES),
                    device_name: sanitize_device_field(&name_str, MAX_DEVICE_NAME_BYTES),
                    is_wan: (fl[0] & 0x01) != 0,
                    caps: fl[0] & !0x01,
                })
            }
            TAG_HOST_CAPS => {
                let mut hdr = [0u8; 3];
                r.read_exact(&mut hdr)?;
                let mut lb = [0u8; 2];
                r.read_exact(&mut lb)?;
                let id_len = u16::from_le_bytes(lb) as usize;
                if id_len > MAX_DEVICE_ID_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "host_id exceeds 64B cap",
                    ));
                }
                let mut id_raw = vec![0u8; id_len];
                if id_len > 0 {
                    r.read_exact(&mut id_raw)?;
                }
                let host_id = String::from_utf8(id_raw)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid host_id utf-8"))?;

                r.read_exact(&mut lb)?;
                let name_len = u16::from_le_bytes(lb) as usize;
                if name_len > MAX_DEVICE_NAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "host_name exceeds 96B cap",
                    ));
                }
                let mut name_raw = vec![0u8; name_len];
                if name_len > 0 {
                    r.read_exact(&mut name_raw)?;
                }
                let host_name = String::from_utf8(name_raw)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid host_name utf-8"))?;

                Ok(TcpMessage::HostCaps {
                    flags: hdr[0],
                    policy: hdr[1],
                    monitor_count: hdr[2],
                    host_id: sanitize_device_field(&host_id, MAX_DEVICE_ID_BYTES),
                    host_name: sanitize_device_field(&host_name, MAX_DEVICE_NAME_BYTES),
                })
            }
            TAG_REVERSE_REQ => {
                let mut hdr = [0u8; 8];
                r.read_exact(&mut hdr)?;
                let request_id = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                if request_id == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reverse request_id cannot be zero",
                    ));
                }
                let mode = hdr[4];
                let preferred_edge = if hdr[5] == 0xFF {
                    None
                } else {
                    Some(ScreenEdge::from_u8(hdr[5])?)
                };
                let want_audio = (hdr[6] & 0x01) != 0;
                let trust_proof = match hdr[7] {
                    0 => None,
                    1 => {
                        let mut proof = [0u8; 32];
                        r.read_exact(&mut proof)?;
                        Some(proof)
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid trust_proof flag",
                        ));
                    }
                };
                Ok(TcpMessage::ReverseReq {
                    request_id,
                    mode,
                    preferred_edge,
                    want_audio,
                    trust_proof,
                })
            }
            TAG_REVERSE_DECISION => {
                let mut buf = [0u8; 21];
                r.read_exact(&mut buf)?;
                let request_id = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let status = buf[4];
                let reason = buf[5];
                let granted_mode = buf[6];
                let granted_kind = buf[7];
                let lease_id = u64::from_le_bytes([
                    buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
                ]);
                let ttl_sec = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
                let return_edge = ScreenEdge::from_u8(buf[20])?;
                Ok(TcpMessage::ReverseDecision {
                    request_id,
                    status,
                    reason,
                    granted_mode,
                    granted_kind,
                    lease_id,
                    ttl_sec,
                    return_edge,
                })
            }
            TAG_REVERSE_ACTIVE_ACK => {
                let mut buf = [0u8; 12];
                r.read_exact(&mut buf)?;
                let lease_id = u64::from_le_bytes([
                    buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                ]);
                let rev_mouse_seq_floor = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
                Ok(TcpMessage::ReverseActiveAck {
                    lease_id,
                    rev_mouse_seq_floor,
                })
            }
            TAG_REVERSE_REVOKE => {
                let mut buf = [0u8; 13];
                r.read_exact(&mut buf)?;
                let lease_id = u64::from_le_bytes([
                    buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                ]);
                let request_id = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
                let reason = buf[12];
                Ok(TcpMessage::ReverseRevoke {
                    lease_id,
                    request_id,
                    reason,
                })
            }
            TAG_REVERSE_HEARTBEAT => {
                let mut buf = [0u8; 16];
                r.read_exact(&mut buf)?;
                let lease_id = u64::from_le_bytes([
                    buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                ]);
                let seq = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
                let remaining_sec = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
                Ok(TcpMessage::ReverseHeartbeat {
                    lease_id,
                    seq,
                    remaining_sec,
                })
            }
            TAG_REVERSE_SCREEN_CTL => {
                let mut buf = [0u8; 11];
                r.read_exact(&mut buf)?;
                let lease_id = u64::from_le_bytes([
                    buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                ]);
                let flags = buf[8];
                Ok(TcpMessage::ReverseScreenCtl {
                    lease_id,
                    enable: (flags & 0x01) != 0,
                    full_refresh: (flags & 0x02) != 0,
                    quality: (flags >> 2) & 0x0F,
                    want_audio: (flags & 0x40) != 0,
                    max_fps: buf[9],
                    monitor_idx: buf[10],
                })
            }
            TAG_REVERSE_HOST_META => {
                let mut hdr = [0u8; 11];
                r.read_exact(&mut hdr)?;
                let lease_id = u64::from_le_bytes([
                    hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
                ]);
                let active_monitor = hdr[8];
                let count = hdr[9] as usize;
                let flags = hdr[10];
                if count > MAX_HOST_MONITORS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "monitor count exceeds cap",
                    ));
                }
                let mut monitors = Vec::with_capacity(count);
                for _ in 0..count {
                    let mut mb = [0u8; 5];
                    r.read_exact(&mut mb)?;
                    monitors.push(ReverseHostMonitor {
                        width: u16::from_le_bytes([mb[0], mb[1]]),
                        height: u16::from_le_bytes([mb[2], mb[3]]),
                        is_primary: mb[4] != 0,
                    });
                }
                Ok(TcpMessage::ReverseHostMeta {
                    lease_id,
                    active_monitor,
                    flags,
                    monitors,
                })
            }
            TAG_REVERSE_ACTION => {
                let mut buf = [0u8; 9];
                r.read_exact(&mut buf)?;
                let lease_id = u64::from_le_bytes([
                    buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                ]);
                Ok(TcpMessage::ReverseAction {
                    lease_id,
                    action: buf[8],
                })
            }
            TAG_TRUST_GRANT => {
                let mut hdr = [0u8; 4];
                r.read_exact(&mut hdr)?;
                let grant = match hdr[0] {
                    TRUST_OP_REVOKE => false,
                    TRUST_OP_GRANT => true,
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid trust_grant op",
                        ));
                    }
                };
                let scope = hdr[1];
                let id_len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
                if id_len > MAX_DEVICE_ID_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trust_grant host_id exceeds 64B cap",
                    ));
                }
                let mut id_raw = vec![0u8; id_len];
                if id_len > 0 {
                    r.read_exact(&mut id_raw)?;
                }
                let host_id = String::from_utf8(id_raw).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid trust_grant host_id utf-8")
                })?;
                let mut tlen = [0u8; 1];
                r.read_exact(&mut tlen)?;
                let trust_token = if grant {
                    if tlen[0] as usize != TRUST_TOKEN_LEN {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "trust_grant(grant) requires 32-byte token",
                        ));
                    }
                    let mut tok = ZeroizingTrustToken::zeroed();
                    r.read_exact(tok.as_bytes_mut())?;
                    Some(*tok.as_bytes())
                } else {
                    if tlen[0] != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "trust_grant(revoke) must carry 0-byte token",
                        ));
                    }
                    None
                };
                Ok(TcpMessage::TrustGrant {
                    grant,
                    scope,
                    host_id: sanitize_device_field(&host_id, MAX_DEVICE_ID_BYTES),
                    trust_token,
                })
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown message tag: {other}"),
            )),
        }
    }
}

/// Mutual challenge-response handshake over TCP (v4: binds hardware AES-256-GCM E2E encryption).
/// Returns `(session_id, SessionKeys)` on success.
pub fn server_handshake<S: Read + Write>(
    stream: &mut S,
    secret: &str,
) -> io::Result<(u32, SessionKeys)> {
    let server_nonce = auth::random_nonce();
    let session_id = u32::from_le_bytes([
        server_nonce[0],
        server_nonce[1],
        server_nonce[2],
        server_nonce[3],
    ]) | 1;

    // 1. Server -> Client: MAGIC(4) + VERSION(1) + SESSION_ID(4) + SERVER_NONCE(16) = 25 bytes
    let mut hello = [0u8; 25];
    hello[0..4].copy_from_slice(&PROTOCOL_MAGIC);
    hello[4] = PROTOCOL_VERSION;
    hello[5..9].copy_from_slice(&session_id.to_le_bytes());
    hello[9..25].copy_from_slice(&server_nonce);
    stream.write_all(&hello)?;
    stream.flush()?;

    // 2. Client -> Server: CLIENT_NONCE(16) + CLIENT_MAC(32) = 48 bytes
    let mut resp = [0u8; 48];
    stream.read_exact(&mut resp)?;
    let mut client_nonce = [0u8; 16];
    client_nonce.copy_from_slice(&resp[0..16]);
    let client_mac = &resp[16..48];

    let mut mac_input = Vec::with_capacity(4 + 16 + 16);
    mac_input.extend_from_slice(b"C2S4");
    mac_input.extend_from_slice(&server_nonce);
    mac_input.extend_from_slice(&client_nonce);
    let expected_mac = auth::hmac_sha256(secret.as_bytes(), &mac_input);

    if !auth::constant_time_eq(client_mac, &expected_mac) {
        let _ = stream.write_all(&[0u8; 33]);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "authentication failed: secret mismatch",
        ));
    }

    // 3. Server -> Client: OK(1) + SERVER_MAC(32) = 33 bytes
    let mut srv_input = Vec::with_capacity(4 + 16 + 16);
    srv_input.extend_from_slice(b"S2C4");
    srv_input.extend_from_slice(&client_nonce);
    srv_input.extend_from_slice(&server_nonce);
    let srv_mac = auth::hmac_sha256(secret.as_bytes(), &srv_input);

    let mut ack = [0u8; 33];
    ack[0] = 1;
    ack[1..33].copy_from_slice(&srv_mac);
    stream.write_all(&ack)?;
    stream.flush()?;

    let keys = auth::derive_session_keys(secret, &server_nonce, &client_nonce);
    Ok((session_id, keys))
}

pub fn client_handshake<S: Read + Write>(
    stream: &mut S,
    secret: &str,
) -> io::Result<(u32, SessionKeys)> {
    // 1. Read Server Hello
    let mut hello = [0u8; 25];
    stream.read_exact(&mut hello)?;
    if hello[0..4] != PROTOCOL_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "protocol magic mismatch: peer is not a RustKVM server",
        ));
    }
    if hello[4] != PROTOCOL_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("protocol version mismatch: server v{}, local v{}", hello[4], PROTOCOL_VERSION),
        ));
    }
    let session_id = u32::from_le_bytes([hello[5], hello[6], hello[7], hello[8]]);
    let mut server_nonce = [0u8; 16];
    server_nonce.copy_from_slice(&hello[9..25]);

    // 2. Send Client Nonce + MAC
    let client_nonce = auth::random_nonce();
    let mut mac_input = Vec::with_capacity(36);
    mac_input.extend_from_slice(b"C2S4");
    mac_input.extend_from_slice(&server_nonce);
    mac_input.extend_from_slice(&client_nonce);
    let client_mac = auth::hmac_sha256(secret.as_bytes(), &mac_input);

    let mut resp = [0u8; 48];
    resp[0..16].copy_from_slice(&client_nonce);
    resp[16..48].copy_from_slice(&client_mac);
    stream.write_all(&resp)?;
    stream.flush()?;

    // 3. Verify Server ACK + MAC
    let mut ack = [0u8; 33];
    stream.read_exact(&mut ack)?;
    if ack[0] != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "server rejected connection: check pairing secret on both devices",
        ));
    }
    let mut srv_input = Vec::with_capacity(36);
    srv_input.extend_from_slice(b"S2C4");
    srv_input.extend_from_slice(&client_nonce);
    srv_input.extend_from_slice(&server_nonce);
    let expected_srv_mac = auth::hmac_sha256(secret.as_bytes(), &srv_input);
    if !auth::constant_time_eq(&ack[1..33], &expected_srv_mac) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "server authentication check failed",
        ));
    }

    let keys = auth::derive_session_keys(secret, &server_nonce, &client_nonce);
    Ok((session_id, keys))
}

/// Encrypted UDP Fast-Path Packet (fixed 29 bytes, Hardware AES-256-GCM AEAD):
/// [0]      kind: 1 = MouseMove, 2 = Probe, 3 = MouseAbs (norm_x/norm_y), 4 = ScreenAck
/// [1..5]   session_id (u32 LE, AAD)
/// [5..9]   seq (u32 LE, AAD + nonce)
/// [9..13]  AES-256-GCM ciphertext of (dx: i16 LE, dy: i16 LE)
/// [13..29] 16-byte GCM AEAD tag over AAD=[0..9] + ciphertext=[9..13]
pub const UDP_PACKET_LEN: usize = 29;
pub const UDP_KIND_MOVE: u8 = 1;
pub const UDP_KIND_PROBE: u8 = 2;
pub const UDP_KIND_ABS: u8 = 3;
pub const UDP_KIND_SCREEN_ACK: u8 = 4;
pub const UDP_KIND_AUDIO: u8 = 5;
/// Reverse-control LAN UDP fast-path kinds (nonce byte 0 orthogonal to forward kinds 1..=5).
#[allow(dead_code)]
pub const UDP_KIND_REV_MOVE: u8 = 6;
#[allow(dead_code)]
pub const UDP_KIND_REV_ABS: u8 = 7;
#[allow(dead_code)]
pub const UDP_KIND_REV_SCREEN_ACK: u8 = 8;
#[allow(dead_code)]
pub const UDP_KIND_REV_AUDIO: u8 = 9;
/// Hard ceiling on per-session monotonic UDP sequence counters (fallback to TCP to guarantee zero AEAD nonce reuse).
#[allow(dead_code)]
pub const UDP_SEQ_SATURATION_LIMIT: u32 = u32::MAX - 1024;

#[inline]
pub fn encode_udp_screen_ack(
    session_id: u32,
    ack_seq: u32,
    udp_key: &crypto::Aes256GcmKey,
    udp_salt: &[u8; 3],
) -> [u8; UDP_PACKET_LEN] {
    encode_udp_packet(UDP_KIND_SCREEN_ACK, session_id, ack_seq, 0, 0, udp_key, udp_salt)
}

#[inline]
pub fn encode_udp_packet(
    kind: u8,
    session_id: u32,
    seq: u32,
    dx: i16,
    dy: i16,
    udp_key: &crypto::Aes256GcmKey,
    udp_salt: &[u8; 3],
) -> [u8; UDP_PACKET_LEN] {
    let mut buf = [0u8; UDP_PACKET_LEN];
    buf[0] = kind;
    buf[1..5].copy_from_slice(&session_id.to_le_bytes());
    buf[5..9].copy_from_slice(&seq.to_le_bytes());
    buf[9..11].copy_from_slice(&dx.to_le_bytes());
    buf[11..13].copy_from_slice(&dy.to_le_bytes());
    let nonce = SessionKeys::udp_nonce(udp_salt, kind, session_id, seq);
    let (aad, rest) = buf.split_at_mut(9);
    let (ct, tag_out) = rest.split_at_mut(4);
    let tag = udp_key.seal_in_place(&nonce, aad, ct);
    tag_out.copy_from_slice(&tag);
    buf
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpPacket {
    pub kind: u8,
    pub session_id: u32,
    pub seq: u32,
    pub dx: i16,
    pub dy: i16,
}

#[inline]
pub fn decode_udp_packet(
    buf: &[u8],
    expected_session_id: u32,
    udp_key: &crypto::Aes256GcmKey,
    udp_salt: &[u8; 3],
) -> Option<UdpPacket> {
    if buf.len() != UDP_PACKET_LEN {
        return None;
    }
    let session_id = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]);
    if session_id != expected_session_id {
        return None;
    }
    let kind = buf[0];
    let seq = u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]);
    let nonce = SessionKeys::udp_nonce(udp_salt, kind, session_id, seq);
    let mut payload = [buf[9], buf[10], buf[11], buf[12]];
    let tag: [u8; 16] = buf[13..29].try_into().ok()?;
    if !udp_key.open_in_place(&nonce, &buf[0..9], &mut payload, &tag) {
        return None;
    }
    Some(UdpPacket {
        kind,
        session_id,
        seq,
        dx: i16::from_le_bytes([payload[0], payload[1]]),
        dy: i16::from_le_bytes([payload[2], payload[3]]),
    })
}

/// Encrypted variable-length UDP audio datagram (AES-256-GCM AEAD, zero-alloc into `out`):
/// [0]       UDP_KIND_AUDIO (5, AAD)
/// [1..5]    session_id (u32 LE, AAD)
/// [5..9]    seq (u32 LE, AAD + nonce)
/// [9..9+N]  AES-256-GCM ciphertext of 48 kHz 16-bit stereo PCM (N <= 1400 bytes, unfragmented!)
/// [9+N..25+N] 16-byte GCM authentication tag
#[inline]
pub fn encode_udp_audio_packet(
    session_id: u32,
    seq: u32,
    pcm: &[u8],
    udp_key: &crypto::Aes256GcmKey,
    udp_salt: &[u8; 3],
    out: &mut Vec<u8>,
) -> bool {
    encode_udp_audio_packet_with_kind(
        UDP_KIND_AUDIO,
        session_id,
        seq,
        pcm,
        udp_key,
        udp_salt,
        out,
    )
}

/// Encrypt a variable-length PCM audio UDP datagram with explicit `kind` (`UDP_KIND_AUDIO` or `UDP_KIND_REV_AUDIO`).
#[inline]
pub fn encode_udp_audio_packet_with_kind(
    kind: u8,
    session_id: u32,
    seq: u32,
    pcm: &[u8],
    udp_key: &crypto::Aes256GcmKey,
    udp_salt: &[u8; 3],
    out: &mut Vec<u8>,
) -> bool {
    if pcm.is_empty() || pcm.len() > MAX_AUDIO_UDP_PAYLOAD || !pcm.len().is_multiple_of(4) {
        return false;
    }
    let total = 9 + pcm.len() + 16;
    out.clear();
    out.resize(total, 0);
    out[0] = kind;
    out[1..5].copy_from_slice(&session_id.to_le_bytes());
    out[5..9].copy_from_slice(&seq.to_le_bytes());
    out[9..9 + pcm.len()].copy_from_slice(pcm);
    let nonce = SessionKeys::udp_nonce(udp_salt, kind, session_id, seq);
    let (aad, rest) = out.split_at_mut(9);
    let (ct, tag_out) = rest.split_at_mut(pcm.len());
    let tag = udp_key.seal_in_place(&nonce, aad, ct);
    tag_out.copy_from_slice(&tag);
    true
}

/// Decrypt an incoming UDP audio datagram in-place (zero allocations). Returns `(seq, pcm_slice)`.
#[inline]
pub fn decode_udp_audio_packet<'a>(
    buf: &'a mut [u8],
    expected_session_id: u32,
    udp_key: &crypto::Aes256GcmKey,
    udp_salt: &[u8; 3],
) -> Option<(u32, &'a [u8])> {
    decode_udp_audio_packet_with_kind(
        buf,
        UDP_KIND_AUDIO,
        expected_session_id,
        udp_key,
        udp_salt,
    )
}

/// Decrypt an incoming UDP audio datagram in-place for an explicit `expected_kind`
/// (`UDP_KIND_AUDIO = 5` for C2S or `UDP_KIND_REV_AUDIO = 9` for S2C).
#[inline]
pub fn decode_udp_audio_packet_with_kind<'a>(
    buf: &'a mut [u8],
    expected_kind: u8,
    expected_session_id: u32,
    udp_key: &crypto::Aes256GcmKey,
    udp_salt: &[u8; 3],
) -> Option<(u32, &'a [u8])> {
    if buf.len() < 9 + 4 + 16 || buf.len() > 9 + MAX_AUDIO_UDP_PAYLOAD + 16 {
        return None;
    }
    if buf[0] != expected_kind {
        return None;
    }
    let session_id = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]);
    if session_id != expected_session_id {
        return None;
    }
    let seq = u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]);
    let pcm_len = buf.len() - 9 - 16;
    if !pcm_len.is_multiple_of(4) {
        return None;
    }
    let nonce = SessionKeys::udp_nonce(udp_salt, expected_kind, session_id, seq);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&buf[9 + pcm_len..]);
    let (aad, rest) = buf.split_at_mut(9);
    let ct = &mut rest[..pcm_len];
    if !udp_key.open_in_place(&nonce, aad, ct, &tag) {
        return None;
    }
    Some((seq, &buf[9..9 + pcm_len]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_tcp_message_roundtrip() {
        let msgs = vec![
            TcpMessage::Enter {
                entry_edge: ScreenEdge::Left,
                pos_ratio: 0.42,
            },
            TcpMessage::Leave { pos_ratio: 0.75 },
            TcpMessage::MouseMove { dx: -120, dy: 45 },
            TcpMessage::MouseButton {
                button: MouseButton::X1,
                down: true,
            },
            TcpMessage::MouseWheel {
                delta: -120,
                horizontal: false,
            },
            TcpMessage::KeyEvent {
                vk: 0x41,
                scan: 0x1E,
                down: true,
                extended: false,
            },
            TcpMessage::ClipboardText("你好 rust-kvm 🚀".to_string()),
            TcpMessage::ReleaseAll,
            TcpMessage::Ping(123456789),
            TcpMessage::Pong(987654321),
            TcpMessage::UdpEnable {
                server_udp_port: 24810,
            },
            TcpMessage::MouseAbs {
                norm_x: 32768,
                norm_y: 65535,
            },
            TcpMessage::ScreenControl {
                enable: true,
                max_fps: 60,
                full_refresh: true,
                quality: SCREEN_QUALITY_2K,
                hide_remote_cursor: None,
            },
            TcpMessage::ScreenFrame {
                seq: 42,
                width: 1920,
                height: 1080,
                keyframe: true,
                data: vec![1, 2, 3, 4, 5],
            },
            TcpMessage::ScreenAck(42),
            TcpMessage::CursorShape(11),
            TcpMessage::VideoFrame {
                seq: 77,
                width: 3840,
                height: 2160,
                codec: VIDEO_CODEC_H264,
                keyframe: true,
                data: vec![0, 0, 0, 1, 0x67, 0x64],
            },
            TcpMessage::VideoFrame {
                seq: 78,
                width: 3840,
                height: 2160,
                codec: VIDEO_CODEC_LOSSLESS_TILES,
                keyframe: false,
                data: vec![10, 0, 0, 0],
            },
            TcpMessage::WakeInfo {
                macs: vec![
                    [0x02, 0x00, 0x5E, 0x10, 0x00, 0x01],
                    [0x02, 0x00, 0x5E, 0x10, 0x00, 0x02],
                ],
            },
            TcpMessage::WakeUp,
            TcpMessage::PowerState(POWER_STATE_DISPLAY_OFF),
            TcpMessage::BlankScreen(true),
            TcpMessage::BlankScreen(false),
            TcpMessage::TriggerSnip,
            TcpMessage::AudioControl(true),
            TcpMessage::AudioControl(false),
            TcpMessage::AudioFrame {
                seq: 99,
                pcm: vec![0, 1, 2, 3, 4, 5, 6, 7],
            },
        ];

        let mut buf = Vec::new();
        for m in &msgs {
            m.write_to(&mut buf).unwrap();
        }
        let mut cursor = Cursor::new(buf);
        for expected in msgs {
            let decoded = TcpMessage::read_from(&mut cursor).unwrap();
            assert_eq!(decoded, expected);
        }
    }

    #[test]
    fn test_udp_packet_auth() {
        let key = crypto::Aes256GcmKey::new(&[0x5Au8; 32]);
        let salt = [0xA1, 0xB2, 0xC3];
        let mut pkt = encode_udp_packet(UDP_KIND_MOVE, 0x12345678, 99, -15, 30, &key, &salt);
        // Verify dx/dy are actually encrypted on the wire (not plaintext little-endian bytes!)
        assert_ne!(&pkt[9..11], &(-15i16).to_le_bytes());
        let decoded = decode_udp_packet(&pkt, 0x12345678, &key, &salt).unwrap();
        assert_eq!(decoded.dx, -15);
        assert_eq!(decoded.dy, 30);
        assert_eq!(decoded.seq, 99);

        // Tamper detection (ciphertext bit flip, header AAD bit flip, tag bit flip)
        pkt[9] ^= 0x01;
        assert!(decode_udp_packet(&pkt, 0x12345678, &key, &salt).is_none());
        pkt[9] ^= 0x01;
        pkt[5] ^= 0x01;
        assert!(decode_udp_packet(&pkt, 0x12345678, &key, &salt).is_none());

        // Fast UDP ScreenAck roundtrip
        let ack = encode_udp_screen_ack(0x12345678, 4242, &key, &salt);
        let ack_dec = decode_udp_packet(&ack, 0x12345678, &key, &salt).unwrap();
        assert_eq!(ack_dec.kind, UDP_KIND_SCREEN_ACK);
        assert_eq!(ack_dec.seq, 4242);

        // Variable-length encrypted UDP audio datagram roundtrip & tamper rejection
        let pcm = vec![0x34u8; AUDIO_UDP_CHUNK_FRAMES * 4];
        let mut wire = Vec::new();
        assert!(encode_udp_audio_packet(0x12345678, 7, &pcm, &key, &salt, &mut wire));
        assert_eq!(wire.len(), 9 + pcm.len() + 16);
        let mut rx = wire.clone();
        let (seq, dec_pcm) = decode_udp_audio_packet(&mut rx, 0x12345678, &key, &salt)
            .expect("valid encrypted UDP audio packet must decrypt");
        assert_eq!(seq, 7);
        assert_eq!(dec_pcm, pcm.as_slice());

        let mut tampered = wire.clone();
        tampered[20] ^= 0x80;
        assert!(
            decode_udp_audio_packet(&mut tampered, 0x12345678, &key, &salt).is_none(),
            "tampered UDP audio packet must be rejected"
        );
    }

    #[test]
    fn test_tcp_handshake_loopback_ok_and_reject() {
        use std::net::{TcpListener, TcpStream};
        use std::thread;

        // 1. Matching secret succeeds, derives identical directional SessionKeys, and exchanges encrypted TcpMessages!
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let (sid, keys) = server_handshake(&mut s, "super-secret-123").unwrap();
            let mut w = crypto::EncryptedWriter::new(
                s.try_clone().unwrap(),
                keys.s2c_tcp_key.clone(),
                keys.s2c_tcp_nonce_prefix,
            );
            let mut r = crypto::EncryptedReader::new(
                s,
                keys.c2s_tcp_key.clone(),
                keys.c2s_tcp_nonce_prefix,
            );
            TcpMessage::KeyEvent {
                vk: 0x41,
                scan: 0x1E,
                down: true,
                extended: false,
            }
            .write_to(&mut w)
            .unwrap();
            w.flush().unwrap();
            let reply = TcpMessage::read_from(&mut r).unwrap();
            assert_eq!(reply, TcpMessage::ClipboardText("top-secret-password".into()));
            (sid, keys)
        });
        let mut cli = TcpStream::connect(addr).unwrap();
        let (c_sid, c_keys) = client_handshake(&mut cli, "super-secret-123").unwrap();
        assert_ne!(c_keys.c2s_tcp_key, c_keys.s2c_tcp_key);
        assert_ne!(c_keys.c2s_udp_key, c_keys.s2c_udp_key);
        let mut cw = crypto::EncryptedWriter::new(
            cli.try_clone().unwrap(),
            c_keys.c2s_tcp_key.clone(),
            c_keys.c2s_tcp_nonce_prefix,
        );
        let mut cr = crypto::EncryptedReader::new(
            cli,
            c_keys.s2c_tcp_key.clone(),
            c_keys.s2c_tcp_nonce_prefix,
        );
        let from_srv = TcpMessage::read_from(&mut cr).unwrap();
        assert_eq!(
            from_srv,
            TcpMessage::KeyEvent {
                vk: 0x41,
                scan: 0x1E,
                down: true,
                extended: false,
            }
        );
        TcpMessage::ClipboardText("top-secret-password".into())
            .write_to(&mut cw)
            .unwrap();
        cw.flush().unwrap();
        let (s_sid, s_keys) = srv.join().unwrap();
        assert_eq!(c_sid, s_sid);
        assert_eq!(c_keys, s_keys);

        // 2. Wrong secret is rejected cleanly by both sides
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = thread::spawn(move || {
            let (mut s, _) = listener2.accept().unwrap();
            server_handshake(&mut s, "right-secret")
        });
        let mut cli2 = TcpStream::connect(addr2).unwrap();
        let c_res = client_handshake(&mut cli2, "wrong-secret");
        let s_res = srv2.join().unwrap();
        assert!(c_res.is_err());
        assert!(s_res.is_err());
    }

    #[test]
    fn test_wan_quality_and_unicode_text_input_roundtrip() {
        for q in [
            SCREEN_QUALITY_ORIGINAL,
            SCREEN_QUALITY_2K,
            SCREEN_QUALITY_1K,
            SCREEN_QUALITY_WAN_1080P,
            SCREEN_QUALITY_WAN_720P,
            SCREEN_QUALITY_WAN_1440P,
        ] {
            let msg = TcpMessage::ScreenControl {
                enable: true,
                max_fps: 60,
                full_refresh: true,
                quality: q,
                hide_remote_cursor: None,
            };
            let mut buf = Vec::new();
            msg.write_to(&mut buf).unwrap();
            let decoded = TcpMessage::read_from(&mut &buf[..]).unwrap();
            assert_eq!(decoded, msg);
        }

        let txt = TcpMessage::TextInput("你好 RustKVM 手机远控！🚀".to_string());
        let mut buf = Vec::new();
        txt.write_to(&mut buf).unwrap();
        let decoded = TcpMessage::read_from(&mut &buf[..]).unwrap();
        assert_eq!(decoded, txt);
    }

    #[test]
    fn test_device_hello_roundtrip_and_sanitization() {
        let wan_msg = TcpMessage::DeviceHello {
            device_id: "a1b2c3d4e5f6".to_string(),
            device_name: "办公本-ThinkPad".to_string(),
            is_wan: true,
            caps: CAP_REVERSE_V1,
        };
        let mut buf = Vec::new();
        wan_msg.write_to(&mut buf).unwrap();
        assert_eq!(TcpMessage::read_from(&mut &buf[..]).unwrap(), wan_msg);
        // Legacy v0.39..v0.40 host checks `(last_byte & 1) != 0` and ignores bits 1..=7
        assert_eq!(*buf.last().unwrap() & 1, 1);

        let lan_msg = TcpMessage::DeviceHello {
            device_id: "ff0011223344".to_string(),
            device_name: "Workstation\r\n17\t".to_string(),
            is_wan: false,
            caps: CAP_REVERSE_INPUT,
        };
        buf.clear();
        lan_msg.write_to(&mut buf).unwrap();
        let decoded = TcpMessage::read_from(&mut &buf[..]).unwrap();
        assert_eq!(
            decoded,
            TcpMessage::DeviceHello {
                device_id: "ff0011223344".to_string(),
                device_name: "Workstation17".to_string(),
                is_wan: false,
                caps: CAP_REVERSE_INPUT,
            }
        );

        // Legacy v0.40.24 client wire payload (flags = 0x00, no capability bits)
        let mut legacy_wire = Vec::new();
        legacy_wire.push(TAG_DEVICE_HELLO);
        legacy_wire.extend_from_slice(&(4u16).to_le_bytes());
        legacy_wire.extend_from_slice(b"old1");
        legacy_wire.extend_from_slice(&(6u16).to_le_bytes());
        legacy_wire.extend_from_slice(b"Legacy");
        legacy_wire.push(0x00);
        assert_eq!(
            TcpMessage::read_from(&mut &legacy_wire[..]).unwrap(),
            TcpMessage::DeviceHello {
                device_id: "old1".to_string(),
                device_name: "Legacy".to_string(),
                is_wan: false,
                caps: 0,
            }
        );

        let long_msg = TcpMessage::DeviceHello {
            device_id: "x".repeat(120),
            device_name: "测".repeat(80),
            is_wan: true,
            caps: CAP_REVERSE_V1,
        };
        buf.clear();
        long_msg.write_to(&mut buf).unwrap();
        match TcpMessage::read_from(&mut &buf[..]).unwrap() {
            TcpMessage::DeviceHello {
                device_id,
                device_name,
                is_wan,
                caps,
            } => {
                assert!(device_id.len() <= 64);
                assert!(device_name.len() <= 96);
                assert!(is_wan);
                assert_eq!(caps, CAP_REVERSE_V1);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn test_reverse_control_tags_34_to_43_roundtrip_and_guards() {
        let token = [0x42u8; TRUST_TOKEN_LEN];
        let proof = compute_reverse_trust_proof(&token, 0x1122_3344, 7, 2, "a1b2c3d4e5f6");
        // Proof must change when any bound field changes
        assert_ne!(
            proof,
            compute_reverse_trust_proof(&token, 0x1122_3345, 7, 2, "a1b2c3d4e5f6")
        );
        assert_ne!(
            proof,
            compute_reverse_trust_proof(&token, 0x1122_3344, 8, 2, "a1b2c3d4e5f6")
        );
        assert_ne!(
            proof,
            compute_reverse_trust_proof(&token, 0x1122_3344, 7, 1, "a1b2c3d4e5f6")
        );
        assert_ne!(
            proof,
            compute_reverse_trust_proof(&token, 0x1122_3344, 7, 2, "other-device")
        );

        let samples = vec![
            TcpMessage::HostCaps {
                flags: HOST_CAP_REVERSE_ENABLED
                    | HOST_CAP_REVERSE_SCREEN
                    | HOST_CAP_SELF_TRUSTED
                    | HOST_CAP_SVC_READY,
                policy: 2,
                monitor_count: 2,
                host_id: "host12345678".to_string(),
                host_name: "Desktop-4090".to_string(),
            },
            TcpMessage::ReverseReq {
                request_id: 1,
                mode: 1,
                preferred_edge: Some(ScreenEdge::Left),
                want_audio: false,
                trust_proof: None,
            },
            TcpMessage::ReverseReq {
                request_id: 42,
                mode: 2,
                preferred_edge: None,
                want_audio: true,
                trust_proof: Some(proof),
            },
            TcpMessage::ReverseDecision {
                request_id: 42,
                status: REV_STATUS_APPROVED,
                reason: REV_REASON_OK,
                granted_mode: 2,
                granted_kind: REV_GRANT_TIMED,
                lease_id: 0x00A1_B2C3_D4E5_F607,
                ttl_sec: 1800,
                return_edge: ScreenEdge::Right,
            },
            TcpMessage::ReverseActiveAck {
                lease_id: 0x00A1_B2C3_D4E5_F607,
                rev_mouse_seq_floor: 12345,
            },
            TcpMessage::ReverseRevoke {
                lease_id: 0x00A1_B2C3_D4E5_F607,
                request_id: 0,
                reason: REV_REASON_REVOKED_BY_HOST,
            },
            TcpMessage::ReverseHeartbeat {
                lease_id: 0x00A1_B2C3_D4E5_F607,
                seq: 99,
                remaining_sec: 1740,
            },
            TcpMessage::ReverseScreenCtl {
                lease_id: 0x00A1_B2C3_D4E5_F607,
                enable: true,
                full_refresh: true,
                quality: SCREEN_QUALITY_WAN_1080P,
                want_audio: true,
                max_fps: 60,
                monitor_idx: 1,
            },
            TcpMessage::ReverseHostMeta {
                lease_id: 0x00A1_B2C3_D4E5_F607,
                active_monitor: 0,
                flags: HOST_META_SECURE_DESK | HOST_META_SVC_OK,
                monitors: vec![
                    ReverseHostMonitor {
                        width: 3840,
                        height: 2160,
                        is_primary: true,
                    },
                    ReverseHostMonitor {
                        width: 2560,
                        height: 1440,
                        is_primary: false,
                    },
                ],
            },
            TcpMessage::ReverseAction {
                lease_id: 0x00A1_B2C3_D4E5_F607,
                action: REV_ACTION_SEND_SAS,
            },
            TcpMessage::TrustGrant {
                grant: true,
                scope: 2,
                host_id: "host12345678".to_string(),
                trust_token: Some(token),
            },
            TcpMessage::TrustGrant {
                grant: false,
                scope: 0,
                host_id: "host12345678".to_string(),
                trust_token: None,
            },
        ];

        for msg in samples {
            let mut buf = Vec::new();
            msg.write_to(&mut buf).unwrap();
            let decoded = TcpMessage::read_from(&mut &buf[..]).unwrap();
            assert_eq!(decoded, msg);
        }

        // Security guards: zero request_id and malformed TrustGrant must fail cleanly
        let bad_req = TcpMessage::ReverseReq {
            request_id: 0,
            mode: 1,
            preferred_edge: None,
            want_audio: false,
            trust_proof: None,
        };
        assert!(bad_req.write_to(&mut Vec::new()).is_err());

        let bad_grant = TcpMessage::TrustGrant {
            grant: true,
            scope: 1,
            host_id: "h1".to_string(),
            trust_token: None,
        };
        assert!(bad_grant.write_to(&mut Vec::new()).is_err());

        // Malformed wire TrustGrant (op=Revoke with non-zero token_len) must be rejected
        let bad_wire = [TAG_TRUST_GRANT, TRUST_OP_REVOKE, 0, 2, 0, b'h', b'1', 32];
        assert!(TcpMessage::read_from(&mut &bad_wire[..]).is_err());

        assert_eq!(reverse_reason_str(REV_REASON_LOCKSCREEN_BLOCKED), "lockscreen_blocked");
        assert_eq!(reverse_reason_str(REV_REASON_REVOKED_BY_MOBILE), "revoked_by_mobile");
    }

    #[test]
    fn test_reverse_udp_mouse_and_audio_domain_isolation() {
        let keys = auth::derive_session_keys("my-secret", &[1u8; 16], &[2u8; 16]);
        let sid = 0x55AA_1235;

        // C2S reverse mouse move/abs use c2s_udp_key + kinds 6/7
        let mv = encode_udp_packet(
            UDP_KIND_REV_MOVE,
            sid,
            10,
            -12,
            24,
            &keys.c2s_udp_key,
            &keys.c2s_udp_salt,
        );
        let dec_mv = decode_udp_packet(&mv, sid, &keys.c2s_udp_key, &keys.c2s_udp_salt).unwrap();
        assert_eq!(dec_mv.kind, UDP_KIND_REV_MOVE);
        assert_eq!((dec_mv.dx, dec_mv.dy), (-12, 24));
        // Wrong direction key must reject
        assert!(decode_udp_packet(&mv, sid, &keys.s2c_udp_key, &keys.s2c_udp_salt).is_none());

        // S2C reverse audio uses s2c_udp_key + UDP_KIND_REV_AUDIO (9)
        let pcm = vec![0x34u8; 960];
        let mut wire = Vec::new();
        assert!(encode_udp_audio_packet_with_kind(
            UDP_KIND_REV_AUDIO,
            sid,
            77,
            &pcm,
            &keys.s2c_udp_key,
            &keys.s2c_udp_salt,
            &mut wire,
        ));
        assert_eq!(wire[0], UDP_KIND_REV_AUDIO);
        // Forward audio decoder (expects kind 5) must reject reverse audio (kind 9)
        let mut wrong_kind = wire.clone();
        assert!(decode_udp_audio_packet(
            &mut wrong_kind,
            sid,
            &keys.s2c_udp_key,
            &keys.s2c_udp_salt
        )
        .is_none());
        // Reverse audio decoder succeeds cleanly
        let (seq, dec_pcm) = decode_udp_audio_packet_with_kind(
            &mut wire,
            UDP_KIND_REV_AUDIO,
            sid,
            &keys.s2c_udp_key,
            &keys.s2c_udp_salt,
        )
        .unwrap();
        assert_eq!(seq, 77);
        assert_eq!(dec_pcm, pcm.as_slice());
    }

    #[test]
    fn test_v0389_legacy_handshake_and_encrypted_stream_compatibility() {
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let secret = "compat-secret-2026";

        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let (sid, keys) = server_handshake(&mut s, secret).unwrap();
            let mut r = crypto::EncryptedReader::new(
                s.try_clone().unwrap(),
                keys.c2s_tcp_key.clone(),
                keys.c2s_tcp_nonce_prefix,
            );
            let mut w = crypto::EncryptedWriter::new(
                s,
                keys.s2c_tcp_key.clone(),
                keys.s2c_tcp_nonce_prefix,
            );
            // Legacy v0.38.9 client sends WakeInfo directly without DeviceHello
            let first = TcpMessage::read_from(&mut r).unwrap();
            assert_eq!(
                first,
                TcpMessage::WakeInfo {
                    macs: vec![[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]]
                }
            );
            // Server sends only legacy-safe Ping (never Tag >= 34 to legacy client)
            TcpMessage::Ping(sid as u64).write_to(&mut w).unwrap();
            w.flush().unwrap();
        });

        let mut c = TcpStream::connect(addr).unwrap();
        let (sid, keys) = client_handshake(&mut c, secret).unwrap();
        let mut w = crypto::EncryptedWriter::new(
            c.try_clone().unwrap(),
            keys.c2s_tcp_key.clone(),
            keys.c2s_tcp_nonce_prefix,
        );
        let mut r = crypto::EncryptedReader::new(
            c,
            keys.s2c_tcp_key.clone(),
            keys.s2c_tcp_nonce_prefix,
        );
        TcpMessage::WakeInfo {
            macs: vec![[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]],
        }
        .write_to(&mut w)
        .unwrap();
        w.flush().unwrap();
        assert_eq!(TcpMessage::read_from(&mut r).unwrap(), TcpMessage::Ping(sid as u64));
        srv.join().unwrap();
    }

    #[test]
    fn test_screen_control_cursor_hint_bits() {
        for hint in [None, Some(true), Some(false)] {
            let msg = TcpMessage::ScreenControl {
                enable: true,
                max_fps: 60,
                full_refresh: true,
                quality: SCREEN_QUALITY_WAN_1080P,
                hide_remote_cursor: hint,
            };
            let mut buf = Vec::new();
            msg.write_to(&mut buf).unwrap();
            assert_eq!(TcpMessage::read_from(&mut &buf[..]).unwrap(), msg);
        }

        // Legacy v0.38.9 wire format: tag=20, flags=0x0D (enable=1, full=0, quality=3, bits6..7=0), fps=60
        let legacy = [20u8, 0x0D, 60];
        let decoded = TcpMessage::read_from(&mut &legacy[..]).unwrap();
        assert_eq!(
            decoded,
            TcpMessage::ScreenControl {
                enable: true,
                max_fps: 60,
                full_refresh: false,
                quality: SCREEN_QUALITY_WAN_1080P,
                hide_remote_cursor: None,
            }
        );
    }

    #[test]
    fn test_zeroizing_trust_token_redacted_debug_and_wire_write_roundtrip() {
        let mut tok = ZeroizingTrustToken::zeroed();
        tok.as_bytes_mut().copy_from_slice(&[0x5Au8; TRUST_TOKEN_LEN]);
        let dbg = format!("{tok:?}");
        assert!(dbg.contains("REDACTED"));
        assert!(!dbg.contains("90"));

        let mut wire = Vec::new();
        write_trust_grant_secret(&mut wire, true, 2, "host-abc", Some(&tok)).unwrap();
        let parsed = TcpMessage::read_from(&mut &wire[..]).unwrap();
        assert_eq!(
            parsed,
            TcpMessage::TrustGrant {
                grant: true,
                scope: 2,
                host_id: "host-abc".to_string(),
                trust_token: Some([0x5Au8; TRUST_TOKEN_LEN]),
            }
        );
        // Zeroize helper scrubs slice cleanly
        zeroize_bytes(&mut wire);
        assert!(wire.iter().all(|&b| b == 0));
    }
}
