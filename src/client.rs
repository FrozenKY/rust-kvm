//! Client (Controlled / Laptop) implementation.
//!
//! Supports direct IP fast-connect with automatic LAN active-probe discovery fallback,
//! mutual HMAC authentication, UDP fast-path mouse moves, stuck-key protection,
//! and clean cancellable Start/Stop for the native GUI.

use std::collections::HashSet;
use std::io::{self, Cursor, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicIsize, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::audio;
use crate::auth;
use crate::config;
use crate::crypto::{self, EncryptedReader, EncryptedWriter};
use crate::discovery;

type ClientTcpWriter = EncryptedWriter<TcpStream>;
use crate::dxgi::{DxgiCapturer, DxgiStep};
use crate::events::{EventSink, StatusLevel};
use crate::hw_enc::{HwCaptureStep, HwH264Streamer};
use crate::i18n::{is_zh, tr};
use crate::privacy::PrivacyController;
use crate::protocol::{
    self, CAP_REVERSE_V1, HOST_CAP_REVERSE_ENABLED, HOST_CAP_REVERSE_SCREEN,
    HOST_CAP_SELF_TRUSTED, HOST_CAP_SVC_READY, HOST_CAP_WAN_ALLOWED, HOST_META_SECURE_DESK,
    HOST_META_SVC_OK, HOST_META_UIPI_WARN, MouseButton, REV_ACTION_SEND_SAS,
    REV_ACTION_WAKE_DISPLAY, REV_GRANT_NONE, REV_GRANT_TIMED, REV_REASON_CANCELLED_BY_CLIENT,
    REV_REASON_DISCONNECTED, REV_REASON_EXPIRED, REV_REASON_HEARTBEAT_TIMEOUT, REV_REASON_OK,
    REV_REASON_RATE_LIMITED, REV_REASON_RELEASED_BY_CLIENT, REV_REASON_TIMEOUT,
    REV_STATUS_APPROVED, REV_STATUS_PENDING, REV_STATUS_REJECTED, ReverseHostMonitor,
    SCREEN_QUALITY_ORIGINAL, SCREEN_QUALITY_WAN_1080P,
    ScreenEdge, TRUST_TOKEN_LEN, TcpMessage, UDP_KIND_ABS, UDP_KIND_MOVE, UDP_KIND_PROBE,
    UDP_KIND_REV_ABS, UDP_KIND_REV_AUDIO, UDP_KIND_REV_MOVE, UDP_KIND_REV_SCREEN_ACK,
    UDP_KIND_SCREEN_ACK, UDP_SEQ_SATURATION_LIMIT, VIDEO_CODEC_H264, VIDEO_CODEC_LOSSLESS_TILES,
};
use crate::screen::TileEncoder;
use crate::service::{
    self, SystemClientIpc, SystemClientIpcClient, SystemClientIpcCommand, SystemClientIpcEvent,
    SystemClientStreamSubscriber,
};
use crate::snip;
use crate::transfer::{self, ClipboardPayload, IncomingTransfer};
use crate::win32;

pub const DEFAULT_WAN_PORT: u16 = 24812;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEndpoint {
    pub host: String,
    pub port: u16,
    pub use_wan_mux: bool,
    pub force_wan_only: bool,
}

pub fn parse_server_endpoint(raw: &str, default_port: u16) -> Result<ParsedEndpoint, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(tr("empty server address", "服务器地址为空").to_string());
    }

    let (forced_scheme, body) = if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("wan://")
    {
        (Some(true), &trimmed[6..])
    } else if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("lan://") {
        (Some(false), &trimmed[6..])
    } else {
        (None, trimmed)
    };

    let body = body.trim().trim_end_matches('/');
    if body.is_empty() || body.chars().any(char::is_whitespace) {
        return Err(if is_zh() {
            format!("无效的服务器地址: {raw}")
        } else {
            format!("invalid server address: {raw}")
        });
    }

    let (host_str, explicit_port): (&str, Option<u16>) = if let Some(rest) = body.strip_prefix('[')
    {
        let Some(end) = rest.find(']') else {
            return Err(if is_zh() {
                format!("无效的 IPv6 服务器地址: {raw}")
            } else {
                format!("invalid IPv6 server address: {raw}")
            });
        };
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(pstr) = after.strip_prefix(':') {
            let p = pstr.parse::<u16>().map_err(|_| {
                if is_zh() {
                    format!("无效的端口号: {pstr}")
                } else {
                    format!("invalid port: {pstr}")
                }
            })?;
            if p == 0 {
                return Err(tr("port must be 1..65535", "端口号必须在 1..65535 之间").to_string());
            }
            Some(p)
        } else {
            return Err(if is_zh() {
                format!("无效的服务器地址: {raw}")
            } else {
                format!("invalid server address: {raw}")
            });
        };
        (host, port)
    } else if body.matches(':').count() == 1 {
        let (h, pstr) = body.split_once(':').unwrap();
        let p = pstr.parse::<u16>().map_err(|_| {
            if is_zh() {
                format!("无效的端口号: {pstr}")
            } else {
                format!("invalid port: {pstr}")
            }
        })?;
        if p == 0 {
            return Err(tr("port must be 1..65535", "端口号必须在 1..65535 之间").to_string());
        }
        (h, Some(p))
    } else {
        (body, None)
    };

    let host = host_str.trim();
    if host.is_empty() {
        return Err(if is_zh() {
            format!("无效的服务器地址: {raw}")
        } else {
            format!("invalid server address: {raw}")
        });
    }
    let looks_like_bad_ipv4 = host.chars().all(|c| c.is_ascii_digit() || c == '.')
        && host.parse::<std::net::Ipv4Addr>().is_err();
    if looks_like_bad_ipv4 {
        return Err(if is_zh() {
            format!("无效的服务器地址: {raw}")
        } else {
            format!("invalid server address: {raw}")
        });
    }

    let (port, use_wan_mux, force_wan_only) = match forced_scheme {
        Some(true) => (explicit_port.unwrap_or(DEFAULT_WAN_PORT), true, true),
        Some(false) => (explicit_port.unwrap_or(default_port), false, false),
        None => {
            let p = explicit_port.unwrap_or(default_port);
            let wan_mux = p == DEFAULT_WAN_PORT;
            (p, wan_mux, false)
        }
    };

    Ok(ParsedEndpoint {
        host: host.to_string(),
        port,
        use_wan_mux,
        force_wan_only,
    })
}

fn sleep_interruptible(dur: Duration, shutdown: &AtomicBool) {
    let end = Instant::now() + dur;
    while !shutdown.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= end {
            break;
        }
        thread::sleep((end - now).min(Duration::from_millis(100)));
    }
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub server_ip: Option<String>,
    pub port: u16,
    pub secret: String,
    pub speed: f64,
    pub edge_barrier: i32,
    pub relative_mode: bool,
    pub clipboard_sync: bool,
    pub device_id: String,
    pub device_name: String,
}

struct ClientState {
    active: bool,
    viewer_active: bool,
    keep_cursor_visible: bool,
    privacy_blanked: bool,
    return_edge: ScreenEdge,
    cur_x: f64,
    cur_y: f64,
    entered_at: Instant,
    last_move_at: Instant,
    edge_push_accum: f64,
    speed: f64,
    edge_barrier: f64,
    relative_mode: bool,
    clipboard_sync: bool,
    pressed_keys: HashSet<(u16, u16, bool)>,
    pressed_buttons: HashSet<MouseButton>,
    last_clip_hash: [u8; 32],
    is_elevated: bool,
    last_uipi_check: Instant,
    last_uipi_warn: Option<Instant>,
    cursor_hider: win32::SystemCursorHider,
    sink: EventSink,
}

fn ensure_thread_desktop(force: bool) -> bool {
    thread_local! {
        static LAST_SYNC: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
    }
    let due = force
        || LAST_SYNC.with(|c| {
            c.get()
                .map(|t| t.elapsed() >= Duration::from_millis(80))
                .unwrap_or(true)
        });
    if !due {
        return true;
    }
    LAST_SYNC.with(|c| c.set(Some(Instant::now())));
    win32::sync_thread_to_input_desktop()
}

impl ClientState {
    fn new(cfg: &ClientConfig, sink: EventSink) -> Self {
        let _ = ensure_thread_desktop(true);
        let pt = win32::get_cursor_pos().unwrap_or_default();
        Self {
            active: false,
            viewer_active: false,
            keep_cursor_visible: false,
            privacy_blanked: false,
            return_edge: ScreenEdge::Left,
            cur_x: pt.x as f64,
            cur_y: pt.y as f64,
            entered_at: Instant::now(),
            last_move_at: Instant::now(),
            edge_push_accum: 0.0,
            speed: cfg.speed.clamp(0.1, 10.0),
            edge_barrier: cfg.edge_barrier.max(1) as f64,
            relative_mode: cfg.relative_mode,
            clipboard_sync: cfg.clipboard_sync,
            pressed_keys: HashSet::new(),
            pressed_buttons: HashSet::new(),
            last_clip_hash: [0u8; 32],
            is_elevated: win32::is_process_elevated(),
            last_uipi_check: Instant::now() - Duration::from_secs(5),
            last_uipi_warn: None,
            cursor_hider: win32::SystemCursorHider::new(),
            sink,
        }
    }

    /// Keep Laptop system cursors strictly hidden during Privacy Blank, and immediately restore
    /// them when Edge-Switch is active or Viewer cursor suppression is turned off.
    /// (Viewer cursor blanking itself is activated lazily inside `handle_mouse_abs` only while
    /// Desktop's cursor is actually moving inside the Remote Desktop window!)
    fn sync_cursor_visibility(&mut self) {
        if self.privacy_blanked {
            if !self.cursor_hider.is_hidden() {
                let _ = self.cursor_hider.hide();
            }
        } else if (!self.viewer_active || self.active || self.keep_cursor_visible)
            && self.cursor_hider.is_hidden()
        {
            self.cursor_hider.restore();
        }
    }

    /// Restore the Laptop's physical cursor if Viewer mouse has been idle (with no buttons held)
    /// or if the user physically moved the Laptop's own touchpad/mouse.
    fn poll_idle_cursor_restore(&mut self) {
        if self.privacy_blanked {
            if !self.cursor_hider.is_hidden() {
                let _ = self.cursor_hider.hide();
            }
            return;
        }
        if !self.cursor_hider.is_hidden() || !self.pressed_buttons.is_empty() {
            return;
        }
        let since_move = self.last_move_at.elapsed();
        if !self.viewer_active || self.active || since_move >= Duration::from_millis(800) {
            self.cursor_hider.restore();
            return;
        }
        // Only check physical touchpad divergence after 120ms of no Viewer packets so rapid
        // 1000Hz+ mouse motion over the Viewer never triggers false restore->hide SetSystemCursor thrashing!
        if since_move >= Duration::from_millis(120)
            && let Some(pt) = win32::get_cursor_pos()
        {
            let dx = (pt.x as f64 - self.cur_x).abs();
            let dy = (pt.y as f64 - self.cur_y).abs();
            if dx > 12.0 || dy > 12.0 {
                self.cursor_hider.restore();
            }
        }
    }

    fn note_uipi_block(&mut self) {
        let should_warn = self
            .last_uipi_warn
            .map(|t| t.elapsed() >= Duration::from_secs(10))
            .unwrap_or(true);
        if should_warn {
            self.last_uipi_warn = Some(Instant::now());
            self.sink.log(tr(
                "[UIPI] Focused dialog is elevated or on UAC Secure Desktop (e.g. Rename PC / Admin Terminal). Click 'Install UAC Service' (best) or 'Restart as Admin' on the laptop.",
                "[权限拦截] 笔记本当前弹窗/对话框为管理员权限或 UAC 安全桌面（如修改电脑名/管理员终端），普通模式被系统拦截！请点击笔记本端「安装系统服务(UAC)」或「以管理员重启」。",
            ));
        }
    }

    fn check_uipi_if_needed(&mut self) {
        if self.is_elevated {
            return;
        }
        if self.last_uipi_check.elapsed() < Duration::from_millis(350) {
            return;
        }
        self.last_uipi_check = Instant::now();
        if win32::is_foreground_window_elevated() {
            self.note_uipi_block();
        }
    }

    fn release_all(&mut self) {
        let keys: Vec<_> = self.pressed_keys.drain().collect();
        for (vk, scan, extended) in keys {
            let _ = win32::send_key(vk, scan, false, extended);
        }
        let buttons: Vec<_> = self.pressed_buttons.drain().collect();
        for btn in buttons {
            let _ = win32::send_mouse_button(btn, false);
        }
        self.cursor_hider.restore();
    }

    fn handle_enter(&mut self, entry_edge: ScreenEdge, pos_ratio: f32) {
        let _ = ensure_thread_desktop(true);
        // Edge-Switch mode: restore cursor ONLY if screen is NOT privacy-blanked!
        if !self.privacy_blanked {
            self.cursor_hider.restore();
        }
        let vs = win32::virtual_screen();
        let ratio = pos_ratio.clamp(0.0, 1.0);
        let (x, y) = match entry_edge {
            ScreenEdge::Left => (
                vs.left + 2,
                vs.top + (ratio * (vs.height - 1) as f32) as i32,
            ),
            ScreenEdge::Right => (
                vs.right() - 3,
                vs.top + (ratio * (vs.height - 1) as f32) as i32,
            ),
            ScreenEdge::Top => (
                vs.left + (ratio * (vs.width - 1) as f32) as i32,
                vs.top + 2,
            ),
            ScreenEdge::Bottom => (
                vs.left + (ratio * (vs.width - 1) as f32) as i32,
                vs.bottom() - 3,
            ),
        };
        self.active = true;
        self.return_edge = entry_edge;
        self.cur_x = x as f64;
        self.cur_y = y as f64;
        self.entered_at = Instant::now();
        self.last_move_at = Instant::now();
        self.edge_push_accum = 0.0;
        if !win32::send_mouse_abs(x, y, &vs) {
            let _ = ensure_thread_desktop(true);
            let _ = win32::send_mouse_abs(x, y, &vs);
        }
        self.sink.status(
            tr("Controlled by remote host", "主电脑正在控制本机键鼠"),
            StatusLevel::Controlling,
        );
        self.sink.log(if is_zh() {
            format!("[接管] 主电脑已接管本机键鼠 (入口: {})", entry_edge.as_str())
        } else {
            format!("[Active] Host took input control (entry: {})", entry_edge.as_str())
        });
    }

    fn handle_mouse_move(&mut self, dx: i16, dy: i16) -> Option<f32> {
        if !self.active && !self.viewer_active {
            return None;
        }
        // Keep thread attached to active desktop (Default OR Winlogon UAC/Lock Screen when running as SYSTEM)
        let _ = ensure_thread_desktop(false);

        // Mobile relative trackpad move (not Edge-Switch): NEVER blank the Laptop's physical cursor
        // unless Privacy Blank is active!
        if !self.active && self.viewer_active {
            if self.privacy_blanked {
                if !self.cursor_hider.is_hidden() {
                    let _ = self.cursor_hider.hide();
                }
            } else if self.cursor_hider.is_hidden() {
                self.cursor_hider.restore();
            }
            let rx = (dx as f64 * self.speed).round() as i32;
            let ry = (dy as f64 * self.speed).round() as i32;
            self.last_move_at = Instant::now();
            if !win32::send_mouse_rel(rx, ry) {
                let _ = ensure_thread_desktop(true);
                if !win32::send_mouse_rel(rx, ry) {
                    self.note_uipi_block();
                }
            } else {
                self.check_uipi_if_needed();
            }
            return None;
        }

        if !self.privacy_blanked && self.cursor_hider.is_hidden() {
            self.cursor_hider.restore();
        }

        // Defense-in-depth: drop any stale/reordered huge jump right after crossing the edge
        // so the cursor always glides smoothly from the entry edge instead of jumping to center.
        if self.entered_at.elapsed() < Duration::from_millis(60)
            && (dx.unsigned_abs() > 250 || dy.unsigned_abs() > 250)
        {
            return None;
        }

        if self.relative_mode {
            let rx = (dx as f64 * self.speed).round() as i32;
            let ry = (dy as f64 * self.speed).round() as i32;
            if !win32::send_mouse_rel(rx, ry) {
                let _ = ensure_thread_desktop(true);
                if !win32::send_mouse_rel(rx, ry) {
                    self.note_uipi_block();
                }
            }
            self.check_uipi_if_needed();
            return None;
        }

        // Only resync cursor when GetCursorPos succeeds AND foreground isn't UIPI-blocking us!
        // (If a non-admin client hits an Admin PowerShell window, OS cursor freezes; skipping resync
        // lets virtual cur_x still reach the return edge so the mouse is NEVER trapped on the laptop!)
        if self.last_move_at.elapsed() > Duration::from_millis(150) {
            let blocked_by_uipi = !self.is_elevated && win32::is_foreground_window_elevated();
            if blocked_by_uipi {
                self.note_uipi_block();
            } else {
                let pt = win32::get_cursor_pos().or_else(|| {
                    let _ = ensure_thread_desktop(true);
                    win32::get_cursor_pos()
                });
                if let Some(pt) = pt {
                    self.cur_x = pt.x as f64;
                    self.cur_y = pt.y as f64;
                } else {
                    self.note_uipi_block();
                }
            }
        }
        self.last_move_at = Instant::now();
        self.check_uipi_if_needed();

        let vs = win32::virtual_screen();
        self.cur_x += dx as f64 * self.speed;
        self.cur_y += dy as f64 * self.speed;

        if self.entered_at.elapsed() >= Duration::from_millis(120) {
            let left = vs.left as f64;
            let right = (vs.right() - 1) as f64;
            let top = vs.top as f64;
            let bottom = (vs.bottom() - 1) as f64;

            let (overshoot, moved_away, ratio) = match self.return_edge {
                ScreenEdge::Left => (
                    if self.cur_x < left {
                        left - self.cur_x
                    } else {
                        0.0
                    },
                    self.cur_x > left + 3.0,
                    ((self.cur_y - top) / (vs.height.max(1) as f64)).clamp(0.0, 1.0) as f32,
                ),
                ScreenEdge::Right => (
                    if self.cur_x > right {
                        self.cur_x - right
                    } else {
                        0.0
                    },
                    self.cur_x < right - 3.0,
                    ((self.cur_y - top) / (vs.height.max(1) as f64)).clamp(0.0, 1.0) as f32,
                ),
                ScreenEdge::Top => (
                    if self.cur_y < top {
                        top - self.cur_y
                    } else {
                        0.0
                    },
                    self.cur_y > top + 3.0,
                    ((self.cur_x - left) / (vs.width.max(1) as f64)).clamp(0.0, 1.0) as f32,
                ),
                ScreenEdge::Bottom => (
                    if self.cur_y > bottom {
                        self.cur_y - bottom
                    } else {
                        0.0
                    },
                    self.cur_y < bottom - 3.0,
                    ((self.cur_x - left) / (vs.width.max(1) as f64)).clamp(0.0, 1.0) as f32,
                ),
            };

            if overshoot > 0.0 {
                self.edge_push_accum += overshoot;
                if self.edge_push_accum >= self.edge_barrier {
                    self.active = false;
                    self.edge_push_accum = 0.0;
                    self.release_all();
                    self.sink.status(
                        tr("Connected to host — Ready", "已连接主电脑 — 等待滑入控制"),
                        StatusLevel::Connected,
                    );
                    self.sink
                        .log(tr("[Return] Cursor returned to host", "[交回] 鼠标已滑回主电脑"));
                    return Some(ratio);
                }
            } else if moved_away {
                self.edge_push_accum = 0.0;
            }
        }

        self.cur_x = self.cur_x.clamp(vs.left as f64, (vs.right() - 1) as f64);
        self.cur_y = self.cur_y.clamp(vs.top as f64, (vs.bottom() - 1) as f64);
        if !win32::send_mouse_abs(self.cur_x.round() as i32, self.cur_y.round() as i32, &vs) {
            self.note_uipi_block();
        }
        None
    }

    fn handle_mouse_abs(&mut self, norm_x: u16, norm_y: u16) {
        if !self.active && !self.viewer_active {
            return;
        }
        let _ = ensure_thread_desktop(false);
        // While Desktop's Remote Desktop Viewer is controlling the mouse (and NOT Edge-Switch mode),
        // blank the Laptop's system cursors so Windows 11 DWM never bakes a lagging duplicate cursor
        // into the DXGI video stream during window drags (`PointerPosition.Visible == 0`)!
        if (self.privacy_blanked || (self.viewer_active && !self.active && !self.keep_cursor_visible))
            && !self.cursor_hider.is_hidden()
        {
            let _ = self.cursor_hider.hide();
        }
        let vs = win32::virtual_screen();
        self.cur_x = vs.left as f64 + (norm_x as f64 * (vs.width - 1).max(0) as f64) / 65535.0;
        self.cur_y = vs.top as f64 + (norm_y as f64 * (vs.height - 1).max(0) as f64) / 65535.0;
        self.last_move_at = Instant::now();
        if !win32::send_mouse_abs_norm(norm_x, norm_y) {
            let _ = ensure_thread_desktop(true);
            if !win32::send_mouse_abs_norm(norm_x, norm_y) {
                self.note_uipi_block();
            }
        } else {
            self.check_uipi_if_needed();
        }
    }

    fn handle_button(&mut self, button: MouseButton, down: bool) {
        if !self.active && !self.viewer_active && down {
            return;
        }
        let _ = ensure_thread_desktop(false);
        if down {
            // Ensure Laptop system cursors are hidden BEFORE LEFTDOWN triggers DWM drag compositing
            // (and ALWAYS hidden while Privacy Blank is active so no cursor ever appears on the black panel!).
            if (self.privacy_blanked || (self.viewer_active && !self.active && !self.keep_cursor_visible))
                && !self.cursor_hider.is_hidden()
            {
                let _ = self.cursor_hider.hide();
            }
            self.pressed_buttons.insert(button);
        } else {
            self.pressed_buttons.remove(&button);
        }
        self.last_move_at = Instant::now();
        if !win32::send_mouse_button(button, down) && down {
            let _ = ensure_thread_desktop(true);
            if !win32::send_mouse_button(button, down) {
                self.note_uipi_block();
            }
        } else if down {
            self.check_uipi_if_needed();
        }
    }

    fn handle_key(&mut self, vk: u16, scan: u16, down: bool, extended: bool) {
        if !self.active && !self.viewer_active && down {
            return;
        }
        let _ = ensure_thread_desktop(false);

        // Trigger real Secure Attention Sequence (Ctrl+Alt+Del) via sas.dll when running as SYSTEM
        if down && vk == 0x2E {
            let ctrl_down = self.pressed_keys.iter().any(|&(k, _, _)| {
                matches!(
                    k,
                    win32::VK_LCONTROL | win32::VK_RCONTROL | win32::VK_CONTROL
                )
            });
            let alt_down = self.pressed_keys.iter().any(|&(k, _, _)| {
                matches!(k, win32::VK_LMENU | win32::VK_RMENU | win32::VK_MENU)
            });
            if ctrl_down && alt_down && win32::trigger_secure_attention_sequence() {
                return;
            }
        }

        // Built-in Laptop Ctrl+Alt+A region screenshot & save trigger:
        // Always yield to Laptop WeChat (`WeChat.exe`/`Weixin.exe`) when WeChat is running!
        if down && vk == b'A' as u16 {
            let ctrl_down = self.pressed_keys.iter().any(|&(k, _, _)| {
                matches!(
                    k,
                    win32::VK_LCONTROL | win32::VK_RCONTROL | win32::VK_CONTROL
                )
            });
            let alt_down = self.pressed_keys.iter().any(|&(k, _, _)| {
                matches!(k, win32::VK_LMENU | win32::VK_RMENU | win32::VK_MENU)
            });
            let shift_or_win = self.pressed_keys.iter().any(|&(k, _, _)| {
                matches!(
                    k,
                    win32::VK_LSHIFT | win32::VK_RSHIFT | win32::VK_LWIN | win32::VK_RWIN
                )
            });
            if ctrl_down && alt_down && !shift_or_win {
                // Non-hook worker thread: 1ms real-time check guarantees zero lag and updates cache.
                let laptop_has_wechat = win32::is_wechat_running_now();
                if should_client_trigger_builtin_snip(
                    down,
                    vk,
                    ctrl_down,
                    alt_down,
                    shift_or_win,
                    laptop_has_wechat,
                ) {
                    self.release_all();
                    snip::launch_screenshot_overlay(self.sink.clone());
                    return;
                }
            }
        }

        if down {
            self.pressed_keys.insert((vk, scan, extended));
        } else {
            self.pressed_keys.retain(|&(k, _, _)| k != vk);
        }
        if !win32::send_key(vk, scan, down, extended) && down {
            let _ = ensure_thread_desktop(true);
            if !win32::send_key(vk, scan, down, extended) {
                self.note_uipi_block();
            }
        } else if down {
            self.check_uipi_if_needed();
        }
    }

    fn take_changed_clipboard(&mut self) -> Option<ClipboardPayload> {
        if !self.clipboard_sync {
            return None;
        }
        let payload = transfer::capture_changed_clipboard(&self.last_clip_hash)?;
        match &payload {
            ClipboardPayload::Text { fingerprint, .. }
            | ClipboardPayload::Files { fingerprint, .. }
            | ClipboardPayload::Image { fingerprint, .. } => {
                self.last_clip_hash = *fingerprint;
            }
            ClipboardPayload::TooLarge { total_bytes } => {
                let sz = transfer::format_size(*total_bytes);
                self.sink.log(if is_zh() {
                    format!("[剪贴板] 复制的文件过大 ({sz} > 2 GB)，跳过自动同步。")
                } else {
                    format!("[Clipboard] Copied files too large ({sz} > 2 GB), skipped.")
                });
                return None;
            }
        }
        Some(payload)
    }
}

/// CLI entrypoint.
pub fn run(cfg: ClientConfig) -> io::Result<()> {
    win32::enable_per_monitor_dpi();
    let shutdown = Arc::new(AtomicBool::new(false));
    run_with_control(cfg, shutdown, EventSink::cli())
}

/// Reusable cancellable entrypoint for GUI & CLI.
pub fn run_with_control(
    cfg: ClientConfig,
    shutdown: Arc<AtomicBool>,
    sink: EventSink,
) -> io::Result<()> {
    // When running inside Session-1 as `NT AUTHORITY\SYSTEM` (`--system-client`), start the
    // loopback-only HMAC-authenticated IPC bridge (`127.0.0.1:base_port+4`, default `24814`)
    // so the interactive user-session GUI can trigger reverse control and render Desktop streams
    // without ever exposing local `SendInput` (anti-LPE).
    let _sys_ipc_guard = if is_running_as_system_client() {
        start_system_client_ipc_bridge(cfg.port, cfg.secret.clone(), &sink)
    } else {
        None
    };

    // Enable built-in Ctrl+Alt+A screenshot & save directly on the Laptop (works both online & offline!)
    let _snip_hotkey = snip::HotkeyGuard::start(Arc::clone(&shutdown), sink.clone());
    // Monitor Laptop monitor off (Display Off) & Sleep/Hibernate so Host syncs black screen + Click-to-Wake!
    let power_monitor = win32::PowerStateMonitor::start();
    sink.log(format!(
        "[Power] Display/Sleep monitor active ({})",
        power_monitor.summary()
    ));

    win32::recover_system_cursors_if_dirty();
    crate::privacy::recover_backlight_if_dirty();
    audio::recover_laptop_audio_mute_if_dirty();
    let local_ips: Vec<String> = win32::local_ipv4_interfaces()
        .into_iter()
        .map(|(ip, _)| ip.to_string())
        .collect();

    let parsed_endpoint: Option<ParsedEndpoint> = match cfg
        .server_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match parse_server_endpoint(raw, cfg.port) {
            Ok(ep) => Some(ep),
            Err(msg) => return Err(io::Error::new(io::ErrorKind::InvalidInput, msg)),
        },
        None => None,
    };

    if is_zh() {
        sink.log("------------------------------------------------------------");
        sink.log("  RustKVM 被控端 (笔记本) 已启动");
        if !cfg.device_name.trim().is_empty() {
            sink.log(format!("  设备名称  : {}", cfg.device_name.trim()));
        }
        if !local_ips.is_empty() {
            sink.log(format!("  本机 IP   : {}", local_ips.join(" | ")));
        }
        match parsed_endpoint {
            Some(ref ep) if ep.force_wan_only => {
                sink.log(format!(
                    "  连接模式  : 强制公网反连 {}:{} (跳过局域网探测)",
                    ep.host, ep.port
                ));
            }
            Some(ref ep) if ep.use_wan_mux => {
                sink.log(format!(
                    "  连接模式  : 智能漫游（局域网优先，回家自动走局域网；在外自动公网反连 {}:{}）",
                    ep.host, ep.port
                ));
            }
            Some(ref ep) => {
                sink.log(format!(
                    "  目标主电脑: {}:{} (局域网直连优先，失败时自动搜寻)",
                    ep.host, ep.port
                ));
            }
            None => {
                sink.log(format!(
                    "  连接模式  : 局域网主动发现 (UDP/{})",
                    discovery::DISCOVERY_PORT
                ));
            }
        }
        if cfg.relative_mode {
            sink.log("  鼠标模式  : 3D 游戏相对位移模式 (按 ScrollLock 切回)");
        }
        sink.log("  提示      : 如需操作管理员窗口 (任务管理器/UAC)，请以管理员身份运行");
        sink.log("------------------------------------------------------------");
    } else {
        sink.log("------------------------------------------------------------");
        sink.log("  RustKVM Client (Laptop) started");
        if !cfg.device_name.trim().is_empty() {
            sink.log(format!("  Device   : {}", cfg.device_name.trim()));
        }
        if !local_ips.is_empty() {
            sink.log(format!("  Local IP : {}", local_ips.join(" | ")));
        }
        match parsed_endpoint {
            Some(ref ep) if ep.force_wan_only => {
                sink.log(format!(
                    "  Mode     : Forced WAN reverse tunnel {}:{} (no LAN probe)",
                    ep.host, ep.port
                ));
            }
            Some(ref ep) if ep.use_wan_mux => {
                sink.log(format!(
                    "  Mode     : Roaming (LAN-first, WAN fallback {}:{})",
                    ep.host, ep.port
                ));
            }
            Some(ref ep) => {
                sink.log(format!(
                    "  Host     : {}:{} (LAN direct first, auto-discover fallback)",
                    ep.host, ep.port
                ));
            }
            None => {
                sink.log(format!(
                    "  Mode     : LAN active discovery (UDP/{})",
                    discovery::DISCOVERY_PORT
                ));
            }
        }
        if cfg.relative_mode {
            sink.log("  Mouse    : Relative delta mode (3D games, press ScrollLock to return)");
        }
        sink.log("  Tip      : Run as Administrator to control elevated/UAC windows");
        sink.log("------------------------------------------------------------");
    }

    let mut discovered_target: Option<SocketAddr> = None;
    let mut roaming_probe_lan = true;
    let mut wan_failures: u32 = 0;

    while !shutdown.load(Ordering::Relaxed) {
        let (target, use_wan_mux): (SocketAddr, bool) = if let Some(addr) = discovered_target {
            (addr, false)
        } else if let Some(ref ep) = parsed_endpoint {
            if ep.use_wan_mux && !ep.force_wan_only && roaming_probe_lan {
                roaming_probe_lan = false;
                sink.status(
                    tr(
                        "Probing LAN first (900ms), then WAN...",
                        "先快速探测局域网 (0.9s)，未命中自动切公网...",
                    ),
                    StatusLevel::Waiting,
                );
                if let Some(lan_addr) =
                    discovery::discover_server(&cfg.secret, Duration::from_millis(900), &shutdown)
                {
                    sink.log(if is_zh() {
                        format!("[智能漫游] 检测到家里局域网台式机 {lan_addr}，优先走局域网低延迟直连！")
                    } else {
                        format!("[Roaming] Home LAN host found at {lan_addr}, using low-latency LAN!")
                    });
                    discovered_target = Some(lan_addr);
                    (lan_addr, false)
                } else {
                    if shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    match win32::resolve_socket_addrs(&ep.host, ep.port) {
                        Ok(addrs) => (addrs[0], true),
                        Err(e) => {
                            wan_failures = wan_failures.saturating_add(1);
                            if wan_failures % 5 == 0 {
                                roaming_probe_lan = true;
                            }
                            let backoff_ms = match wan_failures {
                                1 => 1000,
                                2 => 2000,
                                3 => 4000,
                                _ => 5000,
                            };
                            sink.status(
                                if is_zh() {
                                    format!("正在解析公网域名 {} ...", ep.host)
                                } else {
                                    format!("Resolving WAN host {} ...", ep.host)
                                },
                                StatusLevel::Waiting,
                            );
                            sink.log(if is_zh() {
                                format!(
                                    "[解析] 暂时无法解析 {}: {e}，{} 秒后重试...",
                                    ep.host,
                                    backoff_ms / 1000
                                )
                            } else {
                                format!(
                                    "[DNS] Could not resolve {}: {e}, retrying in {}s...",
                                    ep.host,
                                    backoff_ms / 1000
                                )
                            });
                            sleep_interruptible(Duration::from_millis(backoff_ms), &shutdown);
                            continue;
                        }
                    }
                }
            } else {
                match win32::resolve_socket_addrs(&ep.host, ep.port) {
                    Ok(addrs) => (addrs[0], ep.use_wan_mux),
                    Err(e) => {
                        let backoff_ms = if ep.use_wan_mux {
                            wan_failures = wan_failures.saturating_add(1);
                            if !ep.force_wan_only && wan_failures % 5 == 0 {
                                roaming_probe_lan = true;
                            }
                            match wan_failures {
                                1 => 1000,
                                2 => 2000,
                                3 => 4000,
                                _ => 5000,
                            }
                        } else {
                            2000
                        };
                        sink.status(
                            if is_zh() {
                                format!("正在解析 {} ...", ep.host)
                            } else {
                                format!("Resolving {} ...", ep.host)
                            },
                            StatusLevel::Waiting,
                        );
                        sink.log(if is_zh() {
                            format!(
                                "[解析] 暂时无法解析 {}: {e}，{} 秒后重试...",
                                ep.host,
                                backoff_ms / 1000
                            )
                        } else {
                            format!(
                                "[DNS] Could not resolve {}: {e}, retrying in {}s...",
                                ep.host,
                                backoff_ms / 1000
                            )
                        });
                        sleep_interruptible(Duration::from_millis(backoff_ms), &shutdown);
                        continue;
                    }
                }
            }
        } else {
            sink.status(
                tr("Searching LAN for host...", "正在局域网寻找主控端..."),
                StatusLevel::Waiting,
            );
            sink.log(tr(
                "[Discover] Probing LAN for host with matching secret...",
                "[搜索] 正在局域网主动寻找主控端 (相同密钥)...",
            ));
            match discovery::discover_server(&cfg.secret, Duration::from_secs(4), &shutdown) {
                Some(addr) => {
                    sink.log(if is_zh() {
                        format!("[发现] 找到主控端: {addr}")
                    } else {
                        format!("[Found] Discovered host at {addr}")
                    });
                    discovered_target = Some(addr);
                    (addr, false)
                }
                None => {
                    if shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    sink.log(if is_zh() {
                        format!(
                            "[提示] 暂未收到主控端响应，请确认同局域网、密钥一致，且台式机防火墙已放行 TCP/UDP {}",
                            cfg.port
                        )
                    } else {
                        format!(
                            "[Hint] No host found yet. Verify same LAN, matching secret, and host firewall TCP/UDP {}",
                            cfg.port
                        )
                    });
                    continue;
                }
            }
        };

        let mode_tag_zh = if use_wan_mux { "公网" } else { "局域网" };
        let mode_tag_en = if use_wan_mux { "WAN" } else { "LAN" };
        sink.status(
            if is_zh() {
                format!("正在连接{mode_tag_zh}主控端 {target} ...")
            } else {
                format!("Connecting to {mode_tag_en} host {target} ...")
            },
            StatusLevel::Waiting,
        );
        sink.log(if is_zh() {
            format!("[连接] 正在连接{mode_tag_zh}主控端 {target} ...")
        } else {
            format!("[Connect] Connecting to {mode_tag_en} host {target} ...")
        });

        let mut session_authed = false;
        match run_session(target, use_wan_mux, &cfg, &shutdown, &sink, &mut session_authed) {
            Ok(()) => {
                if !shutdown.load(Ordering::Relaxed) {
                    discovered_target = None;
                    wan_failures = 0;
                    roaming_probe_lan = true;
                    sink.log(tr(
                        "[Disconnect] Disconnected from host, reconnecting in 1.0s...",
                        "[断开] 与主控端断开连接，1.0 秒后自动重连...",
                    ));
                }
            }
            Err(e) => {
                if !shutdown.load(Ordering::Relaxed) {
                    sink.log(if is_zh() {
                        format!("[连接失败] {target} ({mode_tag_zh}): {e}")
                    } else {
                        format!("[Failed] {target} ({mode_tag_en}): {e}")
                    });
                    discovered_target = None;
                    if session_authed {
                        wan_failures = 0;
                        roaming_probe_lan = true;
                    } else if use_wan_mux {
                        wan_failures = wan_failures.saturating_add(1);
                        let force_wan = parsed_endpoint
                            .as_ref()
                            .map(|ep| ep.force_wan_only)
                            .unwrap_or(false);
                        if !force_wan && wan_failures % 5 == 0 {
                            roaming_probe_lan = true;
                        }
                        let backoff_ms = match wan_failures {
                            1 => 1000,
                            2 => 2000,
                            3 => 4000,
                            _ => 5000,
                        };
                        sleep_interruptible(Duration::from_millis(backoff_ms), &shutdown);
                        continue;
                    } else if parsed_endpoint
                        .as_ref()
                        .map(|ep| !ep.use_wan_mux)
                        .unwrap_or(false)
                    {
                        sink.log(tr(
                            "[Fallback] Probing current network for host's new IP...",
                            "[切换网络] 正在当前局域网自动搜寻主控端新 IP...",
                        ));
                        if let Some(found) = discovery::discover_server(
                            &cfg.secret,
                            Duration::from_millis(1800),
                            &shutdown,
                        ) {
                            sink.log(if is_zh() {
                                format!("[发现] 在当前网络找到主控端: {found}")
                            } else {
                                format!("[Found] Discovered host on current network: {found}")
                            });
                            discovered_target = Some(found);
                            continue;
                        }
                    }
                }
            }
        }

        sleep_interruptible(Duration::from_secs(1), &shutdown);
    }

    sink.log(tr("[Stopped] Client stopped safely.", "[停止] 被控端已安全停止。"));
    sink.status(tr("Stopped", "已停止"), StatusLevel::Idle);
    Ok(())
}

fn send_clipboard_payload_async(
    tcp_writer: &Arc<Mutex<ClientTcpWriter>>,
    payload: ClipboardPayload,
    sink: &EventSink,
) {
    match payload {
        ClipboardPayload::Text { text, .. } => {
            if let Ok(mut w) = tcp_writer.lock() {
                let _ = TcpMessage::ClipboardText(text).write_to(&mut *w);
                let _ = w.flush();
            }
        }
        ClipboardPayload::Files {
            ref top_entries,
            total_bytes,
            ..
        } => {
            let first = top_entries.first().map(|s| s.as_str()).unwrap_or("file");
            let sz = transfer::format_size(total_bytes);
            sink.log(if is_zh() {
                format!("[传输] 正在后台发送文件「{first}」等 {} 项 ({sz}) 到台式机...", top_entries.len())
            } else {
                format!("[Transfer] Sending {} item(s) ('{first}', {sz}) to host...", top_entries.len())
            });
            let w_arc = Arc::clone(tcp_writer);
            thread::Builder::new()
                .name("cli-clip-send".into())
                .spawn(move || {
                    let _ = transfer::send_payload_chunks(payload, |msg| {
                        let mut w = w_arc
                            .lock()
                            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "lock"))?;
                        msg.write_to(&mut *w)?;
                        w.flush()
                    });
                })
                .ok();
        }
        ClipboardPayload::Image { ref dib, .. } => {
            let sz = transfer::format_size(dib.len() as u64);
            sink.log(if is_zh() {
                format!("[传输] 正在同步截图/图片 ({sz}) 到台式机...")
            } else {
                format!("[Transfer] Syncing clipboard image ({sz}) to host...")
            });
            let w_arc = Arc::clone(tcp_writer);
            thread::Builder::new()
                .name("cli-img-send".into())
                .spawn(move || {
                    let _ = transfer::send_payload_chunks(payload, |msg| {
                        let mut w = w_arc
                            .lock()
                            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "lock"))?;
                        msg.write_to(&mut *w)?;
                        w.flush()
                    });
                })
                .ok();
        }
        ClipboardPayload::TooLarge { .. } => {}
    }
}

fn send_leave_to_server(
    tcp_writer: &Arc<Mutex<ClientTcpWriter>>,
    clipboard: Option<ClipboardPayload>,
    pos_ratio: f32,
    sink: &EventSink,
) {
    // Send Leave FIRST for instant cursor handback, then stream files/clipboard cleanly
    if let Ok(mut w) = tcp_writer.lock() {
        let _ = TcpMessage::Leave { pos_ratio }.write_to(&mut *w);
        let _ = w.flush();
    }
    if let Some(payload) = clipboard {
        send_clipboard_payload_async(tcp_writer, payload, sink);
    }
}

struct ScreenStreamShared {
    enabled: AtomicBool,
    max_fps: AtomicU8,
    quality: AtomicU8,
    force_keyframe: AtomicBool,
    last_acked_seq: AtomicU32,
}

impl ScreenStreamShared {
    fn new() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            max_fps: AtomicU8::new(30),
            quality: AtomicU8::new(protocol::SCREEN_QUALITY_ORIGINAL),
            force_keyframe: AtomicBool::new(false),
            last_acked_seq: AtomicU32::new(0),
        }
    }

    /// Monotonically advance `last_acked_seq` (handles out-of-order UDP/TCP ACKs safely).
    fn advance_acked_seq(&self, seq: u32) {
        let _ = self
            .last_acked_seq
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if (seq.wrapping_sub(cur) as i32) > 0 {
                    Some(seq)
                } else {
                    None
                }
            });
    }
}

fn spawn_screen_stream_thread(
    ctl: Arc<ScreenStreamShared>,
    tcp_writer: Arc<Mutex<ClientTcpWriter>>,
    session_alive: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    sink: EventSink,
) -> Option<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("client-screen-tx".into())
        .spawn(move || {
            win32::boost_current_thread_priority();
            let mut hw: Option<HwH264Streamer> = None;
            let mut hw_retry_attempts: u32 = 0;
            let mut active_quality: u8 = protocol::SCREEN_QUALITY_ORIGINAL;
            let mut active_fps: u32 = 60;
            let mut hw_consecutive_no_output: u32 = 0;
            let mut last_hw_retry = Instant::now() - Duration::from_secs(5);
            let mut dxgi: Option<DxgiCapturer> = None;
            let mut last_dxgi_retry = Instant::now() - Duration::from_secs(5);
            let mut gdi_capturer = win32::ScreenCapturer::new();
            let mut encoder = TileEncoder::new();
            let next_seq = Arc::new(AtomicU32::new(1));
            let mut was_enabled = false;
            let mut last_cursor_shape: u8 = 0xFF;
            let mut last_cursor_poll = Instant::now() - Duration::from_secs(1);
            let mut last_sent_at = Instant::now() - Duration::from_secs(1);
            // Capture-start timestamp of the last submitted HW frame (frame pacing anchor).
            let mut last_hw_cap_at = Instant::now() - Duration::from_secs(1);
            let mut last_desktop_sync = Instant::now() - Duration::from_secs(1);
            let mut stat_win = Instant::now();
            let stat_frames = Arc::new(AtomicU32::new(0));
            let stat_bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let stat_enc_us = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let mut stat_dwm_skip: u32 = 0;
            let mut stat_ack_waits: u32 = 0;
            let mut stat_timeouts: u32 = 0;
            let mut stat_sharp_frames: u32 = 0;
            let mut stat_sharp_bytes: u64 = 0;
            let mut stat_sharp_tiles: u64 = 0;
            let mut stat_sharp_us: u64 = 0;
            let mut _timer_guard: Option<win32::HighResTimerGuard> = None;

            // Pipelined async TCP transmitter: absorbs 120Hz animation bursts with zero stalls!
            let (net_tx, net_rx) = std::sync::mpsc::sync_channel::<TcpMessage>(4);
            let hw_on_packet: Arc<dyn Fn(crate::hw_enc::EncodedVideoPacket, u64) + Send + Sync> = {
                let tx = net_tx.clone();
                let seq_ctr = Arc::clone(&next_seq);
                let sf = Arc::clone(&stat_frames);
                let sb = Arc::clone(&stat_bytes);
                let se = Arc::clone(&stat_enc_us);
                Arc::new(move |pkt: crate::hw_enc::EncodedVideoPacket, enc_us: u64| {
                    sf.fetch_add(1, Ordering::Relaxed);
                    sb.fetch_add(pkt.data.len() as u64, Ordering::Relaxed);
                    se.fetch_add(enc_us, Ordering::Relaxed);
                    let seq = seq_ctr.fetch_add(1, Ordering::AcqRel);
                    let _ = tx.send(TcpMessage::VideoFrame {
                        seq,
                        width: pkt.width,
                        height: pkt.height,
                        codec: VIDEO_CODEC_H264,
                        keyframe: pkt.keyframe,
                        data: pkt.data,
                    });
                })
            };
            let net_writer = Arc::clone(&tcp_writer);
            let net_alive = Arc::clone(&session_alive);
            let net_stop = Arc::clone(&shutdown);
            let net_failed = Arc::new(AtomicBool::new(false));
            let net_failed_tx = Arc::clone(&net_failed);
            let net_send_us = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let net_send_cnt = Arc::new(AtomicU32::new(0));
            let net_send_us_tx = Arc::clone(&net_send_us);
            let net_send_cnt_tx = Arc::clone(&net_send_cnt);
            let net_handle = thread::Builder::new()
                .name("client-screen-net".into())
                .spawn(move || {
                    win32::boost_current_thread_priority();
                    while net_alive.load(Ordering::Relaxed) && !net_stop.load(Ordering::Relaxed) {
                        let Ok(msg) = net_rx.recv_timeout(Duration::from_millis(40)) else {
                            if !net_alive.load(Ordering::Relaxed) {
                                break;
                            }
                            continue;
                        };
                        // Drop queued video/tile frames immediately when display powers off or enters sleep
                        // so a stale in-flight frame can never overwrite the Host's black sleep screen!
                        let is_frame = matches!(
                            msg,
                            TcpMessage::VideoFrame { .. } | TcpMessage::ScreenFrame { .. }
                        );
                        if is_frame
                            && win32::current_power_state().0 != protocol::POWER_STATE_AWAKE
                        {
                            continue;
                        }
                        let t0 = Instant::now();
                        let ok = if let Ok(mut w) = net_writer.lock() {
                            msg.write_to(&mut *w).and_then(|_| w.flush()).is_ok()
                        } else {
                            false
                        };
                        if is_frame && ok {
                            net_send_us_tx.fetch_add(t0.elapsed().as_micros() as u64, Ordering::Relaxed);
                            net_send_cnt_tx.fetch_add(1, Ordering::Relaxed);
                        }
                        if !ok {
                            net_failed_tx.store(true, Ordering::Release);
                            break;
                        }
                    }
                })
                .ok();

            while session_alive.load(Ordering::Relaxed)
                && !shutdown.load(Ordering::Relaxed)
                && !net_failed.load(Ordering::Acquire)
            {
                let (cur_pwr, _) = win32::current_power_state();
                if !ctl.enabled.load(Ordering::Acquire)
                    || cur_pwr != protocol::POWER_STATE_AWAKE
                {
                    if was_enabled {
                        encoder.reset();
                        hw = None;
                        hw_retry_attempts = 0;
                        hw_consecutive_no_output = 0;
                        dxgi = None;
                        was_enabled = false;
                        last_cursor_shape = 0xFF;
                        _timer_guard = None;
                    }
                    thread::sleep(Duration::from_millis(40));
                    continue;
                }

                let fresh_enable = !was_enabled;
                was_enabled = true;
                let fps = ctl.max_fps.load(Ordering::Relaxed).clamp(5, 120) as u64;
                let desired_quality = ctl.quality.load(Ordering::Acquire);
                if fresh_enable {
                    encoder.reset();
                    dxgi = None;
                    let _ = hw.take();
                    last_cursor_shape = 0xFF;
                    _timer_guard = Some(win32::HighResTimerGuard::acquire());
                    ctl.last_acked_seq.store(
                        next_seq.load(Ordering::Acquire).wrapping_sub(1),
                        Ordering::Release,
                    );
                    let _ = win32::sync_thread_to_input_desktop();

                    // Priority 1: Pure-GPU Zero-Copy 2-Thread Overlapped Hardware H.264 Streamer.
                    // Right after display wake, DXGI/QSV can need ~100ms to finish driver re-init —
                    // retry once after 120ms so we never needlessly degrade to 4K CPU tile mode!
                    active_quality = desired_quality;
                    active_fps = fps as u32;
                    hw = HwH264Streamer::new(fps as u32, desired_quality, Arc::clone(&hw_on_packet));
                    if hw.is_none() {
                        thread::sleep(Duration::from_millis(120));
                        hw = HwH264Streamer::new(fps as u32, desired_quality, Arc::clone(&hw_on_packet));
                    }
                    last_hw_retry = Instant::now();
                    if let Some(ref h) = hw {
                        hw_retry_attempts = 0;
                        hw_consecutive_no_output = 0;
                        let enc_name = h.encoder_name.clone();
                        let q_str = crate::config::RemoteQuality::wire_label(desired_quality);
                        sink.log(if is_zh() {
                            format!(
                                "[远程桌面] 已启用纯 GPU 硬件 H.264 视频流（{enc_name}，画质={q_str}，零拷贝硬编）。"
                            )
                        } else {
                            format!(
                                "[Screen] Pure-GPU Hardware H.264 active ({enc_name}, quality={q_str}, zero-copy)."
                            )
                        });
                        if let Some(ref diag) = h.dgpu_diag {
                            sink.log(format!("[Screen] Dual-GPU diag: {diag}"));
                        }
                    } else {
                        hw_retry_attempts = 1;
                        dxgi = DxgiCapturer::new();
                        last_dxgi_retry = Instant::now();
                        if dxgi.is_some() {
                            sink.log(tr(
                                "[Screen] Hardware DXGI Desktop Duplication active (native resolution, GPU dirty-rects).",
                                "[远程桌面] 已启用 DXGI 硬件桌面采集引擎（原生高分 + GPU 脏矩形加速）。",
                            ));
                        } else {
                            sink.log(tr(
                                "[Screen] DXGI unavailable on current desktop — using GDI fallback.",
                                "[远程桌面] 当前桌面暂不支持 DXGI，自动使用 GDI 兼容采集。",
                            ));
                        }
                    }
                }

                // Sliding window sized for 120Hz Wi-Fi animations:
                // 8 compact H.264 frames (~128 KB total) absorb 66ms of Chrome/Wi-Fi jitter with 0 ack stalls,
                // while 3 frames cap large CPU tiles so bufferbloat never builds up!
                let acked = ctl.last_acked_seq.load(Ordering::Acquire);
                let in_flight = next_seq
                    .load(Ordering::Acquire)
                    .wrapping_sub(1)
                    .wrapping_sub(acked);
                let max_in_flight = if hw.is_some() { 8u32 } else { 3u32 };
                if in_flight >= max_in_flight && last_sent_at.elapsed() < Duration::from_millis(250) {
                    stat_ack_waits = stat_ack_waits.saturating_add(1);
                    win32::sleep_half_ms();
                    continue;
                }

                let frame_interval = Duration::from_millis((1000 / fps).max(1));
                let frame_start = Instant::now();

                if last_desktop_sync.elapsed() >= Duration::from_millis(250) {
                    let _ = win32::sync_thread_to_input_desktop();
                    last_desktop_sync = Instant::now();
                }

                if last_cursor_poll.elapsed() >= Duration::from_millis(25) {
                    last_cursor_poll = Instant::now();
                    let cur_shape = win32::detect_cursor_shape();
                    if cur_shape != last_cursor_shape {
                        last_cursor_shape = cur_shape;
                        if net_tx.send(TcpMessage::CursorShape(cur_shape)).is_err() {
                            break;
                        }
                    }
                }

                // Live resolution/quality or refresh-rate hot-switch (e.g. Original/2K/1K or
                // dragging Viewer between 144Hz and 60Hz monitors) without restarting viewer!
                let quality_changed = active_quality != desired_quality;
                let fps_changed = active_fps != fps as u32;
                if hw.is_some() && (quality_changed || fps_changed) {
                    let _ = hw.take();
                    active_quality = desired_quality;
                    active_fps = fps as u32;
                    hw = HwH264Streamer::new(fps as u32, desired_quality, Arc::clone(&hw_on_packet));
                    hw_consecutive_no_output = 0;
                    ctl.force_keyframe.store(true, Ordering::Release);
                    let q_str = crate::config::RemoteQuality::from_wire(desired_quality).as_str();
                    let enc_name = hw
                        .as_ref()
                        .map(|h| h.encoder_name.as_str())
                        .unwrap_or("reinit");
                    sink.log(if is_zh() {
                        format!("[远程桌面] 已实时切换 GPU 硬编配置 -> {q_str} @ {fps}fps（{enc_name}）")
                    } else {
                        format!("[Screen] Live-switched GPU H.264 stream -> {q_str} @ {fps}fps ({enc_name})")
                    });
                    if let Some(ref h) = hw
                        && let Some(ref diag) = h.dgpu_diag
                    {
                        sink.log(format!("[Screen] Dual-GPU diag: {diag}"));
                    }
                }

                // Always allow recovering from tile fallback -> Pure-GPU HW H.264 (e.g. after Display Wake,
                // UAC Secure Desktop exit, GPU reset, or user switching quality to 1K/2K/Original)!
                let retry_gap = if quality_changed {
                    Duration::ZERO
                } else if hw_retry_attempts <= 3 {
                    Duration::from_secs(1)
                } else {
                    Duration::from_secs(5)
                };
                if hw.is_none() && last_hw_retry.elapsed() >= retry_gap {
                    dxgi = None;
                    active_quality = desired_quality;
                    active_fps = fps as u32;
                    hw = HwH264Streamer::new(fps as u32, desired_quality, Arc::clone(&hw_on_packet));
                    last_hw_retry = Instant::now();
                    if let Some(ref h) = hw {
                        hw_retry_attempts = 0;
                        hw_consecutive_no_output = 0;
                        ctl.force_keyframe.store(true, Ordering::Release);
                        let enc_name = h.encoder_name.clone();
                        let q_str = crate::config::RemoteQuality::wire_label(desired_quality);
                        sink.log(if is_zh() {
                            format!("[远程桌面] 已恢复纯 GPU 硬件 H.264 视频流（{enc_name}，画质={q_str}）。")
                        } else {
                            format!("[Screen] Resumed Pure-GPU Hardware H.264 ({enc_name}, quality={q_str}).")
                        });
                    } else {
                        hw_retry_attempts = hw_retry_attempts.saturating_add(1);
                    }
                }

                if hw.is_none() && dxgi.is_none() && last_dxgi_retry.elapsed() >= Duration::from_secs(1) {
                    dxgi = DxgiCapturer::new();
                    last_dxgi_retry = Instant::now();
                }

                let want_key = fresh_enable || ctl.force_keyframe.swap(false, Ordering::AcqRel);
                let mut used_dxgi_wait = false;
                let mut outgoing_msg: Option<TcpMessage> = None;

                if let Some(ref mut h) = hw {
                    used_dxgi_wait = true;
                    // Pace HW capture to the Viewer monitor's refresh rate (e.g. 60 fps for a 59.94 Hz
                    // panel). Sampling the 120 Hz desktop at ~2x the display rate made the Viewer drop
                    // every other frame at drifting phases -> uneven motion steps = ghost/double edges.
                    // Sleeping (instead of skipping DXGI frames) keeps the newest accumulated desktop
                    // image, so the final position of a drag is never lost.
                    // Anchored to the previous *capture start* (not its completion): the 4K same-GPU
                    // QSV path encodes synchronously (~15ms), and measuring from completion made every
                    // frame wait encode+interval, halving 4K to 30 fps on a 60 Hz desktop.
                    if !want_key && fps < 120 {
                        let min_gap = Duration::from_micros(1_000_000 / fps)
                            .saturating_sub(Duration::from_micros(300));
                        let since = last_hw_cap_at.elapsed();
                        if since < min_gap {
                            thread::sleep(min_gap - since);
                        }
                    }
                    let wait_ms = if want_key {
                        24
                    } else {
                        frame_interval.as_millis().clamp(2, 8) as u32
                    };
                    let t_cap = Instant::now();
                    match h.capture_and_submit(wait_ms, want_key) {
                        HwCaptureStep::Submitted => {
                            last_hw_cap_at = t_cap;
                            hw_consecutive_no_output = 0;
                            stat_dwm_skip = stat_dwm_skip.saturating_add(h.last_dwm_skipped);
                            last_sent_at = Instant::now();
                        }
                        HwCaptureStep::SharpPatch { pkt, tiles, enc_us } => {
                            last_hw_cap_at = t_cap;
                            hw_consecutive_no_output = 0;
                            stat_sharp_frames = stat_sharp_frames.saturating_add(1);
                            stat_sharp_bytes = stat_sharp_bytes.saturating_add(pkt.data.len() as u64);
                            stat_sharp_tiles = stat_sharp_tiles.saturating_add(tiles as u64);
                            stat_sharp_us = stat_sharp_us.saturating_add(enc_us);
                            let seq = next_seq.fetch_add(1, Ordering::AcqRel);
                            outgoing_msg = Some(TcpMessage::VideoFrame {
                                seq,
                                width: pkt.width,
                                height: pkt.height,
                                codec: VIDEO_CODEC_LOSSLESS_TILES,
                                keyframe: pkt.keyframe,
                                data: pkt.data,
                            });
                        }
                        HwCaptureStep::NoOutput => {
                            hw_consecutive_no_output = hw_consecutive_no_output.saturating_add(1);
                            if want_key {
                                ctl.force_keyframe.store(true, Ordering::Release);
                            }
                            // Self-healing watchdog: if GPU encoder stalls completely, fall back cleanly!
                            if hw_consecutive_no_output >= 2 {
                                hw = None;
                                hw_retry_attempts = 4; // retry after 5s
                                last_hw_retry = Instant::now();
                                hw_consecutive_no_output = 0;
                                used_dxgi_wait = false;
                                encoder.reset();
                                dxgi = DxgiCapturer::new();
                                last_dxgi_retry = Instant::now();
                                ctl.force_keyframe.store(true, Ordering::Release);
                                sink.log(tr(
                                    "[Screen] Hardware H.264 produced no output — switched to DXGI tile mode.",
                                    "[远程桌面] 硬件 H.264 编码无输出，已自动回退到 DXGI 高速瓦片模式。",
                                ));
                            }
                        }
                        HwCaptureStep::Timeout | HwCaptureStep::NoPixelChange => {
                            stat_timeouts = stat_timeouts.saturating_add(1);
                            if want_key {
                                ctl.force_keyframe.store(true, Ordering::Release);
                            } else if let Some((pkt, tiles, enc_us)) =
                                h.poll_static_refinement(&mut gdi_capturer)
                            {
                                stat_sharp_frames = stat_sharp_frames.saturating_add(1);
                                stat_sharp_bytes = stat_sharp_bytes.saturating_add(pkt.data.len() as u64);
                                stat_sharp_tiles = stat_sharp_tiles.saturating_add(tiles as u64);
                                stat_sharp_us = stat_sharp_us.saturating_add(enc_us);
                                let seq = next_seq.fetch_add(1, Ordering::AcqRel);
                                outgoing_msg = Some(TcpMessage::VideoFrame {
                                    seq,
                                    width: pkt.width,
                                    height: pkt.height,
                                    codec: VIDEO_CODEC_LOSSLESS_TILES,
                                    keyframe: pkt.keyframe,
                                    data: pkt.data,
                                });
                            }
                        }
                        HwCaptureStep::AccessLost => {
                            // Desktop switched (e.g. UAC Secure Desktop) or monitor just powered off:
                            // release HW duplication; only fall back to GDI if display is still awake!
                            hw = None;
                            hw_consecutive_no_output = 0;
                            last_hw_retry = Instant::now();
                            used_dxgi_wait = false;
                            encoder.reset();
                            if win32::current_power_state().0 == protocol::POWER_STATE_AWAKE
                                && let Some((bgra, w, h)) = gdi_capturer.capture()
                                && let Some(frame) = encoder.encode(bgra, w, h, true)
                            {
                                let seq = next_seq.fetch_add(1, Ordering::AcqRel);
                                outgoing_msg = Some(TcpMessage::ScreenFrame {
                                    seq,
                                    width: frame.width,
                                    height: frame.height,
                                    keyframe: frame.keyframe,
                                    data: frame.data,
                                });
                            }
                        }
                    }
                } else {
                    let encoded = if let Some(ref mut cap) = dxgi {
                        used_dxgi_wait = true;
                        if !want_key && fps < 120 {
                            let min_gap = Duration::from_micros(1_000_000 / fps)
                                .saturating_sub(Duration::from_micros(300));
                            let since = last_hw_cap_at.elapsed();
                            if since < min_gap {
                                thread::sleep(min_gap - since);
                            }
                        }
                        let t_cap = Instant::now();
                        let wait_ms = if want_key {
                            32
                        } else {
                            frame_interval.as_millis().clamp(4, 16) as u32
                        };
                        match cap.acquire_and_process(wait_ms, want_key, |mf| {
                            encoder.encode_strided_with_moves(
                                mf.data,
                                mf.pitch,
                                mf.width,
                                mf.height,
                                mf.move_rects,
                                mf.dirty_rects,
                                want_key,
                            )
                        }) {
                            DxgiStep::Frame(opt) => {
                                if opt.is_some() {
                                    last_hw_cap_at = t_cap;
                                }
                                opt
                            }
                            DxgiStep::Timeout | DxgiStep::NoPixelChange => {
                                if want_key {
                                    if let Some((bgra, w, h)) = gdi_capturer.capture() {
                                        encoder.encode(bgra, w, h, true)
                                    } else {
                                        ctl.force_keyframe.store(true, Ordering::Release);
                                        None
                                    }
                                } else {
                                    encoder.encode_pending_refinement()
                                }
                            }
                            DxgiStep::AccessLost => {
                                dxgi = None;
                                last_dxgi_retry = Instant::now();
                                used_dxgi_wait = false;
                                if win32::current_power_state().0 == protocol::POWER_STATE_AWAKE
                                    && let Some((bgra, w, h)) = gdi_capturer.capture()
                                {
                                    encoder.encode(bgra, w, h, want_key)
                                } else {
                                    None
                                }
                            }
                        }
                    } else if let Some((bgra, w, h)) = gdi_capturer.capture() {
                        encoder.encode(bgra, w, h, want_key)
                    } else {
                        None
                    };

                    if let Some(frame) = encoded {
                        let seq = next_seq.fetch_add(1, Ordering::AcqRel);
                        outgoing_msg = Some(TcpMessage::ScreenFrame {
                            seq,
                            width: frame.width,
                            height: frame.height,
                            keyframe: frame.keyframe,
                            data: frame.data,
                        });
                    }
                }

                if let Some(msg) = outgoing_msg {
                    last_sent_at = Instant::now();
                    if net_tx.send(msg).is_err() {
                        break;
                    }
                }

                if stat_win.elapsed() >= Duration::from_secs(5) {
                    let sf = stat_frames.swap(0, Ordering::Relaxed);
                    let sb = stat_bytes.swap(0, Ordering::Relaxed);
                    let se = stat_enc_us.swap(0, Ordering::Relaxed);
                    let n_us = net_send_us.swap(0, Ordering::Relaxed);
                    let n_cnt = net_send_cnt.swap(0, Ordering::Relaxed);
                    if let Some(ref h) = hw
                        && (sf > 0 || stat_sharp_frames > 0)
                    {
                        let sharp_str = if stat_sharp_frames > 0 {
                            let s_kb =
                                stat_sharp_bytes as f64 / (stat_sharp_frames as f64 * 1024.0);
                            let s_ms =
                                stat_sharp_us as f64 / (stat_sharp_frames as f64 * 1000.0);
                            format!(
                                " | sharp={} ({:.1} KB/f, {} tiles, {:.1}ms)",
                                stat_sharp_frames, s_kb, stat_sharp_tiles, s_ms
                            )
                        } else {
                            String::new()
                        };
                        if sf > 0 {
                            let secs = stat_win.elapsed().as_secs_f64().max(0.1);
                            let avg_fps = sf as f64 / secs;
                            let avg_kb = (sb as f64) / (sf as f64 * 1024.0);
                            let avg_enc_ms = (se as f64) / (sf as f64 * 1000.0);
                            let avg_net_ms = if n_cnt > 0 {
                                (n_us as f64) / (n_cnt as f64 * 1000.0)
                            } else {
                                0.0
                            };
                            let (ew, eh) = h.enc_dims();
                            let stage_str = if let Some((st_n, cs_u, map_u, txw_u, up_u, nv_u)) =
                                h.take_stage_stats()
                                && st_n > 0
                            {
                                let d = st_n as f64 * 1000.0;
                                format!(
                                    " (cs={:.1} map={:.1} txw={:.1} up={:.1} nv={:.1})",
                                    cs_u as f64 / d,
                                    map_u as f64 / d,
                                    txw_u as f64 / d,
                                    up_u as f64 / d,
                                    nv_u as f64 / d
                                )
                            } else {
                                String::new()
                            };
                            sink.log(format!(
                                "[Screen] HW H.264 telemetry ({ew}x{eh}): {:.1} fps | avg {:.1} KB/f | enc {:.1}ms{stage_str} | net {:.1}ms | ack_waits={} | dwm_skip={} | idle={}{sharp_str}",
                                avg_fps, avg_kb, avg_enc_ms, avg_net_ms, stat_ack_waits, stat_dwm_skip, stat_timeouts
                            ));
                        } else {
                            let (ew, eh) = h.enc_dims();
                            sink.log(format!(
                                "[Screen] Static lossless 4:4:4 active ({ew}x{eh}):{sharp_str} | idle={}",
                                stat_timeouts
                            ));
                        }
                    }
                    stat_win = Instant::now();
                    stat_dwm_skip = 0;
                    stat_ack_waits = 0;
                    stat_timeouts = 0;
                    stat_sharp_frames = 0;
                    stat_sharp_bytes = 0;
                    stat_sharp_tiles = 0;
                    stat_sharp_us = 0;
                }

                let spent = frame_start.elapsed();
                if spent < frame_interval && !used_dxgi_wait {
                    thread::sleep(frame_interval - spent);
                }
            }
            drop(hw);
            drop(hw_on_packet);
            drop(net_tx);
            if let Some(h) = net_handle {
                let _ = h.join();
            }
        })
        .ok()
}

fn run_session(
    target: SocketAddr,
    use_wan_mux: bool,
    cfg: &ClientConfig,
    shutdown: &Arc<AtomicBool>,
    sink: &EventSink,
    session_authed: &mut bool,
) -> io::Result<()> {
    let connect_timeout = Duration::from_millis(if use_wan_mux { 4000 } else { 1500 });
    let mut stream = TcpStream::connect_timeout(&target, connect_timeout)?;
    win32::tune_tcp_stream(&stream);
    let hs_timeout = Duration::from_secs(if use_wan_mux { 5 } else { 2 });
    let _ = stream.set_read_timeout(Some(hs_timeout));
    let _ = stream.set_write_timeout(Some(hs_timeout));

    if use_wan_mux {
        stream.write_all(b"RKVM")?;
        stream.flush()?;
    }

    let (session_id, session_keys) = protocol::client_handshake(&mut stream, &cfg.secret)?;
    *session_authed = true;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));

    let accel = crypto::active_accel_name();
    let tag_zh = if use_wan_mux { "公网反连" } else { "局域网" };
    let tag_en = if use_wan_mux { "WAN" } else { "LAN" };
    sink.log(if is_zh() {
        format!("[已连接] 已通过{tag_zh}连接到主控端 {target}（AES-256-GCM 硬件加速加密 [{accel}]）！等待主电脑/手机切换控制...")
    } else {
        format!("[Connected] Connected to {tag_en} host {target} (AES-256-GCM HW accelerated [{accel}])! Ready for control.")
    });
    sink.status(
        if is_zh() {
            format!("已连接主电脑 ({target} · {tag_zh}) — 硬件加密通道就绪")
        } else {
            format!("Connected ({target} · {tag_en}) — HW Encrypted")
        },
        StatusLevel::Connected,
    );

    let state = Arc::new(Mutex::new(ClientState::new(cfg, sink.clone())));
    let session_alive = Arc::new(AtomicBool::new(true));

    let write_stream = stream.try_clone()?;
    let tcp_writer = Arc::new(Mutex::new(EncryptedWriter::new(
        write_stream,
        session_keys.c2s_tcp_key.clone(),
        session_keys.c2s_tcp_nonce_prefix,
    )));
    // Immediately identify this device (stable ID + friendly name + WAN/LAN tag + reverse caps)
    let resolved_device_id = {
        let fallback_name = std::env::var("COMPUTERNAME")
            .ok()
            .map(|s| protocol::sanitize_device_field(&s, 96))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Laptop".to_string());
        let device_id = if cfg.device_id.trim().is_empty() {
            format!("dev-{fallback_name}")
        } else {
            cfg.device_id.trim().to_string()
        };
        let device_name = if cfg.device_name.trim().is_empty() {
            fallback_name
        } else {
            cfg.device_name.trim().to_string()
        };
        if let Ok(mut w) = tcp_writer.lock() {
            let _ = TcpMessage::DeviceHello {
                device_id: device_id.clone(),
                device_name,
                is_wan: use_wan_mux,
                caps: CAP_REVERSE_V1,
            }
            .write_to(&mut *w);
            let _ = w.flush();
        }
        device_id
    };
    // Report physical NIC MACs on LAN for zero-config Wake-on-LAN (skip on WAN so home WoL MAC is never polluted)
    if !use_wan_mux {
        let macs = win32::local_physical_macs();
        if !macs.is_empty()
            && let Ok(mut w) = tcp_writer.lock()
        {
            let _ = TcpMessage::WakeInfo { macs }.write_to(&mut *w);
            let _ = w.flush();
        }
    }
    let mut reader = EncryptedReader::new(
        stream,
        session_keys.s2c_tcp_key.clone(),
        session_keys.s2c_tcp_nonce_prefix,
    );
    let mut incoming = IncomingTransfer::default();
    let mut udp_thread: Option<thread::JoinHandle<()>> = None;
    let screen_ctl = Arc::new(ScreenStreamShared::new());
    let audio_enabled = Arc::new(AtomicBool::new(false));
    let mute_local_speakers = Arc::new(AtomicBool::new(false));
    let audio_udp_sock: Arc<Mutex<Option<Arc<UdpSocket>>>> = Arc::new(Mutex::new(None));

    // Reverse Control Manager & dual-queue async TX pump (reliable control + bounded high-freq input)
    let rev_active = Arc::new(AtomicBool::new(false));
    let rev_active_lease_id = Arc::new(AtomicU64::new(0));
    let rev_mouse_udp_seq = Arc::new(AtomicU32::new(1));
    let (rev_ctrl_tx, rev_ctrl_rx) = mpsc::channel::<RevCtrlCmd>();
    let (rev_input_tx, rev_input_rx) = mpsc::sync_channel::<RevInputCmd>(256);
    let rev_tx_thread = spawn_reverse_tx_pump(
        rev_ctrl_rx,
        rev_input_rx,
        Arc::clone(&tcp_writer),
        Arc::clone(&audio_udp_sock),
        session_id,
        session_keys.c2s_udp_key.clone(),
        session_keys.c2s_udp_salt,
        Arc::clone(&rev_mouse_udp_seq),
        Arc::clone(&rev_active_lease_id),
        Arc::clone(&session_alive),
        Arc::clone(shutdown),
    );
    // In `--system-client` mode, audio is forwarded to the interactive GUI process via port 24814;
    // in normal interactive client mode, play Desktop audio directly via WASAPI AudioPlayer.
    let local_rev_audio = if is_running_as_system_client() {
        None
    } else {
        let log_sink = sink.clone();
        Some(Arc::new(audio::AudioPlayer::start(move |msg| {
            log_sink.log(msg);
        })))
    };
    let rev_mgr = Arc::new(ReverseClientManager::new(
        session_id,
        resolved_device_id,
        use_wan_mux,
        cfg.edge_barrier.max(1),
        Arc::clone(&rev_active),
        Arc::clone(&rev_active_lease_id),
        Arc::clone(&rev_mouse_udp_seq),
        rev_ctrl_tx,
        rev_input_tx,
        local_rev_audio,
        sink.clone(),
    ));
    let _rev_session_reg = ActiveReverseManagerGuard::install(Arc::clone(&rev_mgr));
    let rev_watchdog_thread = spawn_reverse_watchdog_thread(
        Arc::clone(&rev_mgr),
        Arc::clone(&session_alive),
        Arc::clone(shutdown),
    );
    if rev_tx_thread.is_none() || rev_watchdog_thread.is_none() {
        rev_mgr.mark_infra_unavailable();
    }

    let audio_thread = {
        let en = Arc::clone(&audio_enabled);
        let mute_sp = Arc::clone(&mute_local_speakers);
        let alive = Arc::clone(&session_alive);
        let stop = Arc::clone(shutdown);
        let udp_slot = Arc::clone(&audio_udp_sock);
        let tcp_w = Arc::clone(&tcp_writer);
        let a_udp_key = session_keys.c2s_udp_key.clone();
        let a_udp_salt = session_keys.c2s_udp_salt;
        let a_sink = sink.clone();
        let a_rev_active = Arc::clone(&rev_active);
        thread::Builder::new()
            .name("client-audio-tx".into())
            .spawn(move || {
                let mut cached_udp: Option<Arc<UdpSocket>> = None;
                let mut udp_buf = Vec::with_capacity(1024);
                let mut udp_audio_saturated = false;
                audio::run_loopback_capture_loop(
                    en,
                    mute_sp,
                    alive,
                    stop,
                    move |seq, pcm| {
                        if a_rev_active.load(Ordering::Acquire) {
                            return;
                        }
                        if seq >= UDP_SEQ_SATURATION_LIMIT {
                            udp_audio_saturated = true;
                        }
                        if !udp_audio_saturated
                            && cached_udp.is_none()
                            && let Ok(g) = udp_slot.lock()
                        {
                            cached_udp = g.clone();
                        }
                        if !udp_audio_saturated
                            && let Some(ref sock) = cached_udp
                        {
                            if protocol::encode_udp_audio_packet(
                                session_id,
                                seq,
                                pcm,
                                &a_udp_key,
                                &a_udp_salt,
                                &mut udp_buf,
                            ) {
                                let _ = sock.send(&udp_buf);
                            }
                        } else if let Ok(mut w) = tcp_w.lock() {
                            let _ = TcpMessage::AudioFrame {
                                seq,
                                pcm: pcm.to_vec(),
                            }
                            .write_to(&mut *w)
                            .and_then(|_| w.flush());
                        }
                    },
                    move |msg| a_sink.log(msg),
                );
            })
            .ok()
    };
    let screen_thread = spawn_screen_stream_thread(
        Arc::clone(&screen_ctl),
        Arc::clone(&tcp_writer),
        Arc::clone(&session_alive),
        Arc::clone(shutdown),
        sink.clone(),
    );
    let mut last_rx = Instant::now();
    let mut last_clip_poll = Instant::now();
    let mut privacy = PrivacyController::new();
    let (init_pwr, mut last_pwr_seq) = win32::current_power_state();
    if init_pwr != protocol::POWER_STATE_AWAKE
        && let Ok(mut w) = tcp_writer.lock()
    {
        let _ = TcpMessage::PowerState(init_pwr).write_to(&mut *w);
        let _ = w.flush();
    }

    let result = loop {
        if shutdown.load(Ordering::Relaxed) {
            break Ok(());
        }
        // If user exited Privacy Blank Screen locally on Laptop via Ctrl+Alt+B, notify Host immediately!
        if privacy.poll_local_escape() {
            if let Ok(mut st) = state.lock() {
                st.privacy_blanked = false;
                st.sync_cursor_visibility();
            }
            if let Ok(mut w) = tcp_writer.lock() {
                let _ = TcpMessage::BlankScreen(false).write_to(&mut *w);
                let _ = w.flush();
            }
            sink.log(tr(
                "[Privacy] Restored laptop screen via local Ctrl+Alt+B escape hotkey.",
                "[隐私息屏] 已通过笔记本本地 Ctrl+Alt+B 快捷键恢复亮屏。",
            ));
        }
        // Immediately notify Host when Laptop monitor turns off, enters Sleep, or wakes up!
        let (cur_pwr, cur_seq) = win32::current_power_state();
        if cur_seq != last_pwr_seq {
            last_pwr_seq = cur_seq;
            match cur_pwr {
                protocol::POWER_STATE_DISPLAY_OFF => sink.log(tr(
                    "[Power] Display turned off -> notifying host.",
                    "[电源] 笔记本已息屏 -> 已通知台式机同步黑屏。",
                )),
                protocol::POWER_STATE_SLEEPING => sink.log(tr(
                    "[Power] Entering sleep -> notifying host.",
                    "[电源] 笔记本正在休眠 -> 已通知台式机同步黑屏。",
                )),
                _ => sink.log(tr(
                    "[Power] Display turned on -> resuming stream.",
                    "[电源] 笔记本屏幕已点亮 -> 正在恢复画面。",
                )),
            }
            if let Ok(mut w) = tcp_writer.lock() {
                let _ = TcpMessage::PowerState(cur_pwr).write_to(&mut *w);
                let _ = w.flush();
            }
            if cur_pwr == protocol::POWER_STATE_AWAKE {
                screen_ctl.force_keyframe.store(true, Ordering::Release);
            }
        }
        match TcpMessage::read_from(&mut reader) {
            Ok(msg) => {
                last_rx = Instant::now();
                let in_reverse = rev_active.load(Ordering::Acquire);
                match msg {
                    TcpMessage::UdpEnable { server_udp_port } => {
                        if udp_thread.is_none()
                            && let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
                        {
                            let server_udp = SocketAddr::new(target.ip(), server_udp_port);
                            let _ = sock.connect(server_udp);
                            let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
                            let sock = Arc::new(sock);
                            if let Ok(mut slot) = audio_udp_sock.lock() {
                                *slot = Some(Arc::clone(&sock));
                            }

                            for probe_seq in 0..3u32 {
                                let probe = protocol::encode_udp_packet(
                                    UDP_KIND_PROBE,
                                    session_id,
                                    probe_seq,
                                    0,
                                    0,
                                    &session_keys.c2s_udp_key,
                                    &session_keys.c2s_udp_salt,
                                );
                                let _ = sock.send(&probe);
                                thread::sleep(Duration::from_millis(15));
                            }

                            let u_state = Arc::clone(&state);
                            let u_writer = Arc::clone(&tcp_writer);
                            let u_screen_ctl = Arc::clone(&screen_ctl);
                            let u_alive = Arc::clone(&session_alive);
                            let u_stop = Arc::clone(shutdown);
                            let u_sink = sink.clone();
                            let u_udp_key = session_keys.s2c_udp_key.clone();
                            let u_udp_salt = session_keys.s2c_udp_salt;
                            let u_rev_active = Arc::clone(&rev_active);
                            let u_rev_mgr = Arc::clone(&rev_mgr);
                            udp_thread = thread::Builder::new()
                                .name("client-udp-rx".into())
                                .spawn(move || {
                                    win32::boost_current_thread_priority();
                                    // Expanded to 2048B to accommodate 1425B encrypted `UDP_KIND_REV_AUDIO (9)` packets!
                                    let mut buf = [0u8; 2048];
                                    let mut last_seq: u32 = 0;
                                    while u_alive.load(Ordering::Relaxed)
                                        && !u_stop.load(Ordering::Relaxed)
                                    {
                                        let Ok(first_n) = sock.recv(&mut buf) else {
                                            continue;
                                        };
                                        // Non-blocking drain + coalescing: if a SendInput spike or
                                        // Wi-Fi burst queued multiple UDP mouse packets, collapse
                                        // all stale intermediate coordinates into ONE fresh position
                                        // while delivering every ScreenAck & reverse audio packet immediately!
                                        let mut latest_abs: Option<(u16, u16)> = None;
                                        let mut sum_dx: i32 = 0;
                                        let mut sum_dy: i32 = 0;

                                        let mut handle_pkt = |raw: &mut [u8]| {
                                            if raw.is_empty() {
                                                return;
                                            }
                                            // Reverse Desktop audio over LAN UDP (`UDP_KIND_REV_AUDIO = 9`)
                                            if raw[0] == UDP_KIND_REV_AUDIO {
                                                if u_rev_active.load(Ordering::Acquire)
                                                    && let Some((aseq, pcm)) =
                                                        protocol::decode_udp_audio_packet_with_kind(
                                                            raw,
                                                            UDP_KIND_REV_AUDIO,
                                                            session_id,
                                                            &u_udp_key,
                                                            &u_udp_salt,
                                                        )
                                                {
                                                    u_rev_mgr.on_reverse_audio(aseq, pcm);
                                                }
                                                return;
                                            }

                                            // Role mutual-exclusion guard: while reverse control is Active,
                                            // unconditionally drop all stale forward UDP mouse datagrams!
                                            if u_rev_active.load(Ordering::Acquire) {
                                                return;
                                            }

                                            if let Some(pkt) = protocol::decode_udp_packet(
                                                raw,
                                                session_id,
                                                &u_udp_key,
                                                &u_udp_salt,
                                            ) {
                                                // Fast UDP ScreenAck uses its own monotonic sequence space
                                                // completely independent of mouse movement packets & TCP!
                                                if pkt.kind == UDP_KIND_SCREEN_ACK {
                                                    u_screen_ctl.advance_acked_seq(pkt.seq);
                                                    return;
                                                }
                                                if last_seq != 0
                                                    && (pkt.seq.wrapping_sub(last_seq) as i32) <= 0
                                                {
                                                    return;
                                                }
                                                last_seq = pkt.seq;
                                                if pkt.kind == UDP_KIND_MOVE {
                                                    sum_dx += pkt.dx as i32;
                                                    sum_dy += pkt.dy as i32;
                                                } else if pkt.kind == UDP_KIND_ABS {
                                                    latest_abs = Some((pkt.dx as u16, pkt.dy as u16));
                                                }
                                            }
                                        };

                                        handle_pkt(&mut buf[..first_n]);
                                        if sock.set_nonblocking(true).is_ok() {
                                            for _ in 0..128 {
                                                match sock.recv(&mut buf) {
                                                    Ok(n) => handle_pkt(&mut buf[..n]),
                                                    Err(_) => break,
                                                }
                                            }
                                            let _ = sock.set_nonblocking(false);
                                        }

                                        // Re-check `rev_active` before applying coalesced forward deltas
                                        // (strictly blocks forward self-heal `st.active = true` during reverse control!).
                                        if u_rev_active.load(Ordering::Acquire) {
                                            continue;
                                        }

                                        if sum_dx != 0 || sum_dy != 0 {
                                            let cdx = sum_dx.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                                            let cdy = sum_dy.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                                            let leave = {
                                                let mut st = u_state.lock().unwrap();
                                                // Re-verify `rev_active` UNDER `u_state` lock to eliminate
                                                // TOCTOU between TCP ReverseDecision activation and UDP rx!
                                                if u_rev_active.load(Ordering::Acquire) {
                                                    None
                                                } else {
                                                    // UDP_KIND_MOVE is exclusively emitted by Desktop's Edge-Switch
                                                    // hook (`remote_active == true`). Self-heal `st.active` if `Enter`
                                                    // was ever delayed or cleared so edge-return is NEVER trapped!
                                                    if !st.active {
                                                        st.active = true;
                                                        st.entered_at = Instant::now();
                                                        if !st.privacy_blanked && st.cursor_hider.is_hidden() {
                                                            st.cursor_hider.restore();
                                                        }
                                                    }
                                                    st.handle_mouse_move(cdx, cdy)
                                                        .map(|r| (r, st.take_changed_clipboard()))
                                                }
                                            };
                                            if let Some((ratio, clip)) = leave
                                                && !u_rev_active.load(Ordering::Acquire)
                                            {
                                                send_leave_to_server(&u_writer, clip, ratio, &u_sink);
                                            }
                                        }
                                        if let Some((nx, ny)) = latest_abs {
                                            let mut st = u_state.lock().unwrap();
                                            if !u_rev_active.load(Ordering::Acquire) {
                                                st.handle_mouse_abs(nx, ny);
                                            }
                                        }
                                    }
                                })
                                .ok();
                            sink.log(if is_zh() {
                                format!("[加速] UDP 鼠标极速通道已启用 (目标 {server_udp})")
                            } else {
                                format!("[UDP] Fast mouse path active (target {server_udp})")
                            });
                        }
                    }
                    TcpMessage::HostCaps {
                        flags,
                        policy,
                        monitor_count,
                        host_id,
                        host_name,
                    } => {
                        rev_mgr.on_host_caps(flags, policy, monitor_count, host_id, host_name);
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
                        // Forward teardown runs ONLY if ReverseClientManager validates & accepts
                        // the Pending -> Active transition (prevents late/zero-lease Approved from
                        // killing active forward control or laptop streaming!).
                        rev_mgr.on_reverse_decision_with_cleanup(
                            request_id,
                            status,
                            reason,
                            granted_mode,
                            granted_kind,
                            lease_id,
                            ttl_sec,
                            return_edge,
                            || {
                                screen_ctl.enabled.store(false, Ordering::SeqCst);
                                audio_enabled.store(false, Ordering::SeqCst);
                                mute_local_speakers.store(false, Ordering::SeqCst);
                                if let Ok(mut st) = state.lock() {
                                    st.active = false;
                                    st.viewer_active = false;
                                    st.release_all();
                                }
                            },
                        );
                    }
                    TcpMessage::ReverseRevoke {
                        lease_id,
                        request_id,
                        reason,
                    } => {
                        rev_mgr.on_reverse_revoke(lease_id, request_id, reason);
                    }
                    TcpMessage::ReverseHeartbeat {
                        lease_id,
                        seq,
                        remaining_sec,
                    } => {
                        rev_mgr.on_host_heartbeat(lease_id, seq, remaining_sec);
                    }
                    TcpMessage::ReverseHostMeta {
                        lease_id,
                        active_monitor,
                        flags,
                        monitors,
                    } => {
                        rev_mgr.on_host_meta(lease_id, active_monitor, flags, monitors);
                    }
                    TcpMessage::TrustGrant {
                        grant,
                        scope,
                        host_id,
                        trust_token,
                    } => {
                        rev_mgr.on_trust_grant(grant, scope, host_id, trust_token);
                    }
                    TcpMessage::Leave { pos_ratio } => {
                        if in_reverse {
                            rev_mgr.on_host_leave(pos_ratio);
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
                        if in_reverse {
                            rev_mgr.on_host_video_frame(seq, width, height, codec, keyframe, data);
                        }
                    }
                    TcpMessage::ScreenFrame {
                        seq,
                        width,
                        height,
                        keyframe,
                        data,
                    } => {
                        if in_reverse {
                            rev_mgr.on_host_screen_frame(seq, width, height, keyframe, data);
                        }
                    }
                    TcpMessage::CursorShape(shape) => {
                        if in_reverse {
                            rev_mgr.on_host_cursor_shape(shape);
                        }
                    }
                    TcpMessage::AudioFrame { seq, pcm } => {
                        if in_reverse {
                            rev_mgr.on_reverse_audio(seq, &pcm);
                        }
                    }
                    TcpMessage::Enter {
                        entry_edge,
                        pos_ratio,
                    } => {
                        if !in_reverse {
                            win32::wake_display_now();
                            state.lock().unwrap().handle_enter(entry_edge, pos_ratio);
                        }
                    }
                    TcpMessage::MouseMove { dx, dy } => {
                        if !in_reverse {
                            let leave = {
                                let mut st = state.lock().unwrap();
                                st.handle_mouse_move(dx, dy)
                                    .map(|r| (r, st.take_changed_clipboard()))
                            };
                            if let Some((ratio, clip)) = leave {
                                send_leave_to_server(&tcp_writer, clip, ratio, sink);
                            }
                        }
                    }
                    TcpMessage::MouseAbs { norm_x, norm_y } => {
                        if !in_reverse {
                            state.lock().unwrap().handle_mouse_abs(norm_x, norm_y);
                        }
                    }
                    TcpMessage::MouseButton { button, down } => {
                        if !in_reverse {
                            state.lock().unwrap().handle_button(button, down);
                        }
                    }
                    TcpMessage::MouseWheel { delta, horizontal } => {
                        if !in_reverse {
                            let allowed = {
                                let st = state.lock().unwrap();
                                st.active || st.viewer_active
                            };
                            if allowed {
                                let _ = win32::send_mouse_wheel(delta, horizontal);
                            }
                        }
                    }
                    TcpMessage::ScreenControl {
                        enable,
                        max_fps,
                        full_refresh,
                        quality,
                        hide_remote_cursor,
                    } => {
                        if in_reverse {
                            continue;
                        }
                        {
                            let mut st = state.lock().unwrap();
                            st.viewer_active = enable;
                            st.keep_cursor_visible = match hide_remote_cursor {
                                Some(hide) => !hide,
                                None => crate::config::RemoteQuality::is_wan(quality),
                            };
                            st.sync_cursor_visibility();
                        }
                        screen_ctl.max_fps.store(max_fps.clamp(5, 120), Ordering::Relaxed);
                        let prev_q = screen_ctl.quality.swap(quality, Ordering::AcqRel);
                        if full_refresh || prev_q != quality {
                            screen_ctl.force_keyframe.store(true, Ordering::Release);
                        }
                        let prev_en = screen_ctl.enabled.swap(enable, Ordering::AcqRel);
                        mute_local_speakers.store(enable, Ordering::Release);
                        if enable && !prev_en {
                            let (cur_pwr, _) = win32::current_power_state();
                            if cur_pwr != protocol::POWER_STATE_AWAKE
                                && let Ok(mut w) = tcp_writer.lock()
                            {
                                let _ = TcpMessage::PowerState(cur_pwr).write_to(&mut *w);
                                let _ = w.flush();
                            }
                            sink.log(tr(
                                "[Screen] Host opened Remote Desktop viewer — streaming live display.",
                                "[远程桌面] 主控端已打开远程桌面窗口，正在实时传输本机画面。",
                            ));
                        } else if !enable && prev_en {
                            sink.log(tr(
                                "[Screen] Remote Desktop viewer closed — stopped screen capture.",
                                "[远程桌面] 主控端已关闭远程桌面窗口，已停止画面采集。",
                            ));
                        }
                    }
                    TcpMessage::ScreenAck(seq) => {
                        screen_ctl.advance_acked_seq(seq);
                    }
                    TcpMessage::WakeUp => {
                        win32::wake_display_now();
                        win32::set_power_state_awake();
                        screen_ctl.force_keyframe.store(true, Ordering::Release);
                        if let Ok(mut w) = tcp_writer.lock() {
                            let _ = TcpMessage::PowerState(protocol::POWER_STATE_AWAKE)
                                .write_to(&mut *w);
                            let _ = w.flush();
                        }
                        sink.log(tr(
                            "[Wake] Received remote wake command from host — display woken.",
                            "[远程唤醒] 已收到台式机唤醒指令，正在点亮本机屏幕。",
                        ));
                    }
                    TcpMessage::BlankScreen(enable) => {
                        if in_reverse {
                            continue;
                        }
                        if enable {
                            // Ensure GPU/DXGI scanout pipeline is awake so Desktop keeps 60 FPS live view
                            // while the capture-excluded black curtain & 0% backlight hide the physical screen!
                            if win32::current_power_state().0 != protocol::POWER_STATE_AWAKE {
                                win32::wake_display_now();
                                win32::set_power_state_awake();
                                screen_ctl.force_keyframe.store(true, Ordering::Release);
                                if let Ok(mut w) = tcp_writer.lock() {
                                    let _ = TcpMessage::PowerState(protocol::POWER_STATE_AWAKE)
                                        .write_to(&mut *w);
                                    let _ = w.flush();
                                }
                            }
                        }
                        let rep = privacy.set_enabled(enable);
                        if let Ok(mut st) = state.lock() {
                            st.privacy_blanked = rep.active;
                            st.sync_cursor_visibility();
                        }
                        if let Ok(mut w) = tcp_writer.lock() {
                            let _ = TcpMessage::BlankScreen(rep.active).write_to(&mut *w);
                            let _ = w.flush();
                        }
                        if rep.active {
                            let bl = if rep.edp_aux_off {
                                format!("{}% -> 0x0000(硬件灭灯)", rep.prev_brightness.unwrap_or(100))
                            } else if rep.brightness_dimmed {
                                format!("{}% -> 0%", rep.prev_brightness.unwrap_or(100))
                            } else {
                                "unchanged".to_string()
                            };
                            let band_tag = if rep.curtain_band == 2 {
                                "UIACCESS"
                            } else if rep.curtain_band != 0 {
                                "DESKTOP"
                            } else {
                                "STD"
                            };
                            sink.log(if is_zh() {
                                format!(
                                    "[隐私息屏] 笔记本已真黑屏（黑幕={} [band={}({})], 背光={}, 光标=已隐藏），台式机/手机仍可正常操作；本机按 Ctrl+Alt+B 可随时恢复。",
                                    if rep.curtain_ok { "已开启" } else { "不支持" },
                                    rep.curtain_band,
                                    band_tag,
                                    bl
                                )
                            } else {
                                format!(
                                    "[Privacy] Laptop screen blanked (curtain={} band={}({}), edp_aux={}, backlight={}, cursor=hidden) — Desktop/Mobile control remains active (Ctrl+Alt+B to restore).",
                                    if rep.curtain_ok { "ok" } else { "no" },
                                    rep.curtain_band,
                                    band_tag,
                                    if rep.edp_aux_off { "0x0000" } else { "no" },
                                    bl
                                )
                            });
                        } else {
                            sink.log(tr(
                                "[Privacy] Laptop screen restored to normal brightness.",
                                "[隐私息屏] 笔记本屏幕已恢复正常亮屏。",
                            ));
                        }
                    }
                    TcpMessage::TriggerSnip => {
                        if in_reverse {
                            continue;
                        }
                        state.lock().unwrap().release_all();
                        snip::launch_screenshot_overlay(sink.clone());
                        // Wake H.264 encoder from 0.6fps idle so the dimmed crosshair overlay
                        // renders in Desktop Viewer immediately without waiting for a mouse click!
                        screen_ctl.force_keyframe.store(true, Ordering::Release);
                        let ctl_pulse = Arc::clone(&screen_ctl);
                        let _ = thread::Builder::new()
                            .name("snip-kf-pulse".into())
                            .spawn(move || {
                                thread::sleep(Duration::from_millis(45));
                                ctl_pulse.force_keyframe.store(true, Ordering::Release);
                            });
                    }
                    TcpMessage::AudioControl(enable) => {
                        if in_reverse {
                            continue;
                        }
                        let prev = audio_enabled.swap(enable, Ordering::AcqRel);
                        if enable && !prev {
                            sink.log(tr(
                                "[Audio] Host enabled Laptop system audio streaming (WASAPI loopback).",
                                "[声音] 台式机已开启笔记本系统声音回传（WASAPI 加密低延迟通道）。",
                            ));
                        } else if !enable && prev {
                            sink.log(tr(
                                "[Audio] Host muted/stopped Laptop audio streaming.",
                                "[声音] 台式机已暂停/关闭笔记本声音回传。",
                            ));
                        }
                    }
                    TcpMessage::KeyEvent {
                        vk,
                        scan,
                        down,
                        extended,
                    } => {
                        if !in_reverse {
                            state
                                .lock()
                                .unwrap()
                                .handle_key(vk, scan, down, extended);
                        }
                    }
                    TcpMessage::TextInput(text) => {
                        if !in_reverse {
                            let _ = ensure_thread_desktop(true);
                            let _ = win32::send_unicode_text(&text, false);
                        }
                    }
                    TcpMessage::ClipboardText(text) => {
                        let mut st = state.lock().unwrap();
                        if st.clipboard_sync {
                            let mut buf = Vec::with_capacity(4 + text.len());
                            buf.extend_from_slice(b"TXT:");
                            buf.extend_from_slice(text.as_bytes());
                            st.last_clip_hash = auth::sha256(&buf);
                            let _ = win32::set_clipboard_text(&text);
                        }
                    }
                    TcpMessage::FileBatchStart {
                        batch_id,
                        total_files,
                        total_bytes,
                        top_entries,
                    } => {
                        let allow = (batch_id & protocol::FILE_BATCH_DROP_FLAG) != 0
                            || state.lock().unwrap().clipboard_sync;
                        if allow {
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
                        let allow = (batch_id & protocol::FILE_BATCH_DROP_FLAG) != 0
                            || state.lock().unwrap().clipboard_sync;
                        if allow {
                            incoming.on_file_entry_start(batch_id, rel_path, size);
                        }
                    }
                    TcpMessage::FileChunk { batch_id, data } => {
                        let allow = (batch_id & protocol::FILE_BATCH_DROP_FLAG) != 0
                            || state.lock().unwrap().clipboard_sync;
                        if allow {
                            incoming.on_file_chunk(batch_id, &data);
                        }
                    }
                    TcpMessage::FileBatchEnd { batch_id } => {
                        let allow = (batch_id & protocol::FILE_BATCH_DROP_FLAG) != 0
                            || state.lock().unwrap().clipboard_sync;
                        if allow && let Some(done) = incoming.on_file_batch_end(batch_id) {
                            state.lock().unwrap().last_clip_hash = done.fingerprint;
                            sink.log(done.summary);
                        }
                    }
                    TcpMessage::ImageStart {
                        batch_id,
                        total_bytes,
                    } => {
                        if state.lock().unwrap().clipboard_sync {
                            incoming.on_image_start(batch_id, total_bytes);
                        }
                    }
                    TcpMessage::ImageChunk { batch_id, data } => {
                        if state.lock().unwrap().clipboard_sync {
                            incoming.on_image_chunk(batch_id, &data);
                        }
                    }
                    TcpMessage::ImageEnd { batch_id } => {
                        let sync_on = state.lock().unwrap().clipboard_sync;
                        if sync_on && let Some(done) = incoming.on_image_end(batch_id) {
                            state.lock().unwrap().last_clip_hash = done.fingerprint;
                            sink.log(done.summary);
                        }
                    }
                    TcpMessage::ReleaseAll => {
                        if in_reverse {
                            continue;
                        }
                        let clip = {
                            let mut st = state.lock().unwrap();
                            st.active = false;
                            st.release_all();
                            st.take_changed_clipboard()
                        };
                        if let Some(payload) = clip {
                            send_clipboard_payload_async(&tcp_writer, payload, sink);
                        }
                        sink.status(
                            if is_zh() {
                                format!("已连接主电脑 ({target}) — 等待滑入控制")
                            } else {
                                format!("Connected ({target}) — Ready")
                            },
                            StatusLevel::Connected,
                        );
                        sink.log(tr("[Return] Host reclaimed control", "[交回] 主电脑主动收回控制权"));
                    }
                    TcpMessage::Ping(ts) => {
                        if let Ok(mut w) = tcp_writer.lock() {
                            let _ = TcpMessage::Pong(ts).write_to(&mut *w);
                            let _ = w.flush();
                        }
                    }
                    TcpMessage::Pong(_)
                    | TcpMessage::WakeInfo { .. }
                    | TcpMessage::PowerState(_)
                    | TcpMessage::DeviceHello { .. }
                    | TcpMessage::ReverseReq { .. }
                    | TcpMessage::ReverseActiveAck { .. }
                    | TcpMessage::ReverseScreenCtl { .. }
                    | TcpMessage::ReverseAction { .. } => {}
                }
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                state.lock().unwrap().poll_idle_cursor_restore();
                let hb_timeout = Duration::from_millis(if use_wan_mux { 15_000 } else { 5_500 });
                if last_rx.elapsed() > hb_timeout {
                    break Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        tr("host heartbeat timeout (network switched?)", "主控端心跳超时（网络可能已切换）"),
                    ));
                }
                // While Remote Desktop Viewer or Reverse Control is active, periodically sync
                // laptop clipboard changes straight to Desktop!
                if (screen_ctl.enabled.load(Ordering::Relaxed)
                    || rev_active.load(Ordering::Acquire))
                    && last_clip_poll.elapsed() >= Duration::from_millis(600)
                {
                    last_clip_poll = Instant::now();
                    let clip = state.lock().unwrap().take_changed_clipboard();
                    if let Some(payload) = clip {
                        send_clipboard_payload_async(&tcp_writer, payload, sink);
                    }
                }
            }
            Err(e) => break Err(e),
        }
    };

    session_alive.store(false, Ordering::SeqCst);
    rev_mgr.on_session_disconnected();
    drop(_rev_session_reg);
    screen_ctl.enabled.store(false, Ordering::SeqCst);
    audio_enabled.store(false, Ordering::SeqCst);
    mute_local_speakers.store(false, Ordering::SeqCst);
    if let Some(handle) = rev_watchdog_thread {
        let _ = handle.join();
    }
    if let Some(handle) = rev_tx_thread {
        let _ = handle.join();
    }
    if let Some(handle) = screen_thread {
        let _ = handle.join();
    }
    if let Some(handle) = audio_thread {
        let _ = handle.join();
    }
    if let Some(handle) = udp_thread {
        let _ = handle.join();
    }
    let _ = privacy.set_enabled(false);
    if let Ok(mut st) = state.lock() {
        st.active = false;
        st.viewer_active = false;
        st.privacy_blanked = false;
        st.release_all();
    }
    result
}

// ======================= Reverse Control Subsystem (Client / Laptop) =======================

#[allow(dead_code)]
mod reverse_ctl {
    use super::*;

    /// Reverse control top-level phase on the Laptop client.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ReverseClientPhase {
        Idle,
        Pending,
        Active,
    }

    impl ReverseClientPhase {
        pub fn as_str(self) -> &'static str {
            match self {
                Self::Idle => "idle",
                Self::Pending => "pending",
                Self::Active => "active",
            }
        }

        pub fn parse(s: &str) -> Self {
            match s {
                "pending" => Self::Pending,
                "active" => Self::Active,
                _ => Self::Idle,
            }
        }
    }

    /// Sub-state for `InputOnly` reverse control while the lease remains Active.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ReverseCursorLoc {
        OnHost,
        OnClient,
    }

    impl ReverseCursorLoc {
        pub fn as_str(self) -> &'static str {
            match self {
                Self::OnHost => "on_host",
                Self::OnClient => "on_client",
            }
        }

        pub fn parse(s: &str) -> Self {
            match s {
                "on_client" => Self::OnClient,
                _ => Self::OnHost,
            }
        }
    }

    /// Snapshot of a pending reverse-control request awaiting Desktop approval.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ReversePendingSnapshot {
        pub request_id: u32,
        pub mode: u8,
        pub expires_in_sec: u32,
        pub total_timeout_sec: u32,
    }

    /// Snapshot of an active reverse-control lease on the Laptop client.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ReverseActiveSnapshot {
        pub lease_id: u64,
        pub mode: u8,
        pub granted_kind: u8,
        pub remaining_sec: u32,
        pub cursor_loc: ReverseCursorLoc,
        pub return_edge: ScreenEdge,
        pub secure_desk: bool,
        pub uipi_warn: bool,
        pub svc_ok: bool,
        pub screen_streaming: bool,
        pub audio_streaming: bool,
        pub monitor_index: u8,
        pub monitor_count: u8,
        pub monitors: Vec<ReverseHostMonitor>,
    }

    /// Most recent reverse rejection / termination event for UI toast & cooldown display.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ReverseLastEventSnapshot {
        pub reason: u8,
        pub host_name: String,
        pub cooldown_sec: u32,
    }

    /// Read-only snapshot consumed by `gui.rs` (`build_state_json`) and `viewer.rs` (`ReverseClient`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ClientReverseSnapshot {
        pub phase: ReverseClientPhase,
        pub pending: Option<ReversePendingSnapshot>,
        pub active: Option<ReverseActiveSnapshot>,
        pub last_event: Option<ReverseLastEventSnapshot>,
        pub host_connected: bool,
        pub host_id: String,
        pub host_name: String,
        pub host_reverse_capable: bool,
        pub host_reverse_enabled: bool,
        pub host_screen_supported: bool,
        pub host_reverse_policy: u8,
        pub host_wan_allowed: bool,
        pub host_svc_ready: bool,
        pub host_trusted_self: bool,
        pub host_trusted_scope: u8,
        pub host_monitor_count: u8,
        pub self_is_wan: bool,
        pub via_system_service: bool,
    }

    impl Default for ClientReverseSnapshot {
        fn default() -> Self {
            Self {
                phase: ReverseClientPhase::Idle,
                pending: None,
                active: None,
                last_event: None,
                host_connected: false,
                host_id: String::new(),
                host_name: String::new(),
                host_reverse_capable: false,
                host_reverse_enabled: false,
                host_screen_supported: false,
                host_reverse_policy: 0,
                host_wan_allowed: false,
                host_svc_ready: false,
                host_trusted_self: false,
                host_trusted_scope: 1,
                host_monitor_count: 1,
                self_is_wan: false,
                via_system_service: false,
            }
        }
    }

    /// Media & metadata events forwarded to `viewer.rs` (`ReverseClient` backend).
    #[derive(Debug, Clone)]
    pub enum ReverseMediaEvent {
        VideoFrame {
            seq: u32,
            width: u16,
            height: u16,
            codec: u8,
            keyframe: bool,
            data: Vec<u8>,
        },
        ScreenFrame {
            seq: u32,
            width: u16,
            height: u16,
            keyframe: bool,
            data: Vec<u8>,
        },
        CursorShape(u8),
        HostMeta {
            lease_id: u64,
            active_monitor: u8,
            flags: u8,
            monitors: Vec<ReverseHostMonitor>,
        },
        SessionState {
            active: bool,
            lease_id: u64,
            host_name: String,
            reason: u8,
        },
    }

    // ---- Zero-dependency hex & JSON helpers for DPAPI tokens & 24814 state IPC ----

    pub fn bytes_to_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
        out
    }

    pub fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
        let s = hex.trim();
        if s.is_empty() || !s.len().is_multiple_of(2) {
            return None;
        }
        let mut out = Vec::with_capacity(s.len() / 2);
        let bytes = s.as_bytes();
        let val = |c: u8| -> Option<u8> {
            match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                b'A'..=b'F' => Some(c - b'A' + 10),
                _ => None,
            }
        };
        for pair in bytes.chunks_exact(2) {
            let hi = val(pair[0])?;
            let lo = val(pair[1])?;
            out.push((hi << 4) | lo);
        }
        Some(out)
    }

    fn zeroize_slice(buf: &mut [u8]) {
        for b in buf.iter_mut() {
            unsafe {
                std::ptr::write_volatile(b, 0u8);
            }
        }
    }

    fn json_escape(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 8);
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if c.is_control() => {}
                c => out.push(c),
            }
        }
        out
    }

    /// Find a key strictly at depth 1 of the given JSON object (never matching inside nested `{...}` objects).
    fn json_find_key<'a>(json: &'a str, key: &str) -> Option<&'a str> {
        let bytes = json.as_bytes();
        let needle = format!("\"{key}\"");
        let nbytes = needle.as_bytes();
        let mut depth = 0i32;
        let mut in_str = false;
        let mut esc = false;
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if in_str {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'{' => {
                    depth += 1;
                    i += 1;
                }
                b'}' => {
                    depth -= 1;
                    i += 1;
                }
                b'"' => {
                    if depth == 1 && bytes[i..].starts_with(nbytes) {
                        let after = json[i + nbytes.len()..].trim_start();
                        if let Some(val) = after.strip_prefix(':') {
                            return Some(val.trim_start());
                        }
                    }
                    in_str = true;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        None
    }

    fn json_read_str(json: &str, key: &str) -> Option<String> {
        let rest = json_find_key(json, key)?;
        if !rest.starts_with('"') {
            return None;
        }
        let mut out = String::new();
        let mut chars = rest[1..].chars();
        while let Some(c) = chars.next() {
            if c == '"' {
                return Some(out);
            }
            if c == '\\' {
                match chars.next()? {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            } else {
                out.push(c);
            }
        }
        None
    }

    fn json_read_u64(json: &str, key: &str) -> Option<u64> {
        let rest = json_find_key(json, key)?;
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if end == 0 {
            return None;
        }
        rest[..end].parse::<u64>().ok()
    }

    fn json_read_bool(json: &str, key: &str) -> Option<bool> {
        let rest = json_find_key(json, key)?;
        if rest.starts_with("true") {
            Some(true)
        } else if rest.starts_with("false") {
            Some(false)
        } else {
            None
        }
    }

    fn json_read_obj<'a>(json: &'a str, key: &str) -> Option<&'a str> {
        let rest = json_find_key(json, key)?;
        if !rest.starts_with('{') {
            return None;
        }
        let mut depth = 0i32;
        let mut in_str = false;
        let mut esc = false;
        for (i, ch) in rest.char_indices() {
            if in_str {
                if esc {
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    in_str = false;
                }
                continue;
            }
            match ch {
                '"' => in_str = true,
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&rest[..=i]);
                    }
                }
                _ => {}
            }
        }
        None
    }

    impl ClientReverseSnapshot {
        /// Serialize to compact UTF-8 JSON for `--system-client` -> `--gui` (`127.0.0.1:24814`)
        /// state sync. Encodes `lease_id` as a 16-char lowercase hex string to prevent JS 53-bit loss.
        pub fn to_ipc_json(&self) -> String {
            let pending_json = match self.pending {
                Some(ref p) => format!(
                    "{{\"request_id\":{},\"mode\":{},\"expires_in_sec\":{},\"total_timeout_sec\":{}}}",
                    p.request_id, p.mode, p.expires_in_sec, p.total_timeout_sec
                ),
                None => "null".to_string(),
            };
            let active_json = match self.active {
                Some(ref a) => {
                    let mut mons = String::new();
                    for (i, m) in a.monitors.iter().enumerate() {
                        if i > 0 {
                            mons.push(',');
                        }
                        mons.push_str(&format!("{}x{}x{}", m.width, m.height, u8::from(m.is_primary)));
                    }
                    format!(
                        "{{\"lease_id\":\"{:016x}\",\"mode\":{},\"granted_kind\":{},\"remaining_sec\":{},\"cursor_loc\":\"{}\",\"return_edge\":{},\"secure_desk\":{},\"uipi_warn\":{},\"svc_ok\":{},\"screen_streaming\":{},\"audio_streaming\":{},\"monitor_index\":{},\"monitor_count\":{},\"monitors_csv\":\"{}\"}}",
                        a.lease_id,
                        a.mode,
                        a.granted_kind,
                        a.remaining_sec,
                        a.cursor_loc.as_str(),
                        a.return_edge as u8,
                        a.secure_desk,
                        a.uipi_warn,
                        a.svc_ok,
                        a.screen_streaming,
                        a.audio_streaming,
                        a.monitor_index,
                        a.monitor_count,
                        mons
                    )
                }
                None => "null".to_string(),
            };
            let last_json = match self.last_event {
                Some(ref e) => format!(
                    "{{\"reason\":{},\"host_name\":\"{}\",\"cooldown_sec\":{}}}",
                    e.reason,
                    json_escape(&e.host_name),
                    e.cooldown_sec
                ),
                None => "null".to_string(),
            };
            format!(
                "{{\"state\":\"{}\",\"pending\":{},\"active\":{},\"last_event\":{},\"host_connected\":{},\"host_id\":\"{}\",\"host_name\":\"{}\",\"host_reverse_capable\":{},\"host_reverse_enabled\":{},\"host_screen_supported\":{},\"host_reverse_policy\":{},\"host_wan_allowed\":{},\"host_svc_ready\":{},\"host_trusted_self\":{},\"host_trusted_scope\":{},\"host_monitor_count\":{},\"self_is_wan\":{}}}",
                self.phase.as_str(),
                pending_json,
                active_json,
                last_json,
                self.host_connected,
                json_escape(&self.host_id),
                json_escape(&self.host_name),
                self.host_reverse_capable,
                self.host_reverse_enabled,
                self.host_screen_supported,
                self.host_reverse_policy,
                self.host_wan_allowed,
                self.host_svc_ready,
                self.host_trusted_self,
                self.host_trusted_scope,
                self.host_monitor_count,
                self.self_is_wan
            )
        }

        /// Parse a `ClientReverseSnapshot` received from `--system-client` (`127.0.0.1:24814`).
        pub fn from_ipc_json(json: &str, via_system_service: bool) -> Option<Self> {
            let phase = ReverseClientPhase::parse(&json_read_str(json, "state")?);
            let pending = json_read_obj(json, "pending").map(|obj| ReversePendingSnapshot {
                request_id: json_read_u64(obj, "request_id").unwrap_or(0) as u32,
                mode: json_read_u64(obj, "mode").unwrap_or(1) as u8,
                expires_in_sec: json_read_u64(obj, "expires_in_sec").unwrap_or(0) as u32,
                total_timeout_sec: json_read_u64(obj, "total_timeout_sec").unwrap_or(30) as u32,
            });
            let active = json_read_obj(json, "active").map(|obj| {
                let lease_hex = json_read_str(obj, "lease_id").unwrap_or_default();
                let lease_id = u64::from_str_radix(lease_hex.trim(), 16).unwrap_or(0);
                let mut monitors = Vec::new();
                if let Some(csv) = json_read_str(obj, "monitors_csv") {
                    for part in csv.split(',').filter(|s| !s.is_empty()) {
                        let mut it = part.split('x');
                        if let (Some(ws), Some(hs), Some(ps)) = (it.next(), it.next(), it.next())
                            && let (Ok(w), Ok(h), Ok(p)) =
                                (ws.parse::<u16>(), hs.parse::<u16>(), ps.parse::<u8>())
                        {
                            monitors.push(ReverseHostMonitor {
                                width: w,
                                height: h,
                                is_primary: p != 0,
                            });
                        }
                    }
                }
                let ret_edge = json_read_u64(obj, "return_edge")
                    .and_then(|v| ScreenEdge::from_u8(v as u8).ok())
                    .unwrap_or(ScreenEdge::Right);
                ReverseActiveSnapshot {
                    lease_id,
                    mode: json_read_u64(obj, "mode").unwrap_or(1) as u8,
                    granted_kind: json_read_u64(obj, "granted_kind").unwrap_or(1) as u8,
                    remaining_sec: json_read_u64(obj, "remaining_sec").unwrap_or(0) as u32,
                    cursor_loc: ReverseCursorLoc::parse(
                        &json_read_str(obj, "cursor_loc").unwrap_or_default(),
                    ),
                    return_edge: ret_edge,
                    secure_desk: json_read_bool(obj, "secure_desk").unwrap_or(false),
                    uipi_warn: json_read_bool(obj, "uipi_warn").unwrap_or(false),
                    svc_ok: json_read_bool(obj, "svc_ok").unwrap_or(false),
                    screen_streaming: json_read_bool(obj, "screen_streaming").unwrap_or(false),
                    audio_streaming: json_read_bool(obj, "audio_streaming").unwrap_or(false),
                    monitor_index: json_read_u64(obj, "monitor_index").unwrap_or(0) as u8,
                    monitor_count: json_read_u64(obj, "monitor_count").unwrap_or(1) as u8,
                    monitors,
                }
            });
            let last_event = json_read_obj(json, "last_event").map(|obj| ReverseLastEventSnapshot {
                reason: json_read_u64(obj, "reason").unwrap_or(0) as u8,
                host_name: json_read_str(obj, "host_name").unwrap_or_default(),
                cooldown_sec: json_read_u64(obj, "cooldown_sec").unwrap_or(0) as u32,
            });
            Some(Self {
                phase,
                pending,
                active,
                last_event,
                host_connected: json_read_bool(json, "host_connected").unwrap_or(false),
                host_id: json_read_str(json, "host_id").unwrap_or_default(),
                host_name: json_read_str(json, "host_name").unwrap_or_default(),
                host_reverse_capable: json_read_bool(json, "host_reverse_capable").unwrap_or(false),
                host_reverse_enabled: json_read_bool(json, "host_reverse_enabled").unwrap_or(false),
                host_screen_supported: json_read_bool(json, "host_screen_supported").unwrap_or(false),
                host_reverse_policy: json_read_u64(json, "host_reverse_policy").unwrap_or(0) as u8,
                host_wan_allowed: json_read_bool(json, "host_wan_allowed").unwrap_or(false),
                host_svc_ready: json_read_bool(json, "host_svc_ready").unwrap_or(false),
                host_trusted_self: json_read_bool(json, "host_trusted_self").unwrap_or(false),
                host_trusted_scope: json_read_u64(json, "host_trusted_scope").unwrap_or(1) as u8,
                host_monitor_count: json_read_u64(json, "host_monitor_count").unwrap_or(1) as u8,
                self_is_wan: json_read_bool(json, "self_is_wan").unwrap_or(false),
                via_system_service,
            })
        }
    }

    /// Non-`Copy` RAII buffer that volatile-zeroizes sensitive bytes on drop (even on unwind).
    struct ZeroizingBytes(Vec<u8>);

    impl Drop for ZeroizingBytes {
        fn drop(&mut self) {
            zeroize_slice(&mut self.0);
        }
    }

    /// Non-`Copy` RAII wrapper for a 32-byte plaintext trust token.
    struct ZeroizingToken([u8; TRUST_TOKEN_LEN]);

    impl Drop for ZeroizingToken {
        fn drop(&mut self) {
            zeroize_slice(&mut self.0);
        }
    }

    // ---- Monotonic Reverse UDP Sequence Allocator (zero AEAD nonce reuse) ----

    /// Allocate the next strict-monotonic sequence number shared by `UDP_KIND_REV_MOVE (6)`
    /// and `UDP_KIND_REV_ABS (7)`. Returns `None` at `UDP_SEQ_SATURATION_LIMIT` so callers
    /// cleanly fall back to encrypted TCP without ever wrapping an AES-256-GCM nonce!
    /// Safe even if the caller initializes `counter` to `0` (advances `0 -> 2` and returns `1` once).
    pub fn alloc_rev_udp_seq(counter: &AtomicU32) -> Option<u32> {
        loop {
            let cur = counter.load(Ordering::Acquire);
            if cur >= UDP_SEQ_SATURATION_LIMIT {
                return None;
            }
            let (out, next) = if cur == 0 {
                (1u32, 2u32)
            } else {
                (cur, cur.saturating_add(1))
            };
            if counter
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(out);
            }
        }
    }

    // ---- Dual-Queue Async Reverse TX Pump (reliable control + bounded high-freq input) ----

    /// Reliable control & discrete input commands (NEVER dropped by high-rate mouse moves).
    pub enum RevCtrlCmd {
        /// Always transmit over TCP regardless of current `active_lease_id`
        /// (e.g. `ReverseReq`, explicit `ReverseRevoke`, teardown `ReleaseAll`).
        AlwaysTcp(TcpMessage),
        /// Transmit over TCP ONLY if `active_lease_id == lease_id` at send time
        /// (e.g. `MouseButton`, `KeyEvent`, `MouseAbs` for click ordering, `MouseWheel`, `Enter`).
        LeaseTcp { lease_id: u64, msg: TcpMessage },
    }

    /// Bounded high-frequency input commands (may drop/coalesce under congestion, tagged by `lease_id`).
    pub enum RevInputCmd {
        MouseRel { lease_id: u64, dx: i16, dy: i16 },
        MouseAbs { lease_id: u64, norm_x: u16, norm_y: u16 },
        ScreenAck { lease_id: u64, seq: u32 },
    }

    /// Decoded and whitelisted remote input frame received from `--gui` over port 24814.
    pub enum DecodedRemoteInput {
        Reliable(TcpMessage),
        FastMove { dx: i16, dy: i16 },
    }

    const MAX_REMOTE_INPUT_IPC_BYTES: usize = 64 * 1024;

    /// Decode and whitelist-validate a remote input frame received from `--gui` over `24814`.
    /// Requires `raw.len() <= 64 KiB` and exact full consumption of a single whitelisted frame.
    /// ONLY remote input messages destined for the Desktop tunnel are accepted; NEVER local SendInput.
    pub fn decode_whitelisted_remote_input(raw: &[u8]) -> Option<DecodedRemoteInput> {
        if raw.is_empty() || raw.len() > MAX_REMOTE_INPUT_IPC_BYTES {
            return None;
        }
        let mut cursor = Cursor::new(raw);
        let msg = TcpMessage::read_from(&mut cursor).ok()?;
        if cursor.position() as usize != raw.len() {
            return None;
        }
        match msg {
            TcpMessage::MouseMove { dx, dy } => Some(DecodedRemoteInput::FastMove { dx, dy }),
            TcpMessage::MouseAbs { .. }
            | TcpMessage::MouseButton { .. }
            | TcpMessage::MouseWheel { .. }
            | TcpMessage::KeyEvent { .. }
            | TcpMessage::ReleaseAll
            | TcpMessage::TextInput(_)
            | TcpMessage::ClipboardText(_) => Some(DecodedRemoteInput::Reliable(msg)),
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn spawn_reverse_tx_pump(
        rx_ctrl: mpsc::Receiver<RevCtrlCmd>,
        rx_input: mpsc::Receiver<RevInputCmd>,
        tcp_writer: Arc<Mutex<ClientTcpWriter>>,
        udp_slot: Arc<Mutex<Option<Arc<UdpSocket>>>>,
        session_id: u32,
        c2s_udp_key: crypto::Aes256GcmKey,
        c2s_udp_salt: [u8; 3],
        rev_mouse_udp_seq: Arc<AtomicU32>,
        active_lease_id: Arc<AtomicU64>,
        session_alive: Arc<AtomicBool>,
        shutdown: Arc<AtomicBool>,
    ) -> Option<thread::JoinHandle<()>> {
        thread::Builder::new()
            .name("client-rev-tx".into())
            .spawn(move || {
                win32::boost_current_thread_priority();
                let mut cached_udp: Option<Arc<UdpSocket>> = None;
                let mut screen_ack_saturated = false;
                let mut last_udp_ack_seq: u32 = 0;

                let write_tcp = |msg: &TcpMessage| {
                    if let Ok(mut w) = tcp_writer.lock() {
                        let _ = msg.write_to(&mut *w).and_then(|_| w.flush());
                    }
                };

                let mut ctrl_closed = false;
                let mut input_closed = false;

                while session_alive.load(Ordering::Relaxed) && !shutdown.load(Ordering::Relaxed) {
                    if cached_udp.is_none()
                        && let Ok(g) = udp_slot.lock()
                    {
                        cached_udp = g.clone();
                    }

                    // 1. Always drain reliable control & discrete input queue FIRST (strict ordering).
                    let mut did_work = false;
                    loop {
                        match rx_ctrl.try_recv() {
                            Ok(RevCtrlCmd::AlwaysTcp(msg)) => {
                                write_tcp(&msg);
                                did_work = true;
                            }
                            Ok(RevCtrlCmd::LeaseTcp { lease_id, msg }) => {
                                if lease_id != 0
                                    && active_lease_id.load(Ordering::Acquire) == lease_id
                                {
                                    write_tcp(&msg);
                                }
                                did_work = true;
                            }
                            Err(mpsc::TryRecvError::Empty) => break,
                            Err(mpsc::TryRecvError::Disconnected) => {
                                ctrl_closed = true;
                                break;
                            }
                        }
                    }

                    // 2. Process bounded high-frequency input commands, filtering stale lease_ids
                    //    and coalescing consecutive same-lease relative moves.
                    let mut coal_lease: u64 = 0;
                    let mut coal_dx: i32 = 0;
                    let mut coal_dy: i32 = 0;

                    let flush_rel = |lease_id: u64,
                                     dx_sum: i32,
                                     dy_sum: i32,
                                     cached_udp: &Option<Arc<UdpSocket>>| {
                        if (dx_sum == 0 && dy_sum == 0)
                            || lease_id == 0
                            || active_lease_id.load(Ordering::Acquire) != lease_id
                        {
                            return;
                        }
                        let dx = dx_sum.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                        let dy = dy_sum.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                        let mut sent_udp = false;
                        if let Some(sock) = cached_udp
                            && let Some(seq) = alloc_rev_udp_seq(&rev_mouse_udp_seq)
                        {
                            let pkt = protocol::encode_udp_packet(
                                UDP_KIND_REV_MOVE,
                                session_id,
                                seq,
                                dx,
                                dy,
                                &c2s_udp_key,
                                &c2s_udp_salt,
                            );
                            sent_udp = sock.send(&pkt).is_ok();
                        }
                        if !sent_udp {
                            write_tcp(&TcpMessage::MouseMove { dx, dy });
                        }
                    };

                    for _ in 0..16 {
                        match rx_input.try_recv() {
                            Ok(RevInputCmd::MouseRel { lease_id, dx, dy }) => {
                                did_work = true;
                                if lease_id == 0
                                    || active_lease_id.load(Ordering::Acquire) != lease_id
                                {
                                    continue;
                                }
                                if coal_lease != 0 && coal_lease != lease_id {
                                    flush_rel(coal_lease, coal_dx, coal_dy, &cached_udp);
                                    coal_dx = 0;
                                    coal_dy = 0;
                                }
                                coal_lease = lease_id;
                                coal_dx = coal_dx.saturating_add(dx as i32);
                                coal_dy = coal_dy.saturating_add(dy as i32);
                            }
                            Ok(RevInputCmd::MouseAbs {
                                lease_id,
                                norm_x,
                                norm_y,
                            }) => {
                                did_work = true;
                                if coal_lease != 0 {
                                    flush_rel(coal_lease, coal_dx, coal_dy, &cached_udp);
                                    coal_lease = 0;
                                    coal_dx = 0;
                                    coal_dy = 0;
                                }
                                if lease_id == 0
                                    || active_lease_id.load(Ordering::Acquire) != lease_id
                                {
                                    continue;
                                }
                                let mut sent_udp = false;
                                if let Some(ref sock) = cached_udp
                                    && let Some(seq) = alloc_rev_udp_seq(&rev_mouse_udp_seq)
                                {
                                    let pkt = protocol::encode_udp_packet(
                                        UDP_KIND_REV_ABS,
                                        session_id,
                                        seq,
                                        norm_x as i16,
                                        norm_y as i16,
                                        &c2s_udp_key,
                                        &c2s_udp_salt,
                                    );
                                    sent_udp = sock.send(&pkt).is_ok();
                                }
                                if !sent_udp {
                                    write_tcp(&TcpMessage::MouseAbs { norm_x, norm_y });
                                }
                            }
                            Ok(RevInputCmd::ScreenAck { lease_id, seq }) => {
                                did_work = true;
                                if lease_id == 0
                                    || active_lease_id.load(Ordering::Acquire) != lease_id
                                {
                                    continue;
                                }
                                if seq >= UDP_SEQ_SATURATION_LIMIT {
                                    screen_ack_saturated = true;
                                }
                                let mut sent_udp = false;
                                // Strict monotonic UDP ScreenAck seq ensures zero AES-GCM nonce reuse.
                                if !screen_ack_saturated
                                    && seq > last_udp_ack_seq
                                    && let Some(ref sock) = cached_udp
                                {
                                    last_udp_ack_seq = seq;
                                    let pkt = protocol::encode_udp_packet(
                                        UDP_KIND_REV_SCREEN_ACK,
                                        session_id,
                                        seq,
                                        0,
                                        0,
                                        &c2s_udp_key,
                                        &c2s_udp_salt,
                                    );
                                    sent_udp = sock.send(&pkt).is_ok();
                                }
                                if !sent_udp {
                                    write_tcp(&TcpMessage::ScreenAck(seq));
                                }
                            }
                            Err(mpsc::TryRecvError::Empty) => break,
                            Err(mpsc::TryRecvError::Disconnected) => {
                                input_closed = true;
                                break;
                            }
                        }
                    }

                    if coal_lease != 0 {
                        flush_rel(coal_lease, coal_dx, coal_dy, &cached_udp);
                    }

                    if ctrl_closed && input_closed {
                        break;
                    }
                    if !did_work {
                        match rx_ctrl.recv_timeout(Duration::from_millis(2)) {
                            Ok(RevCtrlCmd::AlwaysTcp(msg)) => write_tcp(&msg),
                            Ok(RevCtrlCmd::LeaseTcp { lease_id, msg }) => {
                                if lease_id != 0
                                    && active_lease_id.load(Ordering::Acquire) == lease_id
                                {
                                    write_tcp(&msg);
                                }
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => {}
                            Err(mpsc::RecvTimeoutError::Disconnected) => {
                                ctrl_closed = true;
                                if input_closed {
                                    break;
                                }
                                thread::sleep(Duration::from_millis(2));
                            }
                        }
                    }
                }
            })
            .ok()
    }

    // ---- ReverseHookGuard (InputOnly RAII transparent park window + low-level hooks) ----
    // SECURITY & CURSOR SAFETY REDLINE (spec §4.3):
    // NEVER uses `win32::SystemCursorHider` (`SetSystemCursor`). Exclusively uses the
    // transparent 1/255 alpha park window (`win32::create_hider_window` + `show_hider_at` + `hide_hider`)
    // so crashes or abrupt exits NEVER leave an invisible system cursor behind!

    const WM_APP_REV_PARK: u32 = win32::WM_APP + 81;
    const WM_APP_REV_UNPARK: u32 = win32::WM_APP + 82;

    const REV_MOD_LCTRL: u8 = 1 << 0;
    const REV_MOD_RCTRL: u8 = 1 << 1;
    const REV_MOD_LALT: u8 = 1 << 2;
    const REV_MOD_RALT: u8 = 1 << 3;

    static REV_HOOK_EPOCH: OnceLock<Instant> = OnceLock::new();
    static REV_HOOK_ACTIVE: AtomicBool = AtomicBool::new(false);
    static REV_HOOK_LEASE_ID: AtomicU64 = AtomicU64::new(0);
    static REV_HOOK_EMERGENCY_RELEASE: AtomicU64 = AtomicU64::new(0);
    static REV_HOOK_ON_HOST: AtomicBool = AtomicBool::new(false);
    static REV_HOOK_PARK_READY: AtomicBool = AtomicBool::new(false);
    static REV_HOOK_PARK_X: AtomicI32 = AtomicI32::new(0);
    static REV_HOOK_PARK_Y: AtomicI32 = AtomicI32::new(0);
    static REV_HOOK_PARK_DONE_MS: AtomicU64 = AtomicU64::new(0);
    static REV_HOOK_LAST_TRANS_MS: AtomicU64 = AtomicU64::new(0);
    static REV_HOOK_EDGE_PUSH: AtomicI32 = AtomicI32::new(0);
    static REV_HOOK_RETURN_EDGE: AtomicU8 = AtomicU8::new(ScreenEdge::Right as u8);
    static REV_HOOK_BARRIER: AtomicI32 = AtomicI32::new(4);
    static REV_HOOK_MODS: AtomicU8 = AtomicU8::new(0);
    static REV_HOOK_SCROLL_HELD: AtomicBool = AtomicBool::new(false);
    static REV_HOOK_MOUSE_HHK: AtomicIsize = AtomicIsize::new(0);
    static REV_HOOK_KBD_HHK: AtomicIsize = AtomicIsize::new(0);

    #[derive(Debug, Clone, Copy, PartialEq)]
    pub enum RevHookControlAction {
        EnterHost { lease_id: u64, pos_ratio: f32 },
        LeaveToClient { lease_id: u64 },
        ReleaseControl { lease_id: u64 },
    }

    struct RevHookChannels {
        lease_id: u64,
        tx_ctrl: mpsc::Sender<RevCtrlCmd>,
        tx_input: mpsc::SyncSender<RevInputCmd>,
        tx_ctl: mpsc::SyncSender<RevHookControlAction>,
    }

    static REV_HOOK_CHANNELS: OnceLock<Mutex<Option<RevHookChannels>>> = OnceLock::new();

    fn rev_hook_now_ms() -> u64 {
        REV_HOOK_EPOCH
            .get_or_init(Instant::now)
            .elapsed()
            .as_millis() as u64
    }

    /// Identical park-spike suppression formula as `server.rs:1594`: discards pre-park
    /// edge->center hardware deltas in flight during the first 80ms after parking at `primary_center()`.
    pub fn should_drop_park_spike(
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

    /// Pure keyboard hotkey classifier for `InputOnly` reverse control hooks.
    /// - Always ignores injected or `RUST_KVM_EXTRA_INFO`-tagged events.
    /// - Tracks Left/Right Ctrl & Alt independently so releasing one side does not clear the other.
    /// - Suppresses auto-repeat on `ScrollLock` so holding it triggers `ToggleOnHost` once per physical press.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RevHotkeyOutcome {
        PassThrough,
        ForwardKey,
        ToggleOnHost,
        ReleaseLease,
        SuppressRepeat,
    }

    #[allow(clippy::too_many_arguments)]
    pub fn eval_reverse_hook_key(
        vk: u16,
        flags: u32,
        extra_info: usize,
        is_down: bool,
        is_up: bool,
        on_host: bool,
        mods: &AtomicU8,
        scroll_held: &AtomicBool,
    ) -> RevHotkeyOutcome {
        if (flags & win32::LLKHF_INJECTED) != 0 || extra_info == win32::RUST_KVM_EXTRA_INFO {
            return RevHotkeyOutcome::PassThrough;
        }
        let mod_mask = match vk {
            win32::VK_LCONTROL => REV_MOD_LCTRL,
            win32::VK_RCONTROL => REV_MOD_RCTRL,
            win32::VK_CONTROL => REV_MOD_LCTRL | REV_MOD_RCTRL,
            win32::VK_LMENU => REV_MOD_LALT,
            win32::VK_RMENU => REV_MOD_RALT,
            win32::VK_MENU => REV_MOD_LALT | REV_MOD_RALT,
            _ => 0,
        };
        if mod_mask != 0 {
            if is_down && !is_up {
                mods.fetch_or(mod_mask, Ordering::AcqRel);
            } else {
                mods.fetch_and(!mod_mask, Ordering::AcqRel);
            }
        }

        let m = mods.load(Ordering::Acquire);
        let ctrl = (m & (REV_MOD_LCTRL | REV_MOD_RCTRL)) != 0;
        let alt = (m & (REV_MOD_LALT | REV_MOD_RALT)) != 0;
        if vk == win32::VK_Q && ctrl && alt {
            if is_down && !is_up {
                return RevHotkeyOutcome::ReleaseLease;
            }
            return RevHotkeyOutcome::PassThrough;
        }
        if vk == win32::VK_SCROLL {
            if is_up {
                scroll_held.store(false, Ordering::Release);
                return RevHotkeyOutcome::PassThrough;
            }
            if is_down {
                if !scroll_held.swap(true, Ordering::AcqRel) {
                    return RevHotkeyOutcome::ToggleOnHost;
                }
                return RevHotkeyOutcome::SuppressRepeat;
            }
            return RevHotkeyOutcome::PassThrough;
        }
        if on_host {
            RevHotkeyOutcome::ForwardKey
        } else {
            RevHotkeyOutcome::PassThrough
        }
    }

    /// Evaluate whether pushing the Laptop's physical cursor while in `OnClient` sub-state
    /// crosses `client_entry_edge = return_edge.opposite()` to re-enter the Desktop (`OnHost`).
    /// Only accumulates OUTWARD movement toward the edge; parallel sliding does not trigger
    /// and any inward movement resets the accumulator immediately.
    #[allow(clippy::too_many_arguments)]
    pub fn eval_reverse_edge_reenter(
        cur_x: i32,
        cur_y: i32,
        raw_x: i32,
        raw_y: i32,
        bounds: win32::VirtualScreen,
        client_entry_edge: ScreenEdge,
        barrier: i32,
        push_accum: &AtomicI32,
    ) -> Option<f32> {
        let (at_edge, outward_px, inward, overshot, ratio) = match client_entry_edge {
            ScreenEdge::Left => (
                cur_x <= bounds.left + 1 || raw_x < bounds.left,
                cur_x.saturating_sub(raw_x).max(bounds.left.saturating_sub(raw_x)),
                raw_x > cur_x,
                raw_x < bounds.left - 1,
                ((cur_y - bounds.top) as f32 / bounds.height.max(1) as f32).clamp(0.0, 1.0),
            ),
            ScreenEdge::Right => (
                cur_x >= bounds.right() - 2 || raw_x >= bounds.right(),
                raw_x
                    .saturating_sub(cur_x)
                    .max(raw_x.saturating_sub(bounds.right() - 1)),
                raw_x < cur_x,
                raw_x > bounds.right(),
                ((cur_y - bounds.top) as f32 / bounds.height.max(1) as f32).clamp(0.0, 1.0),
            ),
            ScreenEdge::Top => (
                cur_y <= bounds.top + 1 || raw_y < bounds.top,
                cur_y.saturating_sub(raw_y).max(bounds.top.saturating_sub(raw_y)),
                raw_y > cur_y,
                raw_y < bounds.top - 1,
                ((cur_x - bounds.left) as f32 / bounds.width.max(1) as f32).clamp(0.0, 1.0),
            ),
            ScreenEdge::Bottom => (
                cur_y >= bounds.bottom() - 2 || raw_y >= bounds.bottom(),
                raw_y
                    .saturating_sub(cur_y)
                    .max(raw_y.saturating_sub(bounds.bottom() - 1)),
                raw_y < cur_y,
                raw_y > bounds.bottom(),
                ((cur_x - bounds.left) as f32 / bounds.width.max(1) as f32).clamp(0.0, 1.0),
            ),
        };
        if !at_edge || inward {
            push_accum.store(0, Ordering::Relaxed);
            return None;
        }
        if outward_px <= 0 {
            return None;
        }
        let b = barrier.max(1);
        let step = if overshot { b } else { outward_px.min(b) };
        let total = push_accum.fetch_add(step, Ordering::Relaxed) + step;
        if total >= b {
            push_accum.store(0, Ordering::Relaxed);
            return Some(ratio);
        }
        None
    }

    fn try_send_rev_move(dx: i16, dy: i16) {
        if let Some(cell) = REV_HOOK_CHANNELS.get()
            && let Ok(g) = cell.try_lock()
            && let Some(ref ch) = *g
        {
            let _ = ch.tx_input.try_send(RevInputCmd::MouseRel {
                lease_id: ch.lease_id,
                dx,
                dy,
            });
        }
    }

    fn try_send_rev_reliable_input(msg: TcpMessage) {
        if let Some(cell) = REV_HOOK_CHANNELS.get()
            && let Ok(g) = cell.try_lock()
            && let Some(ref ch) = *g
        {
            let _ = ch.tx_ctrl.send(RevCtrlCmd::LeaseTcp {
                lease_id: ch.lease_id,
                msg,
            });
        }
    }

    fn try_send_rev_ctl(action: RevHookControlAction) {
        if let Some(cell) = REV_HOOK_CHANNELS.get()
            && let Ok(g) = cell.try_lock()
            && let Some(ref ch) = *g
        {
            let _ = ch.tx_ctl.try_send(action);
        }
    }

    unsafe extern "system" fn rev_hider_wnd_proc(
        hwnd: isize,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        if msg == win32::WM_SETCURSOR {
            win32::hide_cursor_now();
            return 1;
        }
        win32::default_wnd_proc(hwnd, msg, wparam, lparam)
    }

    unsafe extern "system" fn rev_mouse_hook_proc(
        code: i32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        let hhk = REV_HOOK_MOUSE_HHK.load(Ordering::Acquire);
        if code < 0 || !REV_HOOK_ACTIVE.load(Ordering::Acquire) {
            return unsafe { win32::CallNextHookEx(hhk, code, wparam, lparam) };
        }
        let ms = unsafe { *(lparam as *const win32::MSLLHOOKSTRUCT) };
        if (ms.flags & win32::LLMHF_INJECTED) != 0 || ms.dw_extra_info == win32::RUST_KVM_EXTRA_INFO
        {
            return unsafe { win32::CallNextHookEx(hhk, code, wparam, lparam) };
        }

        if !REV_HOOK_ON_HOST.load(Ordering::Acquire) {
            // `OnClient` sub-state: let Laptop user work locally, watching `return_edge.opposite()`
            // to smoothly slide back onto the Desktop (`Enter`)!
            if wparam == win32::WM_MOUSEMOVE {
                let now = rev_hook_now_ms();
                if now.saturating_sub(REV_HOOK_LAST_TRANS_MS.load(Ordering::Relaxed)) >= 180
                    && let Some(cur) = win32::get_cursor_pos()
                {
                    let bounds = win32::virtual_screen();
                    let ret_edge =
                        ScreenEdge::from_u8(REV_HOOK_RETURN_EDGE.load(Ordering::Acquire))
                            .unwrap_or(ScreenEdge::Right);
                    let client_edge = ret_edge.opposite();
                    let barrier = REV_HOOK_BARRIER.load(Ordering::Relaxed);
                    if let Some(ratio) = eval_reverse_edge_reenter(
                        cur.x,
                        cur.y,
                        ms.pt.x,
                        ms.pt.y,
                        bounds,
                        client_edge,
                        barrier,
                        &REV_HOOK_EDGE_PUSH,
                    ) {
                        REV_HOOK_LAST_TRANS_MS.store(now, Ordering::Relaxed);
                        let lease_id = REV_HOOK_LEASE_ID.load(Ordering::Acquire);
                        try_send_rev_ctl(RevHookControlAction::EnterHost {
                            lease_id,
                            pos_ratio: ratio,
                        });
                        return 1;
                    }
                }
            }
            return unsafe { win32::CallNextHookEx(hhk, code, wparam, lparam) };
        }

        // `OnHost` sub-state: forward all physical mouse activity to Desktop and keep cursor parked
        match wparam {
            win32::WM_MOUSEMOVE => {
                if !REV_HOOK_PARK_READY.load(Ordering::Acquire) {
                    return 1;
                }
                let Some(cur) = win32::get_cursor_pos() else {
                    return 1;
                };
                let dx = ms.pt.x - cur.x;
                let dy = ms.pt.y - cur.y;
                let since_park =
                    rev_hook_now_ms().saturating_sub(REV_HOOK_PARK_DONE_MS.load(Ordering::Relaxed));
                if should_drop_park_spike(
                    true,
                    since_park,
                    cur.x,
                    cur.y,
                    REV_HOOK_PARK_X.load(Ordering::Relaxed),
                    REV_HOOK_PARK_Y.load(Ordering::Relaxed),
                    dx,
                    dy,
                ) {
                    return 1;
                }
                if dx != 0 || dy != 0 {
                    try_send_rev_move(
                        dx.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                        dy.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                    );
                }
            }
            win32::WM_LBUTTONDOWN => try_send_rev_reliable_input(TcpMessage::MouseButton {
                button: MouseButton::Left,
                down: true,
            }),
            win32::WM_LBUTTONUP => try_send_rev_reliable_input(TcpMessage::MouseButton {
                button: MouseButton::Left,
                down: false,
            }),
            win32::WM_RBUTTONDOWN => try_send_rev_reliable_input(TcpMessage::MouseButton {
                button: MouseButton::Right,
                down: true,
            }),
            win32::WM_RBUTTONUP => try_send_rev_reliable_input(TcpMessage::MouseButton {
                button: MouseButton::Right,
                down: false,
            }),
            win32::WM_MBUTTONDOWN => try_send_rev_reliable_input(TcpMessage::MouseButton {
                button: MouseButton::Middle,
                down: true,
            }),
            win32::WM_MBUTTONUP => try_send_rev_reliable_input(TcpMessage::MouseButton {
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
                try_send_rev_reliable_input(TcpMessage::MouseButton { button, down });
            }
            win32::WM_MOUSEWHEEL => {
                let delta = ((ms.mouse_data >> 16) as u16) as i16;
                try_send_rev_reliable_input(TcpMessage::MouseWheel {
                    delta,
                    horizontal: false,
                });
            }
            win32::WM_MOUSEHWHEEL => {
                let delta = ((ms.mouse_data >> 16) as u16) as i16;
                try_send_rev_reliable_input(TcpMessage::MouseWheel {
                    delta,
                    horizontal: true,
                });
            }
            _ => {}
        }
        1
    }

    unsafe extern "system" fn rev_kbd_hook_proc(
        code: i32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        let hhk = REV_HOOK_KBD_HHK.load(Ordering::Acquire);
        if code < 0 || !REV_HOOK_ACTIVE.load(Ordering::Acquire) {
            return unsafe { win32::CallNextHookEx(hhk, code, wparam, lparam) };
        }
        let kb = unsafe { *(lparam as *const win32::KBDLLHOOKSTRUCT) };
        let vk = kb.vk_code as u16;
        let is_down = wparam == win32::WM_KEYDOWN || wparam == win32::WM_SYSKEYDOWN;
        let is_up = wparam == win32::WM_KEYUP || wparam == win32::WM_SYSKEYUP;
        let on_host = REV_HOOK_ON_HOST.load(Ordering::Acquire);

        match eval_reverse_hook_key(
            vk,
            kb.flags,
            kb.dw_extra_info,
            is_down,
            is_up,
            on_host,
            &REV_HOOK_MODS,
            &REV_HOOK_SCROLL_HELD,
        ) {
            RevHotkeyOutcome::PassThrough => {
                unsafe { win32::CallNextHookEx(hhk, code, wparam, lparam) }
            }
            RevHotkeyOutcome::SuppressRepeat => 1,
            RevHotkeyOutcome::ReleaseLease => {
                let lease_id = REV_HOOK_LEASE_ID.load(Ordering::Acquire);
                // Lock-free atomic emergency signal guarantees Ctrl+Alt+Q is NEVER dropped even if
                // `tx_ctl` is saturated or contended!
                if lease_id != 0 {
                    REV_HOOK_EMERGENCY_RELEASE.store(lease_id, Ordering::SeqCst);
                }
                try_send_rev_ctl(RevHookControlAction::ReleaseControl { lease_id });
                1
            }
            RevHotkeyOutcome::ToggleOnHost => {
                let lease_id = REV_HOOK_LEASE_ID.load(Ordering::Acquire);
                if on_host {
                    try_send_rev_ctl(RevHookControlAction::LeaveToClient { lease_id });
                } else {
                    try_send_rev_ctl(RevHookControlAction::EnterHost {
                        lease_id,
                        pos_ratio: 0.5,
                    });
                }
                1
            }
            RevHotkeyOutcome::ForwardKey => {
                let extended = (kb.flags & win32::LLKHF_EXTENDED) != 0;
                try_send_rev_reliable_input(TcpMessage::KeyEvent {
                    vk,
                    scan: kb.scan_code as u16,
                    down: is_down && !is_up,
                    extended,
                });
                1
            }
        }
    }

    /// Thread-local RAII owner for the transparent park window and both WH_*_LL hooks.
    struct HookThreadResources {
        hider_hwnd: isize,
        m_hhk: isize,
        k_hhk: isize,
    }

    impl Drop for HookThreadResources {
        fn drop(&mut self) {
            REV_HOOK_ACTIVE.store(false, Ordering::SeqCst);
            REV_HOOK_ON_HOST.store(false, Ordering::SeqCst);
            REV_HOOK_PARK_READY.store(false, Ordering::SeqCst);
            if self.m_hhk != 0 {
                unsafe {
                    let _ = win32::UnhookWindowsHookEx(self.m_hhk);
                }
                REV_HOOK_MOUSE_HHK.store(0, Ordering::Release);
            }
            if self.k_hhk != 0 {
                unsafe {
                    let _ = win32::UnhookWindowsHookEx(self.k_hhk);
                }
                REV_HOOK_KBD_HHK.store(0, Ordering::Release);
            }
            if self.hider_hwnd != 0 {
                win32::hide_hider(self.hider_hwnd);
                win32::destroy_window(self.hider_hwnd);
            }
        }
    }

    /// RAII guard owning the dedicated `InputOnly` reverse-control hook & transparent park window thread.
    /// Dropping guarantees deterministic `PeekMessageW` exit, `UnhookWindowsHookEx`, `hide_hider` & `destroy_window`.
    pub struct ReverseHookGuard {
        tid: Arc<AtomicU32>,
        stop: Arc<AtomicBool>,
        pending_op: Arc<AtomicU8>,
        pending_ratio_bits: Arc<AtomicU32>,
        pending_has_ratio: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl ReverseHookGuard {
        pub fn start(
            lease_id: u64,
            return_edge: ScreenEdge,
            edge_barrier: i32,
            start_on_host: bool,
            tx_ctrl: mpsc::Sender<RevCtrlCmd>,
            tx_input: mpsc::SyncSender<RevInputCmd>,
            tx_ctl: mpsc::SyncSender<RevHookControlAction>,
        ) -> Result<Self, String> {
            let clear_global_state = || {
                REV_HOOK_ACTIVE.store(false, Ordering::SeqCst);
                REV_HOOK_LEASE_ID.store(0, Ordering::SeqCst);
                REV_HOOK_ON_HOST.store(false, Ordering::SeqCst);
                REV_HOOK_PARK_READY.store(false, Ordering::SeqCst);
                if let Some(cell) = REV_HOOK_CHANNELS.get()
                    && let Ok(mut g) = cell.lock()
                {
                    *g = None;
                }
            };

            let cell = REV_HOOK_CHANNELS.get_or_init(|| Mutex::new(None));
            if let Ok(mut g) = cell.lock() {
                *g = Some(RevHookChannels {
                    lease_id,
                    tx_ctrl,
                    tx_input,
                    tx_ctl,
                });
            }

            REV_HOOK_LEASE_ID.store(lease_id, Ordering::SeqCst);
            REV_HOOK_EMERGENCY_RELEASE.store(0, Ordering::SeqCst);
            REV_HOOK_RETURN_EDGE.store(return_edge as u8, Ordering::Release);
            REV_HOOK_BARRIER.store(edge_barrier.max(1), Ordering::Release);
            REV_HOOK_MODS.store(0, Ordering::Release);
            REV_HOOK_SCROLL_HELD.store(false, Ordering::Release);
            REV_HOOK_EDGE_PUSH.store(0, Ordering::Release);
            REV_HOOK_PARK_READY.store(false, Ordering::Release);
            REV_HOOK_ON_HOST.store(start_on_host, Ordering::Release);
            REV_HOOK_ACTIVE.store(false, Ordering::SeqCst);

            let tid = Arc::new(AtomicU32::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let pending_op = Arc::new(AtomicU8::new(0));
            let pending_ratio_bits = Arc::new(AtomicU32::new(0));
            let pending_has_ratio = Arc::new(AtomicBool::new(false));
            let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);

            let tid_c = Arc::clone(&tid);
            let stop_c = Arc::clone(&stop);
            let op_c = Arc::clone(&pending_op);
            let ratio_bits_c = Arc::clone(&pending_ratio_bits);
            let has_ratio_c = Arc::clone(&pending_has_ratio);

            let handle = match thread::Builder::new().name("client-rev-hooks".into()).spawn(move || {
                win32::boost_current_thread_priority();
                let my_tid = unsafe { win32::GetCurrentThreadId() };
                // Ensure thread message queue exists before publishing `tid`
                let mut dummy: win32::MSG = unsafe { std::mem::zeroed() };
                let _ = win32::peek_message_remove(&mut dummy);
                tid_c.store(my_tid, Ordering::Release);

                let Some(hider_hwnd) = win32::create_hider_window(rev_hider_wnd_proc) else {
                    let _ = ready_tx.send(Err("failed to create transparent park window".into()));
                    return;
                };
                let mut res = HookThreadResources {
                    hider_hwnd,
                    m_hhk: 0,
                    k_hhk: 0,
                };
                let hmod = win32::current_module_handle();
                let m_hhk = unsafe {
                    win32::SetWindowsHookExW(win32::WH_MOUSE_LL, rev_mouse_hook_proc, hmod, 0)
                };
                if m_hhk == 0 {
                    let _ = ready_tx.send(Err("SetWindowsHookExW(WH_MOUSE_LL) failed".into()));
                    return;
                }
                res.m_hhk = m_hhk;
                REV_HOOK_MOUSE_HHK.store(m_hhk, Ordering::Release);

                let k_hhk = unsafe {
                    win32::SetWindowsHookExW(win32::WH_KEYBOARD_LL, rev_kbd_hook_proc, hmod, 0)
                };
                if k_hhk == 0 {
                    let _ = ready_tx.send(Err("SetWindowsHookExW(WH_KEYBOARD_LL) failed".into()));
                    return;
                }
                res.k_hhk = k_hhk;
                REV_HOOK_KBD_HHK.store(k_hhk, Ordering::Release);

                let do_park = |hwnd: isize| {
                    let (px, py) = win32::primary_center();
                    win32::show_hider_at(hwnd, px, py);
                    win32::set_cursor_pos(px, py);
                    REV_HOOK_PARK_X.store(px, Ordering::Relaxed);
                    REV_HOOK_PARK_Y.store(py, Ordering::Relaxed);
                    REV_HOOK_PARK_DONE_MS.store(rev_hook_now_ms(), Ordering::Relaxed);
                    REV_HOOK_EDGE_PUSH.store(0, Ordering::Relaxed);
                    REV_HOOK_ON_HOST.store(true, Ordering::Release);
                    REV_HOOK_PARK_READY.store(true, Ordering::Release);
                };

                let do_unpark = |hwnd: isize, pos_ratio: Option<f32>| {
                    if let Some(ratio) = pos_ratio {
                        let bounds = win32::virtual_screen();
                        let ret_edge =
                            ScreenEdge::from_u8(REV_HOOK_RETURN_EDGE.load(Ordering::Acquire))
                                .unwrap_or(ScreenEdge::Right);
                        let client_edge = ret_edge.opposite();
                        let r = ratio.clamp(0.0, 1.0);
                        let (rx, ry) = match client_edge {
                            ScreenEdge::Left => (
                                bounds.left + 5,
                                bounds.top + (r * (bounds.height - 1) as f32) as i32,
                            ),
                            ScreenEdge::Right => (
                                bounds.right() - 6,
                                bounds.top + (r * (bounds.height - 1) as f32) as i32,
                            ),
                            ScreenEdge::Top => (
                                bounds.left + (r * (bounds.width - 1) as f32) as i32,
                                bounds.top + 5,
                            ),
                            ScreenEdge::Bottom => (
                                bounds.left + (r * (bounds.width - 1) as f32) as i32,
                                bounds.bottom() - 6,
                            ),
                        };
                        win32::set_cursor_pos(rx, ry);
                    }
                    win32::hide_hider(hwnd);
                    REV_HOOK_PARK_READY.store(false, Ordering::Release);
                    REV_HOOK_ON_HOST.store(false, Ordering::Release);
                    REV_HOOK_EDGE_PUSH.store(0, Ordering::Relaxed);
                    REV_HOOK_LAST_TRANS_MS.store(rev_hook_now_ms(), Ordering::Relaxed);
                };

                REV_HOOK_ACTIVE.store(true, Ordering::SeqCst);
                if start_on_host {
                    do_park(res.hider_hwnd);
                }
                let _ = ready_tx.send(Ok(()));

                // Deterministic non-hanging loop: pumps PeekMessageW and polls `stop_c` & atomic
                // park/unpark commands every <=10ms so Drop ALWAYS exits promptly even if
                // PostThreadMessageW is dropped.
                let mut msg: win32::MSG = unsafe { std::mem::zeroed() };
                while !stop_c.load(Ordering::Acquire) {
                    let mut had_msg = false;
                    while win32::peek_message_remove(&mut msg) {
                        had_msg = true;
                        match msg.message {
                            win32::WM_QUIT => {
                                stop_c.store(true, Ordering::SeqCst);
                                break;
                            }
                            WM_APP_REV_PARK => {
                                op_c.store(0, Ordering::Release);
                                do_park(res.hider_hwnd);
                            }
                            WM_APP_REV_UNPARK => {
                                op_c.store(0, Ordering::Release);
                                let ratio = if msg.lparam == 1 {
                                    Some(f32::from_bits(msg.wparam as u32))
                                } else {
                                    None
                                };
                                do_unpark(res.hider_hwnd, ratio);
                            }
                            _ => unsafe {
                                let _ = win32::TranslateMessage(&msg);
                                let _ = win32::DispatchMessageW(&msg);
                            },
                        }
                    }
                    if stop_c.load(Ordering::Acquire) {
                        break;
                    }
                    match op_c.swap(0, Ordering::AcqRel) {
                        1 => do_park(res.hider_hwnd),
                        2 => {
                            let ratio = if has_ratio_c.load(Ordering::Acquire) {
                                Some(f32::from_bits(ratio_bits_c.load(Ordering::Acquire)))
                            } else {
                                None
                            };
                            do_unpark(res.hider_hwnd, ratio);
                        }
                        _ => {}
                    }
                    if !had_msg {
                        thread::sleep(Duration::from_millis(8));
                    }
                }

                drop(res);
            }) {
                Ok(h) => h,
                Err(e) => {
                    clear_global_state();
                    return Err(format!("failed to spawn client-rev-hooks thread: {e}"));
                }
            };

            let guard = Self {
                tid,
                stop,
                pending_op,
                pending_ratio_bits,
                pending_has_ratio,
                handle: Some(handle),
            };
            match ready_rx.recv_timeout(Duration::from_millis(500)) {
                Ok(Ok(())) => Ok(guard),
                Ok(Err(e)) => {
                    drop(guard);
                    clear_global_state();
                    Err(e)
                }
                Err(_) => {
                    drop(guard);
                    clear_global_state();
                    Err("client-rev-hooks startup timed out".into())
                }
            }
        }

        pub fn post_park(&self) {
            self.pending_op.store(1, Ordering::Release);
            let tid = self.tid.load(Ordering::Acquire);
            if tid != 0 {
                unsafe {
                    let _ = win32::PostThreadMessageW(tid, WM_APP_REV_PARK, 0, 0);
                }
            }
        }

        pub fn post_unpark(&self, pos_ratio: Option<f32>) {
            match pos_ratio {
                Some(r) => {
                    self.pending_ratio_bits.store(r.to_bits(), Ordering::Release);
                    self.pending_has_ratio.store(true, Ordering::Release);
                }
                None => {
                    self.pending_has_ratio.store(false, Ordering::Release);
                }
            }
            self.pending_op.store(2, Ordering::Release);
            let tid = self.tid.load(Ordering::Acquire);
            if tid != 0 {
                let (wp, lp) = match pos_ratio {
                    Some(r) => (r.to_bits() as usize, 1isize),
                    None => (0usize, 0isize),
                };
                unsafe {
                    let _ = win32::PostThreadMessageW(tid, WM_APP_REV_UNPARK, wp, lp);
                }
            }
        }
    }

    impl Drop for ReverseHookGuard {
        fn drop(&mut self) {
            REV_HOOK_ACTIVE.store(false, Ordering::SeqCst);
            REV_HOOK_LEASE_ID.store(0, Ordering::SeqCst);
            REV_HOOK_ON_HOST.store(false, Ordering::SeqCst);
            REV_HOOK_PARK_READY.store(false, Ordering::SeqCst);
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
            if let Some(cell) = REV_HOOK_CHANNELS.get()
                && let Ok(mut g) = cell.lock()
            {
                *g = None;
            }
        }
    }

    // ---- ReverseClientManager (Authoritative Client-side Reverse Control State Machine) ----

    struct PendingLocal {
        request_id: u32,
        mode: u8,
        want_audio: bool,
        total_timeout_sec: u32,
        started_at: Instant,
    }

    struct ActiveLocal {
        lease_id: u64,
        mode: u8,
        granted_kind: u8,
        remaining_sec: u32,
        expires_at: Option<Instant>,
        cursor_loc: ReverseCursorLoc,
        return_edge: ScreenEdge,
        secure_desk: bool,
        uipi_warn: bool,
        svc_ok: bool,
        screen_streaming: bool,
        audio_streaming: bool,
        quality: u8,
        max_fps: u8,
        monitor_index: u8,
        monitor_count: u8,
        monitors: Vec<ReverseHostMonitor>,
        started_at: Instant,
        last_host_hb: Instant,
        last_sent_hb: Instant,
        hb_seq: u32,
        hook_guard: Option<ReverseHookGuard>,
    }

    struct ReverseMgrInner {
        host_connected: bool,
        infra_ok: bool,
        host_id: String,
        host_name: String,
        host_reverse_capable: bool,
        host_reverse_enabled: bool,
        host_screen_supported: bool,
        host_reverse_policy: u8,
        host_wan_allowed: bool,
        host_svc_ready: bool,
        host_trusted_self: bool,
        host_trusted_scope: u8,
        host_monitor_count: u8,
        next_request_id: u32,
        pending: Option<PendingLocal>,
        active: Option<ActiveLocal>,
        last_event: Option<(u8, String, Instant, u32)>,
        enable_real_hooks: bool,
    }

    pub struct ReverseClientManager {
        session_id: u32,
        device_id: String,
        self_is_wan: bool,
        edge_barrier: i32,
        rev_active: Arc<AtomicBool>,
        active_lease_id: Arc<AtomicU64>,
        rev_mouse_udp_seq: Arc<AtomicU32>,
        tx_ctrl: mpsc::Sender<RevCtrlCmd>,
        tx_input: mpsc::SyncSender<RevInputCmd>,
        hook_ctl_tx: mpsc::SyncSender<RevHookControlAction>,
        hook_ctl_rx: Mutex<mpsc::Receiver<RevHookControlAction>>,
        audio_player: Option<Arc<audio::AudioPlayer>>,
        sink: EventSink,
        inner: Mutex<ReverseMgrInner>,
    }

    impl ReverseClientManager {
        #[allow(clippy::too_many_arguments)]
        pub fn new(
            session_id: u32,
            device_id: String,
            self_is_wan: bool,
            edge_barrier: i32,
            rev_active: Arc<AtomicBool>,
            active_lease_id: Arc<AtomicU64>,
            rev_mouse_udp_seq: Arc<AtomicU32>,
            tx_ctrl: mpsc::Sender<RevCtrlCmd>,
            tx_input: mpsc::SyncSender<RevInputCmd>,
            audio_player: Option<Arc<audio::AudioPlayer>>,
            sink: EventSink,
        ) -> Self {
            let (hook_ctl_tx, hook_ctl_rx) = mpsc::sync_channel::<RevHookControlAction>(32);
            Self {
                session_id,
                device_id,
                self_is_wan,
                edge_barrier: edge_barrier.max(1),
                rev_active,
                active_lease_id,
                rev_mouse_udp_seq,
                tx_ctrl,
                tx_input,
                hook_ctl_tx,
                hook_ctl_rx: Mutex::new(hook_ctl_rx),
                audio_player,
                sink,
                inner: Mutex::new(ReverseMgrInner {
                    host_connected: true,
                    infra_ok: true,
                    host_id: String::new(),
                    host_name: String::new(),
                    host_reverse_capable: false,
                    host_reverse_enabled: false,
                    host_screen_supported: false,
                    host_reverse_policy: 0,
                    host_wan_allowed: false,
                    host_svc_ready: false,
                    host_trusted_self: false,
                    host_trusted_scope: 1,
                    host_monitor_count: 1,
                    next_request_id: 1,
                    pending: None,
                    active: None,
                    last_event: None,
                    enable_real_hooks: true,
                }),
            }
        }

        pub fn mark_infra_unavailable(&self) {
            if let Ok(mut g) = self.inner.lock() {
                g.infra_ok = false;
            }
        }

        #[cfg(test)]
        pub fn set_enable_real_hooks_for_test(&self, enable: bool) {
            if let Ok(mut g) = self.inner.lock() {
                g.enable_real_hooks = enable;
            }
        }

        pub fn snapshot(&self) -> ClientReverseSnapshot {
            let Ok(g) = self.inner.lock() else {
                return ClientReverseSnapshot::default();
            };
            let phase = if g.active.is_some() {
                ReverseClientPhase::Active
            } else if g.pending.is_some() {
                ReverseClientPhase::Pending
            } else {
                ReverseClientPhase::Idle
            };
            let pending = g.pending.as_ref().map(|p| {
                let elapsed = p.started_at.elapsed().as_secs() as u32;
                ReversePendingSnapshot {
                    request_id: p.request_id,
                    mode: p.mode,
                    expires_in_sec: p.total_timeout_sec.saturating_sub(elapsed),
                    total_timeout_sec: p.total_timeout_sec,
                }
            });
            let active = g.active.as_ref().map(|a| {
                let rem_sec = if a.granted_kind == REV_GRANT_TIMED {
                    a.expires_at
                        .map(|exp| {
                            exp.saturating_duration_since(Instant::now())
                                .as_secs()
                                .min(u32::MAX as u64) as u32
                        })
                        .unwrap_or(0)
                } else {
                    a.remaining_sec
                };
                ReverseActiveSnapshot {
                    lease_id: a.lease_id,
                    mode: a.mode,
                    granted_kind: a.granted_kind,
                    remaining_sec: rem_sec,
                    cursor_loc: a.cursor_loc,
                    return_edge: a.return_edge,
                    secure_desk: a.secure_desk,
                    uipi_warn: a.uipi_warn,
                    svc_ok: a.svc_ok,
                    screen_streaming: a.screen_streaming,
                    audio_streaming: a.audio_streaming,
                    monitor_index: a.monitor_index,
                    monitor_count: a.monitor_count,
                    monitors: a.monitors.clone(),
                }
            });
            let last_event = g.last_event.as_ref().map(|(reason, host, at, cd)| {
                let rem = cd.saturating_sub(at.elapsed().as_secs() as u32);
                ReverseLastEventSnapshot {
                    reason: *reason,
                    host_name: host.clone(),
                    cooldown_sec: rem,
                }
            });
            ClientReverseSnapshot {
                phase,
                pending,
                active,
                last_event,
                host_connected: g.host_connected,
                host_id: g.host_id.clone(),
                host_name: g.host_name.clone(),
                host_reverse_capable: g.host_reverse_capable,
                host_reverse_enabled: g.host_reverse_enabled,
                host_screen_supported: g.host_screen_supported,
                host_reverse_policy: g.host_reverse_policy,
                host_wan_allowed: g.host_wan_allowed,
                host_svc_ready: g.host_svc_ready,
                host_trusted_self: g.host_trusted_self,
                host_trusted_scope: g.host_trusted_scope,
                host_monitor_count: g.host_monitor_count,
                self_is_wan: self.self_is_wan,
                via_system_service: is_running_as_system_client(),
            }
        }

        fn notify_state_changed(&self) {
            let snap = self.snapshot();
            let active = snap.phase == ReverseClientPhase::Active;
            publish_sys_ipc_state(active, snap.to_ipc_json());
            self.sink.reverse_state_changed();
        }

        /// Compute optional HMAC-SHA256 trust proof from local DPAPI-encrypted trust token,
        /// wrapped in RAII `ZeroizingBytes` so plaintext is always volatile-zeroized even on unwind.
        pub fn compute_trust_proof_for_host(
            &self,
            host_id: &str,
            request_id: u32,
            mode: u8,
        ) -> Option<[u8; 32]> {
            if host_id.is_empty() {
                return None;
            }
            let dpapi_hex = config::runtime_snapshot().get_host_trust_token_dpapi(host_id)?;
            let cipher = hex_to_bytes(&dpapi_hex)?;
            let plain = ZeroizingBytes(win32::unprotect_local_secret(&cipher).ok()?);
            if plain.0.len() == TRUST_TOKEN_LEN {
                Some(protocol::compute_reverse_trust_proof(
                    &plain.0,
                    self.session_id,
                    request_id,
                    mode,
                    &self.device_id,
                ))
            } else {
                None
            }
        }

        pub fn on_host_caps(
            &self,
            flags: u8,
            policy: u8,
            monitor_count: u8,
            host_id: String,
            host_name: String,
        ) {
            let has_local_tok = !host_id.is_empty()
                && config::runtime_snapshot()
                    .get_host_trust_token_dpapi(&host_id)
                    .is_some();
            if let Ok(mut g) = self.inner.lock() {
                g.host_connected = true;
                g.host_reverse_capable = true;
                g.host_reverse_enabled = (flags & HOST_CAP_REVERSE_ENABLED) != 0;
                g.host_screen_supported = (flags & HOST_CAP_REVERSE_SCREEN) != 0;
                g.host_trusted_self = (flags & HOST_CAP_SELF_TRUSTED) != 0 && has_local_tok;
                g.host_wan_allowed = (flags & HOST_CAP_WAN_ALLOWED) != 0;
                g.host_svc_ready = (flags & HOST_CAP_SVC_READY) != 0;
                g.host_reverse_policy = policy;
                g.host_monitor_count = monitor_count.max(1);
                g.host_id = host_id;
                g.host_name = host_name;
            }
            self.notify_state_changed();
        }

        /// Validate `host_id` against the currently authenticated session's `g.host_id` BEFORE
        /// touching persisted credentials; wrap plaintext token in RAII `ZeroizingToken`, and
        /// update in-memory trust flags ONLY after persistence succeeds.
        pub fn on_trust_grant(
            &self,
            grant: bool,
            scope: u8,
            host_id: String,
            trust_token: Option<[u8; TRUST_TOKEN_LEN]>,
        ) {
            // Take immediate RAII zeroizing ownership so early returns/unwinds always wipe plaintext.
            let tok_guard = trust_token.map(ZeroizingToken);
            if host_id.is_empty() {
                return;
            }
            let session_host_matches = self
                .inner
                .lock()
                .map(|g| !g.host_id.is_empty() && g.host_id == host_id)
                .unwrap_or(false);
            if !session_host_matches {
                self.sink.log(tr(
                    "[Reverse] Ignored TrustGrant with mismatched host_id.",
                    "[反向控制] 已拒绝与当前主机标识不匹配的信任凭证更新。",
                ));
                return;
            }

            if grant {
                let Some(tok) = tok_guard else {
                    return;
                };
                let encrypted = win32::protect_local_secret(&tok.0);
                drop(tok);
                let Ok(cipher) = encrypted else {
                    self.sink.log(tr(
                        "[Reverse] Failed to DPAPI-protect reverse-control trust credential.",
                        "[反向控制] 本机 DPAPI 加密保存信任凭证失败。",
                    ));
                    return;
                };
                let hex = bytes_to_hex(&cipher);
                let save_res = config::update_runtime_settings(true, |s| {
                    s.set_host_trust_token_dpapi(&host_id, &hex);
                });
                if save_res.is_err() {
                    self.sink.log(tr(
                        "[Reverse] Failed to persist reverse-control trust credential to disk.",
                        "[反向控制] 信任凭证持久化写盘失败，未更新免确认状态。",
                    ));
                    return;
                }
                if let Ok(mut g) = self.inner.lock()
                    && g.host_id == host_id
                {
                    g.host_trusted_self = true;
                    g.host_trusted_scope = scope.clamp(1, 2);
                }
                self.sink.log(tr(
                    "[Reverse] Saved DPAPI-encrypted reverse-control trust credential for host.",
                    "[反向控制] 已通过本机 DPAPI 加密保存该台式机的免确认信任凭证。",
                ));
            } else {
                drop(tok_guard);
                let save_res = config::update_runtime_settings(true, |s| {
                    let _ = s.remove_host_trust_token(&host_id);
                });
                if save_res.is_err() {
                    self.sink.log(tr(
                        "[Reverse] Failed to remove reverse-control trust credential from disk.",
                        "[反向控制] 清理本机信任凭证写盘失败。",
                    ));
                    return;
                }
                if let Ok(mut g) = self.inner.lock()
                    && g.host_id == host_id
                {
                    g.host_trusted_self = false;
                }
                self.sink.log(tr(
                    "[Reverse] Host revoked reverse-control trust credential.",
                    "[反向控制] 台式机已吊销本机的免确认信任凭证。",
                ));
            }
            self.notify_state_changed();
        }

        pub fn request_reverse(&self, mode: u8, want_audio: bool) -> Result<u32, String> {
            let effective_mode = if self.self_is_wan {
                2 // WAN reverse control always requires InputAndScreen (no blind cursor cross)
            } else {
                mode.clamp(1, 2)
            };

            let (request_id, host_id) = {
                let mut g = self
                    .inner
                    .lock()
                    .map_err(|_| "reverse manager poisoned".to_string())?;
                if !g.infra_ok {
                    return Err(tr(
                        "Reverse control background threads unavailable",
                        "反向控制后台线程初始化失败，暂不可发起",
                    )
                    .into());
                }
                if !g.host_connected {
                    return Err(tr("Not connected to Desktop host", "未连接到台式机主控端").into());
                }
                if !g.host_reverse_capable {
                    return Err(tr(
                        "Desktop host version does not support Reverse Control",
                        "台式机版本过旧，暂不支持反向控制，请先升级台式机端",
                    )
                    .into());
                }
                if !g.host_reverse_enabled || g.host_reverse_policy == 0 {
                    return Err(tr(
                        "Reverse Control is disabled on Desktop host",
                        "台式机已关闭反向控制功能",
                    )
                    .into());
                }
                if self.self_is_wan && !g.host_wan_allowed {
                    return Err(tr(
                        "Desktop host does not allow WAN reverse control",
                        "台式机未开启允许公网笔记本发起反向控制",
                    )
                    .into());
                }
                if g.active.is_some() || g.pending.is_some() {
                    return Err(tr(
                        "A reverse-control request or session is already active",
                        "当前已有进行中的反向控制申请或会话",
                    )
                    .into());
                }
                let req_id = g.next_request_id.max(1);
                g.next_request_id = req_id.wrapping_add(1).max(1);
                g.pending = Some(PendingLocal {
                    request_id: req_id,
                    mode: effective_mode,
                    want_audio: effective_mode == 2 && want_audio,
                    total_timeout_sec: config::DEFAULT_REVERSE_REQ_TIMEOUT_S as u32,
                    started_at: Instant::now(),
                });
                (req_id, g.host_id.clone())
            };

            // Compute DPAPI trust proof completely outside the manager lock
            let trust_proof = self.compute_trust_proof_for_host(&host_id, request_id, effective_mode);

            // Roll back Pending cleanly if the reliable TX channel is closed/unavailable!
            if self
                .tx_ctrl
                .send(RevCtrlCmd::AlwaysTcp(TcpMessage::ReverseReq {
                    request_id,
                    mode: effective_mode,
                    preferred_edge: None,
                    want_audio: effective_mode == 2 && want_audio,
                    trust_proof,
                }))
                .is_err()
            {
                if let Ok(mut g) = self.inner.lock()
                    && g.pending.as_ref().is_some_and(|p| p.request_id == request_id)
                {
                    g.pending = None;
                }
                self.notify_state_changed();
                return Err(tr(
                    "Failed to transmit reverse-control request (session disconnected)",
                    "反向控制请求发送失败（连接已断开）",
                )
                .into());
            }

            self.sink.log(if is_zh() {
                format!(
                    "[反向控制] 已向台式机发起反向控制申请 (req=#{request_id}, 模式={})...",
                    if effective_mode == 2 {
                        "键鼠+台式机桌面"
                    } else {
                        "仅键鼠跨屏"
                    }
                )
            } else {
                format!(
                    "[Reverse] Sent reverse-control request to Desktop (req=#{request_id}, mode={effective_mode})..."
                )
            });
            self.notify_state_changed();
            Ok(request_id)
        }

        pub fn cancel_pending(&self, request_id: u32) -> bool {
            if request_id == 0 {
                return false;
            }
            let cancelled = {
                let Ok(mut g) = self.inner.lock() else {
                    return false;
                };
                match g.pending {
                    Some(ref p) if p.request_id == request_id => {
                        let rid = p.request_id;
                        let hname = g.host_name.clone();
                        g.pending = None;
                        g.last_event = Some((REV_REASON_CANCELLED_BY_CLIENT, hname, Instant::now(), 0));
                        Some(rid)
                    }
                    _ => None,
                }
            };
            if let Some(rid) = cancelled {
                let _ = self
                    .tx_ctrl
                    .send(RevCtrlCmd::AlwaysTcp(TcpMessage::ReverseRevoke {
                        lease_id: 0,
                        request_id: rid,
                        reason: REV_REASON_CANCELLED_BY_CLIENT,
                    }));
                self.notify_state_changed();
                true
            } else {
                false
            }
        }

        #[allow(clippy::too_many_arguments)]
        pub fn on_reverse_decision(
            &self,
            request_id: u32,
            status: u8,
            reason: u8,
            granted_mode: u8,
            granted_kind: u8,
            lease_id: u64,
            ttl_sec: u32,
            return_edge: ScreenEdge,
        ) -> bool {
            self.on_reverse_decision_with_cleanup(
                request_id,
                status,
                reason,
                granted_mode,
                granted_kind,
                lease_id,
                ttl_sec,
                return_edge,
                || {},
            )
        }

        /// Authoritative ReverseDecision state machine:
        /// - Strict matching against `Pending.request_id`, non-zero `lease_id`, and valid `granted_mode`.
        /// - Idempotent on duplicate `Approved` for the already-active `lease_id`.
        /// - Rejects late `Approved` after cancel/timeout (sending `ReverseRevoke` back to host).
        /// - Rejects late `Pending` reconstruction and stale `Rejected` clearing a newer Pending.
        /// - Publishes `g.active`, `active_lease_id`, and `rev_active` atomically under `inner` lock,
        ///   then re-verifies `active_lease_id == lease_id` around every out-of-lock step!
        #[allow(clippy::too_many_arguments)]
        pub fn on_reverse_decision_with_cleanup<F: FnOnce()>(
            &self,
            request_id: u32,
            status: u8,
            reason: u8,
            granted_mode: u8,
            granted_kind: u8,
            lease_id: u64,
            ttl_sec: u32,
            return_edge: ScreenEdge,
            on_accept_forward_cleanup: F,
        ) -> bool {
            match status {
                REV_STATUS_PENDING => {
                    let updated = if let Ok(mut g) = self.inner.lock()
                        && g.active.is_none()
                        && let Some(ref mut p) = g.pending
                        && p.request_id == request_id
                    {
                        p.total_timeout_sec = ttl_sec.max(1);
                        p.started_at = Instant::now();
                        true
                    } else {
                        false
                    };
                    if updated {
                        self.notify_state_changed();
                    }
                    false
                }
                REV_STATUS_REJECTED => {
                    let host_name = {
                        let Ok(mut g) = self.inner.lock() else {
                            return false;
                        };
                        if g.pending.as_ref().map(|p| p.request_id) != Some(request_id) {
                            return false;
                        }
                        g.pending = None;
                        let cd = if reason == REV_REASON_RATE_LIMITED {
                            ttl_sec.max(15)
                        } else {
                            0
                        };
                        let hn = g.host_name.clone();
                        g.last_event = Some((reason, hn.clone(), Instant::now(), cd));
                        hn
                    };
                    self.sink.log(if is_zh() {
                        format!(
                            "[反向控制] 台式机 ({host_name}) 拒绝/终止申请: {}",
                            protocol::reverse_reason_str(reason)
                        )
                    } else {
                        format!(
                            "[Reverse] Desktop ({host_name}) rejected request: {}",
                            protocol::reverse_reason_str(reason)
                        )
                    });
                    self.notify_state_changed();
                    false
                }
                REV_STATUS_APPROVED => {
                    let mode_valid =
                        (granted_mode == 1 || granted_mode == 2) && (!self.self_is_wan || granted_mode == 2);
                    if lease_id == 0 || !mode_valid {
                        if lease_id != 0 {
                            let _ = self.tx_ctrl.send(RevCtrlCmd::AlwaysTcp(
                                TcpMessage::ReverseRevoke {
                                    lease_id,
                                    request_id: 0,
                                    reason: REV_REASON_CANCELLED_BY_CLIENT,
                                },
                            ));
                        }
                        return false;
                    }
                    let eff_mode = granted_mode;

                    // Read current monotonic UDP seq BEFORE opening fence so every subsequent
                    // reverse mouse UDP datagram strictly exceeds `rev_mouse_seq_floor`!
                    let seq_floor = self
                        .rev_mouse_udp_seq
                        .load(Ordering::Acquire)
                        .saturating_sub(1);

                    enum ApproveOutcome {
                        Duplicate,
                        RejectStale,
                        Accepted {
                            want_audio: bool,
                            want_real_hooks: bool,
                            host_name: String,
                            mon_cnt: u8,
                            init_q: u8,
                        },
                    }

                    let outcome = {
                        let Ok(mut g) = self.inner.lock() else {
                            return false;
                        };
                        if let Some(ref a) = g.active {
                            if a.lease_id == lease_id {
                                ApproveOutcome::Duplicate
                            } else {
                                ApproveOutcome::RejectStale
                            }
                        } else if !g.infra_ok || !g.host_connected {
                            ApproveOutcome::RejectStale
                        } else if let Some(ref p) = g.pending
                            && p.request_id == request_id
                            && p.started_at.elapsed()
                                <= Duration::from_secs(p.total_timeout_sec.saturating_add(5) as u64)
                        {
                            let want_audio = p.want_audio && eff_mode == 2;
                            g.pending = None;
                            let mon_cnt = g.host_monitor_count.max(1);
                            let init_q = if self.self_is_wan {
                                SCREEN_QUALITY_WAN_1080P
                            } else {
                                SCREEN_QUALITY_ORIGINAL
                            };
                            let now = Instant::now();
                            let norm_kind = if granted_kind == REV_GRANT_NONE {
                                1
                            } else {
                                granted_kind
                            };
                            let expires_at = if norm_kind == REV_GRANT_TIMED {
                                Some(now + Duration::from_secs(ttl_sec as u64))
                            } else {
                                None
                            };
                            g.active = Some(ActiveLocal {
                                lease_id,
                                mode: eff_mode,
                                granted_kind: norm_kind,
                                remaining_sec: ttl_sec,
                                expires_at,
                                cursor_loc: ReverseCursorLoc::OnHost,
                                return_edge,
                                secure_desk: false,
                                uipi_warn: false,
                                svc_ok: g.host_svc_ready,
                                screen_streaming: eff_mode == 2,
                                audio_streaming: want_audio,
                                quality: init_q,
                                max_fps: 60,
                                monitor_index: 0,
                                monitor_count: mon_cnt,
                                monitors: Vec::new(),
                                started_at: now,
                                last_host_hb: now,
                                last_sent_hb: now
                                    .checked_sub(Duration::from_secs(1))
                                    .unwrap_or(now),
                                hb_seq: 0,
                                hook_guard: None,
                            });
                            g.last_event = None;
                            // Publish `active_lease_id` and `rev_active` atomically INSIDE `inner` lock!
                            self.active_lease_id.store(lease_id, Ordering::SeqCst);
                            self.rev_active.store(true, Ordering::SeqCst);
                            ApproveOutcome::Accepted {
                                want_audio,
                                want_real_hooks: g.enable_real_hooks,
                                host_name: g.host_name.clone(),
                                mon_cnt,
                                init_q,
                            }
                        } else {
                            ApproveOutcome::RejectStale
                        }
                    };

                    let (want_audio, want_real_hooks, host_name, mon_cnt, init_q) = match outcome {
                        ApproveOutcome::Duplicate => return false,
                        ApproveOutcome::RejectStale => {
                            // Late/unmatched approval after cancel/timeout: tell host to drop lease immediately!
                            let _ = self.tx_ctrl.send(RevCtrlCmd::AlwaysTcp(
                                TcpMessage::ReverseRevoke {
                                    lease_id,
                                    request_id: 0,
                                    reason: REV_REASON_CANCELLED_BY_CLIENT,
                                },
                            ));
                            return false;
                        }
                        ApproveOutcome::Accepted {
                            want_audio,
                            want_real_hooks,
                            host_name,
                            mon_cnt,
                            init_q,
                        } => (want_audio, want_real_hooks, host_name, mon_cnt, init_q),
                    };

                    // 1. Tear down forward streaming & input ONLY now that transition is accepted.
                    on_accept_forward_cleanup();

                    if self.active_lease_id.load(Ordering::Acquire) != lease_id {
                        return false;
                    }

                    // 2. Send TCP FIFO Fence `ReverseActiveAck(37)` reliably BEFORE any C->S input!
                    if self
                        .tx_ctrl
                        .send(RevCtrlCmd::LeaseTcp {
                            lease_id,
                            msg: TcpMessage::ReverseActiveAck {
                                lease_id,
                                rev_mouse_seq_floor: seq_floor,
                            },
                        })
                        .is_err()
                    {
                        let _ = self.release_if_lease_matches(lease_id, REV_REASON_DISCONNECTED);
                        return false;
                    }

                    // 3. Mode-specific activation (out of lock, re-verifying `active_lease_id` around every step!)
                    if eff_mode == 1 {
                        if want_real_hooks {
                            match ReverseHookGuard::start(
                                lease_id,
                                return_edge,
                                self.edge_barrier,
                                true,
                                self.tx_ctrl.clone(),
                                self.tx_input.clone(),
                                self.hook_ctl_tx.clone(),
                            ) {
                                Ok(guard) => {
                                    let installed = if let Ok(mut g) = self.inner.lock() {
                                        if let Some(ref mut a) = g.active
                                            && a.lease_id == lease_id
                                        {
                                            a.hook_guard = Some(guard);
                                            true
                                        } else {
                                            drop(g);
                                            drop(guard);
                                            false
                                        }
                                    } else {
                                        drop(guard);
                                        false
                                    };
                                    if !installed {
                                        return false;
                                    }
                                }
                                Err(e) => {
                                    self.sink.log(if is_zh() {
                                        format!("[反向控制] 仅键鼠跨屏钩子启动失败 ({e})，已自动归还控制权。")
                                    } else {
                                        format!("[Reverse] InputOnly hook startup failed ({e}); releasing lease.")
                                    });
                                    let _ = self.release_if_lease_matches(
                                        lease_id,
                                        REV_REASON_RELEASED_BY_CLIENT,
                                    );
                                    return false;
                                }
                            }
                        }
                    } else {
                        // InputAndScreen: re-verify lease before activating audio, stream ctl & media event
                        if self.active_lease_id.load(Ordering::Acquire) != lease_id {
                            return false;
                        }
                        if let Some(ref ap) = self.audio_player {
                            ap.set_active(want_audio);
                        }
                        if self.active_lease_id.load(Ordering::Acquire) != lease_id {
                            if let Some(ref ap) = self.audio_player {
                                ap.set_active(false);
                            }
                            return false;
                        }
                        let _ = self.tx_ctrl.send(RevCtrlCmd::LeaseTcp {
                            lease_id,
                            msg: TcpMessage::ReverseScreenCtl {
                                lease_id,
                                enable: true,
                                full_refresh: true,
                                quality: init_q,
                                want_audio,
                                max_fps: 60,
                                monitor_idx: 0,
                            },
                        });
                        if self.active_lease_id.load(Ordering::Acquire) != lease_id {
                            if let Some(ref ap) = self.audio_player {
                                ap.set_active(false);
                            }
                            return false;
                        }
                        emit_reverse_media(ReverseMediaEvent::SessionState {
                            active: true,
                            lease_id,
                            host_name: host_name.clone(),
                            reason: REV_REASON_OK,
                        });
                    }

                    if self.active_lease_id.load(Ordering::Acquire) != lease_id {
                        return false;
                    }

                    self.sink.log(if is_zh() {
                        format!(
                            "[反向控制] 已获得台式机 ({host_name}) 反向控制权 (模式={}, 显示器={mon_cnt}, Ctrl+Alt+Q 归还)。",
                            if eff_mode == 2 {
                                "键鼠+桌面"
                            } else {
                                "仅键鼠跨屏"
                            }
                        )
                    } else {
                        format!(
                            "[Reverse] Reverse control active on {host_name} (mode={eff_mode}, monitors={mon_cnt}, Ctrl+Alt+Q to return)."
                        )
                    });
                    self.notify_state_changed();
                    true
                }
                _ => false,
            }
        }

        /// Strict non-wildcard revoke handler:
        /// - `lease_id != 0`: only ends `Active` with exact matching `lease_id`.
        /// - `lease_id == 0 && request_id != 0`: only cancels `Pending` with exact matching `request_id`.
        pub fn on_reverse_revoke(&self, lease_id: u64, request_id: u32, reason: u8) {
            let (ended_active, ended_mode, host_name, hook_guard) = {
                let Ok(mut g) = self.inner.lock() else {
                    return;
                };
                if lease_id != 0
                    && let Some(ref a) = g.active
                    && a.lease_id == lease_id
                {
                    let mut active = g.active.take().unwrap();
                    self.active_lease_id.store(0, Ordering::SeqCst);
                    self.rev_active.store(false, Ordering::SeqCst);
                    let guard = active.hook_guard.take();
                    let hn = g.host_name.clone();
                    g.last_event = Some((reason, hn.clone(), Instant::now(), 0));
                    (Some(active.lease_id), active.mode, hn, guard)
                } else if lease_id == 0
                    && request_id != 0
                    && let Some(ref p) = g.pending
                    && p.request_id == request_id
                {
                    g.pending = None;
                    let hn = g.host_name.clone();
                    g.last_event = Some((reason, hn.clone(), Instant::now(), 0));
                    (None, 0, hn, None)
                } else {
                    return;
                }
            };

            // Release hooks & audio player completely out of lock!
            drop(hook_guard);
            if let Some(ref ap) = self.audio_player {
                ap.set_active(false);
            }
            if let Some(lid) = ended_active {
                if ended_mode == 2 {
                    emit_reverse_media(ReverseMediaEvent::SessionState {
                        active: false,
                        lease_id: lid,
                        host_name: host_name.clone(),
                        reason,
                    });
                }
                self.sink.log(if is_zh() {
                    format!(
                        "[反向控制] 已结束对台式机 ({host_name}) 的反向控制: {}",
                        protocol::reverse_reason_str(reason)
                    )
                } else {
                    format!(
                        "[Reverse] Reverse control ended on {host_name}: {}",
                        protocol::reverse_reason_str(reason)
                    )
                });
            }
            self.notify_state_changed();
        }

        fn release_active_inner(&self, expected_lease_id: Option<u64>, reason: u8) -> bool {
            if expected_lease_id == Some(0) {
                return false;
            }
            let (lease_id, ended_mode, host_name, hook_guard) = {
                let Ok(mut g) = self.inner.lock() else {
                    return false;
                };
                if let Some(exp) = expected_lease_id {
                    if g.active.as_ref().map(|a| a.lease_id) != Some(exp) {
                        return false;
                    }
                }
                let Some(mut active) = g.active.take() else {
                    return false;
                };
                self.active_lease_id.store(0, Ordering::SeqCst);
                self.rev_active.store(false, Ordering::SeqCst);
                let guard = active.hook_guard.take();
                let hn = g.host_name.clone();
                g.last_event = Some((reason, hn.clone(), Instant::now(), 0));
                (active.lease_id, active.mode, hn, guard)
            };

            drop(hook_guard);
            if let Some(ref ap) = self.audio_player {
                ap.set_active(false);
            }
            let _ = self.tx_ctrl.send(RevCtrlCmd::AlwaysTcp(TcpMessage::ReleaseAll));
            let _ = self
                .tx_ctrl
                .send(RevCtrlCmd::AlwaysTcp(TcpMessage::ReverseRevoke {
                    lease_id,
                    request_id: 0,
                    reason,
                }));
            if ended_mode == 2 {
                emit_reverse_media(ReverseMediaEvent::SessionState {
                    active: false,
                    lease_id,
                    host_name: host_name.clone(),
                    reason,
                });
            }
            self.sink.log(if is_zh() {
                format!(
                    "[反向控制] 已主动归还台式机 ({host_name}) 控制权 ({})",
                    protocol::reverse_reason_str(reason)
                )
            } else {
                format!(
                    "[Reverse] Returned control to Desktop {host_name} ({})",
                    protocol::reverse_reason_str(reason)
                )
            });
            self.notify_state_changed();
            true
        }

        pub fn release_control(&self, reason: u8) -> bool {
            self.release_active_inner(None, reason)
        }

        pub fn release_if_lease_matches(&self, expected_lease_id: u64, reason: u8) -> bool {
            self.release_active_inner(Some(expected_lease_id), reason)
        }

        /// Host pushed cursor back across `return_edge` in `InputOnly` mode -> switch to `OnClient`
        /// keeping the reverse lease Active!
        pub fn on_host_leave(&self, pos_ratio: f32) {
            let changed = {
                let Ok(mut g) = self.inner.lock() else {
                    return;
                };
                if let Some(ref mut a) = g.active
                    && a.mode == 1
                {
                    a.cursor_loc = ReverseCursorLoc::OnClient;
                    if let Some(ref hg) = a.hook_guard {
                        hg.post_unpark(Some(pos_ratio));
                    }
                    true
                } else {
                    false
                }
            };
            if changed {
                self.notify_state_changed();
            }
        }

        /// Switch `InputOnly` sub-state from `OnClient` -> `OnHost` (via edge push or ScrollLock).
        pub fn enter_host_from_client(&self, pos_ratio: f32) -> bool {
            self.enter_host_from_client_for_lease(None, pos_ratio)
        }

        fn enter_host_from_client_for_lease(
            &self,
            expected_lease: Option<u64>,
            pos_ratio: f32,
        ) -> bool {
            let entry = {
                let Ok(mut g) = self.inner.lock() else {
                    return false;
                };
                if let Some(ref mut a) = g.active
                    && a.mode == 1
                    && a.cursor_loc == ReverseCursorLoc::OnClient
                    && expected_lease.is_none_or(|exp| a.lease_id == exp)
                {
                    a.cursor_loc = ReverseCursorLoc::OnHost;
                    if let Some(ref hg) = a.hook_guard {
                        hg.post_park();
                    }
                    Some((a.lease_id, a.return_edge))
                } else {
                    None
                }
            };
            if let Some((lease_id, edge)) = entry {
                let _ = self.tx_ctrl.send(RevCtrlCmd::LeaseTcp {
                    lease_id,
                    msg: TcpMessage::Enter {
                        entry_edge: edge,
                        pos_ratio: pos_ratio.clamp(0.0, 1.0),
                    },
                });
                self.notify_state_changed();
                true
            } else {
                false
            }
        }

        /// Switch `InputOnly` sub-state from `OnHost` -> `OnClient` (via local ScrollLock),
        /// releasing held keys on Desktop while keeping the reverse lease Active!
        pub fn leave_host_to_client(&self) -> bool {
            self.leave_host_to_client_for_lease(None)
        }

        fn leave_host_to_client_for_lease(&self, expected_lease: Option<u64>) -> bool {
            let left_lease = {
                let Ok(mut g) = self.inner.lock() else {
                    return false;
                };
                if let Some(ref mut a) = g.active
                    && a.mode == 1
                    && a.cursor_loc == ReverseCursorLoc::OnHost
                    && expected_lease.is_none_or(|exp| a.lease_id == exp)
                {
                    a.cursor_loc = ReverseCursorLoc::OnClient;
                    if let Some(ref hg) = a.hook_guard {
                        hg.post_unpark(Some(0.5));
                    }
                    Some(a.lease_id)
                } else {
                    None
                }
            };
            if let Some(lease_id) = left_lease {
                let _ = self.tx_ctrl.send(RevCtrlCmd::LeaseTcp {
                    lease_id,
                    msg: TcpMessage::ReleaseAll,
                });
                self.notify_state_changed();
                true
            } else {
                false
            }
        }

        pub fn on_host_heartbeat(&self, lease_id: u64, _seq: u32, remaining_sec: u32) {
            if lease_id == 0 {
                return;
            }
            let mut rem_changed = false;
            let mut expired_now = false;
            if let Ok(mut g) = self.inner.lock()
                && let Some(ref mut a) = g.active
                && a.lease_id == lease_id
            {
                let now = Instant::now();
                a.last_host_hb = now;
                if a.granted_kind == REV_GRANT_TIMED {
                    let host_exp = now + Duration::from_secs(remaining_sec as u64);
                    // Tighten deadline against host's countdown without allowing unbounded extension
                    a.expires_at = Some(match a.expires_at {
                        Some(cur_exp) => cur_exp.min(host_exp),
                        None => host_exp,
                    });
                    if remaining_sec == 0
                        || a.expires_at.is_some_and(|exp| now >= exp)
                    {
                        a.remaining_sec = 0;
                        expired_now = true;
                    } else if a.remaining_sec != remaining_sec {
                        a.remaining_sec = remaining_sec;
                        rem_changed = true;
                    }
                } else if a.remaining_sec != remaining_sec {
                    a.remaining_sec = remaining_sec;
                    rem_changed = true;
                }
            }
            if expired_now {
                let _ = self.release_if_lease_matches(lease_id, REV_REASON_EXPIRED);
            } else if rem_changed {
                self.notify_state_changed();
            }
        }

        pub fn on_host_meta(
            &self,
            lease_id: u64,
            active_monitor: u8,
            flags: u8,
            monitors: Vec<ReverseHostMonitor>,
        ) {
            let valid = {
                let Ok(mut g) = self.inner.lock() else {
                    return;
                };
                if let Some(ref mut a) = g.active
                    && a.lease_id == lease_id
                {
                    a.monitor_index = active_monitor;
                    a.monitor_count = (monitors.len() as u8).max(1);
                    a.secure_desk = (flags & HOST_META_SECURE_DESK) != 0;
                    a.uipi_warn = (flags & HOST_META_UIPI_WARN) != 0;
                    a.svc_ok = (flags & HOST_META_SVC_OK) != 0;
                    a.monitors = monitors.clone();
                    true
                } else {
                    false
                }
            };
            if !valid {
                return;
            }
            let mut monitors_raw = Vec::with_capacity(monitors.len() * 5);
            for m in &monitors {
                monitors_raw.extend_from_slice(&m.width.to_le_bytes());
                monitors_raw.extend_from_slice(&m.height.to_le_bytes());
                monitors_raw.push(u8::from(m.is_primary));
            }
            publish_sys_ipc_event(SystemClientIpcEvent::HostMeta {
                lease_id,
                active_mon: active_monitor,
                mon_cnt: monitors.len() as u8,
                flags,
                monitors_raw,
            });
            emit_reverse_media(ReverseMediaEvent::HostMeta {
                lease_id,
                active_monitor,
                flags,
                monitors,
            });
            self.notify_state_changed();
        }

        pub fn on_host_video_frame(
            &self,
            seq: u32,
            width: u16,
            height: u16,
            codec: u8,
            keyframe: bool,
            data: Vec<u8>,
        ) {
            let lease_id = self.active_lease_id.load(Ordering::Acquire);
            if lease_id == 0 {
                return;
            }
            let _ = self.tx_input.try_send(RevInputCmd::ScreenAck { lease_id, seq });
            if is_running_as_system_client() {
                publish_sys_ipc_event(SystemClientIpcEvent::VideoH264 {
                    seq,
                    width,
                    height,
                    codec,
                    keyframe,
                    data,
                });
            } else {
                emit_reverse_media(ReverseMediaEvent::VideoFrame {
                    seq,
                    width,
                    height,
                    codec,
                    keyframe,
                    data,
                });
            }
        }

        pub fn on_host_screen_frame(
            &self,
            seq: u32,
            width: u16,
            height: u16,
            keyframe: bool,
            data: Vec<u8>,
        ) {
            let lease_id = self.active_lease_id.load(Ordering::Acquire);
            if lease_id == 0 {
                return;
            }
            let _ = self.tx_input.try_send(RevInputCmd::ScreenAck { lease_id, seq });
            if is_running_as_system_client() {
                publish_sys_ipc_event(SystemClientIpcEvent::ScreenTiles {
                    seq,
                    width,
                    height,
                    keyframe,
                    data,
                });
            } else {
                emit_reverse_media(ReverseMediaEvent::ScreenFrame {
                    seq,
                    width,
                    height,
                    keyframe,
                    data,
                });
            }
        }

        pub fn on_host_cursor_shape(&self, shape: u8) {
            if self.active_lease_id.load(Ordering::Acquire) == 0 {
                return;
            }
            if is_running_as_system_client() {
                publish_sys_ipc_event(SystemClientIpcEvent::CursorShape(shape));
            } else {
                emit_reverse_media(ReverseMediaEvent::CursorShape(shape));
            }
        }

        pub fn on_reverse_audio(&self, seq: u32, pcm: &[u8]) {
            let want_audio = self
                .inner
                .lock()
                .ok()
                .and_then(|g| g.active.as_ref().map(|a| a.mode == 2 && a.audio_streaming))
                .unwrap_or(false);
            if !want_audio {
                return;
            }
            if is_running_as_system_client() {
                publish_sys_ipc_event(SystemClientIpcEvent::AudioPcm {
                    seq,
                    sample_rate: protocol::AUDIO_SAMPLE_RATE,
                    channels: protocol::AUDIO_CHANNELS as u8,
                    pcm: pcm.to_vec(),
                });
            } else if let Some(ref ap) = self.audio_player {
                ap.push_pcm(seq, pcm);
            }
        }

        pub fn send_screen_ctl(
            &self,
            enable: bool,
            full_refresh: bool,
            quality: u8,
            want_audio: bool,
            max_fps: u8,
            monitor_idx: u8,
        ) -> bool {
            self.send_screen_ctl_inner(
                None,
                enable,
                full_refresh,
                quality,
                want_audio,
                max_fps,
                monitor_idx,
            )
        }

        #[allow(clippy::too_many_arguments)]
        pub fn send_screen_ctl_for_lease(
            &self,
            expected_lease_id: u64,
            enable: bool,
            full_refresh: bool,
            quality: u8,
            want_audio: bool,
            max_fps: u8,
            monitor_idx: u8,
        ) -> bool {
            if expected_lease_id == 0 {
                return false;
            }
            self.send_screen_ctl_inner(
                Some(expected_lease_id),
                enable,
                full_refresh,
                quality,
                want_audio,
                max_fps,
                monitor_idx,
            )
        }

        #[allow(clippy::too_many_arguments)]
        fn send_screen_ctl_inner(
            &self,
            expected_lease_id: Option<u64>,
            enable: bool,
            full_refresh: bool,
            quality: u8,
            want_audio: bool,
            max_fps: u8,
            monitor_idx: u8,
        ) -> bool {
            let lease_id = {
                let Ok(mut g) = self.inner.lock() else {
                    return false;
                };
                let Some(ref mut a) = g.active else {
                    return false;
                };
                if a.mode != 2 {
                    return false;
                }
                if let Some(exp) = expected_lease_id
                    && a.lease_id != exp
                {
                    return false;
                }
                a.screen_streaming = enable;
                a.audio_streaming = enable && want_audio;
                a.quality = quality;
                a.max_fps = max_fps.clamp(5, 120);
                a.monitor_index = monitor_idx;
                a.lease_id
            };
            if self.active_lease_id.load(Ordering::Acquire) != lease_id {
                return false;
            }
            if let Some(ref ap) = self.audio_player {
                ap.set_active(enable && want_audio);
            }
            let ok = self
                .tx_ctrl
                .send(RevCtrlCmd::LeaseTcp {
                    lease_id,
                    msg: TcpMessage::ReverseScreenCtl {
                        lease_id,
                        enable,
                        full_refresh,
                        quality,
                        want_audio: enable && want_audio,
                        max_fps: max_fps.clamp(5, 120),
                        monitor_idx,
                    },
                })
                .is_ok();
            self.notify_state_changed();
            ok
        }

        pub fn switch_monitor(&self, monitor_idx: u8) -> bool {
            let params = {
                let Ok(g) = self.inner.lock() else {
                    return false;
                };
                g.active.as_ref().and_then(|a| {
                    if a.mode == 2 {
                        Some((a.screen_streaming, a.quality, a.audio_streaming, a.max_fps))
                    } else {
                        None
                    }
                })
            };
            let Some((en, q, aud, fps)) = params else {
                return false;
            };
            self.send_screen_ctl(en, true, q, aud, fps, monitor_idx)
        }

        pub fn set_quality(&self, quality: u8) -> bool {
            let params = {
                let Ok(g) = self.inner.lock() else {
                    return false;
                };
                g.active.as_ref().and_then(|a| {
                    if a.mode == 2 {
                        Some((a.screen_streaming, a.audio_streaming, a.max_fps, a.monitor_index))
                    } else {
                        None
                    }
                })
            };
            let Some((en, aud, fps, mon)) = params else {
                return false;
            };
            self.send_screen_ctl(en, true, quality, aud, fps, mon)
        }

        pub fn set_audio(&self, want_audio: bool) -> bool {
            let params = {
                let Ok(g) = self.inner.lock() else {
                    return false;
                };
                g.active.as_ref().and_then(|a| {
                    if a.mode == 2 {
                        Some((a.screen_streaming, a.quality, a.max_fps, a.monitor_index))
                    } else {
                        None
                    }
                })
            };
            let Some((en, q, fps, mon)) = params else {
                return false;
            };
            self.send_screen_ctl(en, false, q, want_audio, fps, mon)
        }

        pub fn request_keyframe(&self) -> bool {
            let params = {
                let Ok(g) = self.inner.lock() else {
                    return false;
                };
                g.active.as_ref().and_then(|a| {
                    if a.mode == 2 {
                        Some((a.screen_streaming, a.quality, a.audio_streaming, a.max_fps, a.monitor_index))
                    } else {
                        None
                    }
                })
            };
            let Some((en, q, aud, fps, mon)) = params else {
                return false;
            };
            self.send_screen_ctl(en, true, q, aud, fps, mon)
        }

        pub fn send_action(&self, action: u8) -> bool {
            self.send_action_inner(None, action)
        }

        pub fn send_action_for_lease(&self, expected_lease_id: u64, action: u8) -> bool {
            if expected_lease_id == 0 {
                return false;
            }
            self.send_action_inner(Some(expected_lease_id), action)
        }

        fn send_action_inner(&self, expected_lease_id: Option<u64>, action: u8) -> bool {
            let lease_id = self.inner.lock().ok().and_then(|g| {
                g.active.as_ref().and_then(|a| {
                    if expected_lease_id.is_none_or(|exp| a.lease_id == exp) {
                        Some(a.lease_id)
                    } else {
                        None
                    }
                })
            });
            let Some(lease_id) = lease_id else {
                return false;
            };
            self.tx_ctrl
                .send(RevCtrlCmd::LeaseTcp {
                    lease_id,
                    msg: TcpMessage::ReverseAction { lease_id, action },
                })
                .is_ok()
        }

        pub fn send_reliable_input(&self, msg: TcpMessage) -> bool {
            let lease_id = self.active_lease_id.load(Ordering::Acquire);
            if lease_id == 0 {
                return false;
            }
            self.tx_ctrl
                .send(RevCtrlCmd::LeaseTcp { lease_id, msg })
                .is_ok()
        }

        pub fn send_fast_mouse_move(&self, dx: i16, dy: i16) -> bool {
            let lease_id = self.active_lease_id.load(Ordering::Acquire);
            if lease_id == 0 {
                return false;
            }
            self.tx_input
                .try_send(RevInputCmd::MouseRel { lease_id, dx, dy })
                .is_ok()
        }

        pub fn send_fast_mouse_abs(&self, norm_x: u16, norm_y: u16) -> bool {
            let lease_id = self.active_lease_id.load(Ordering::Acquire);
            if lease_id == 0 {
                return false;
            }
            self.tx_input
                .try_send(RevInputCmd::MouseAbs {
                    lease_id,
                    norm_x,
                    norm_y,
                })
                .is_ok()
        }

        pub fn send_screen_ack(&self, seq: u32) -> bool {
            let lease_id = self.active_lease_id.load(Ordering::Acquire);
            if lease_id == 0 {
                return false;
            }
            self.tx_input
                .try_send(RevInputCmd::ScreenAck { lease_id, seq })
                .is_ok()
        }

        /// Decode, whitelist-validate, and lease-bind raw remote input arriving from port 24814.
        /// Also enforces `cursor_loc == OnHost` in `InputOnly` mode.
        pub fn send_raw_remote_input(&self, raw: Vec<u8>) -> bool {
            let lease_id = {
                let Ok(g) = self.inner.lock() else {
                    return false;
                };
                let Some(ref a) = g.active else {
                    return false;
                };
                if a.mode == 1 && a.cursor_loc != ReverseCursorLoc::OnHost {
                    return false;
                }
                a.lease_id
            };
            let Some(decoded) = decode_whitelisted_remote_input(&raw) else {
                return false;
            };
            match decoded {
                DecodedRemoteInput::FastMove { dx, dy } => self
                    .tx_input
                    .try_send(RevInputCmd::MouseRel { lease_id, dx, dy })
                    .is_ok(),
                DecodedRemoteInput::Reliable(msg) => self
                    .tx_ctrl
                    .send(RevCtrlCmd::LeaseTcp { lease_id, msg })
                    .is_ok(),
            }
        }

        /// Periodic tick driven by `rev-watchdog` (non-hook thread!):
        /// 1. Honors lock-free `REV_HOOK_EMERGENCY_RELEASE` so `Ctrl+Alt+Q` is never lost;
        /// 2. Drains lease-bound `RevHookControlAction` events;
        /// 3. Sends 500ms `ReverseHeartbeat(39)`;
        /// 4. Enforces local monotonic timed-lease expiry, Desktop heartbeat timeout, & Pending timeout.
        pub fn poll_watchdog_tick(&self) {
            // 0. Lock-free emergency release signal (Ctrl+Alt+Q)
            let emerg_lease = REV_HOOK_EMERGENCY_RELEASE.swap(0, Ordering::AcqRel);
            if emerg_lease != 0 {
                let _ = self.release_if_lease_matches(emerg_lease, REV_REASON_RELEASED_BY_CLIENT);
            }

            // 1. Drain hook control actions safely outside hook thread
            let mut actions = Vec::new();
            if let Ok(rx) = self.hook_ctl_rx.lock() {
                while let Ok(act) = rx.try_recv() {
                    actions.push(act);
                }
            }
            for act in actions {
                match act {
                    RevHookControlAction::EnterHost {
                        lease_id,
                        pos_ratio,
                    } => {
                        let _ = self.enter_host_from_client_for_lease(Some(lease_id), pos_ratio);
                    }
                    RevHookControlAction::LeaveToClient { lease_id } => {
                        let _ = self.leave_host_to_client_for_lease(Some(lease_id));
                    }
                    RevHookControlAction::ReleaseControl { lease_id } => {
                        let _ =
                            self.release_if_lease_matches(lease_id, REV_REASON_RELEASED_BY_CLIENT);
                    }
                }
            }

            // 2. Heartbeat send, local timed-lease expiry & timeout checks
            let hb_timeout = Duration::from_millis(if self.self_is_wan { 5000 } else { 2500 });
            let mut send_hb: Option<(u64, u32)> = None;
            let mut expired_lease: Option<u64> = None;
            let mut timed_out_lease: Option<u64> = None;
            let mut pending_timed_out = false;

            if let Ok(mut g) = self.inner.lock() {
                if let Some(ref mut a) = g.active {
                    let now = Instant::now();
                    if a.granted_kind == REV_GRANT_TIMED
                        && a.expires_at.is_some_and(|exp| now >= exp)
                    {
                        expired_lease = Some(a.lease_id);
                    } else if a.started_at.elapsed() >= Duration::from_millis(2500)
                        && a.last_host_hb.elapsed() > hb_timeout
                    {
                        timed_out_lease = Some(a.lease_id);
                    } else if a.last_sent_hb.elapsed() >= Duration::from_millis(500) {
                        a.last_sent_hb = now;
                        a.hb_seq = a.hb_seq.wrapping_add(1);
                        send_hb = Some((a.lease_id, a.hb_seq));
                    }
                } else if let Some(ref p) = g.pending
                    && p.started_at.elapsed()
                        > Duration::from_secs(p.total_timeout_sec.saturating_add(3) as u64)
                {
                    let hn = g.host_name.clone();
                    g.pending = None;
                    g.last_event = Some((REV_REASON_TIMEOUT, hn, Instant::now(), 0));
                    pending_timed_out = true;
                }
            }

            if let Some(exp_lid) = expired_lease {
                let _ = self.release_if_lease_matches(exp_lid, REV_REASON_EXPIRED);
                return;
            }
            if let Some((lease_id, seq)) = send_hb {
                let _ = self.tx_ctrl.send(RevCtrlCmd::LeaseTcp {
                    lease_id,
                    msg: TcpMessage::ReverseHeartbeat {
                        lease_id,
                        seq,
                        remaining_sec: 0,
                    },
                });
            }
            if let Some(to_lid) = timed_out_lease {
                let _ = self.release_if_lease_matches(to_lid, REV_REASON_HEARTBEAT_TIMEOUT);
            } else if pending_timed_out {
                self.notify_state_changed();
            }
        }

        pub fn on_session_disconnected(&self) {
            let (ended_active, ended_mode, host_name, guard) = {
                let Ok(mut g) = self.inner.lock() else {
                    return;
                };
                g.host_connected = false;
                g.pending = None;
                self.active_lease_id.store(0, Ordering::SeqCst);
                self.rev_active.store(false, Ordering::SeqCst);
                if let Some(mut a) = g.active.take() {
                    let guard = a.hook_guard.take();
                    let hn = g.host_name.clone();
                    g.last_event = Some((REV_REASON_DISCONNECTED, hn.clone(), Instant::now(), 0));
                    (Some(a.lease_id), a.mode, hn, guard)
                } else {
                    (None, 0, g.host_name.clone(), None)
                }
            };
            drop(guard);
            if let Some(ref ap) = self.audio_player {
                ap.set_active(false);
            }
            if let Some(lid) = ended_active
                && ended_mode == 2
            {
                emit_reverse_media(ReverseMediaEvent::SessionState {
                    active: false,
                    lease_id: lid,
                    host_name,
                    reason: REV_REASON_DISCONNECTED,
                });
            }
            self.notify_state_changed();
        }
    }

    pub fn spawn_reverse_watchdog_thread(
        mgr: Arc<ReverseClientManager>,
        session_alive: Arc<AtomicBool>,
        shutdown: Arc<AtomicBool>,
    ) -> Option<thread::JoinHandle<()>> {
        thread::Builder::new()
            .name("client-rev-wd".into())
            .spawn(move || {
                while session_alive.load(Ordering::Relaxed) && !shutdown.load(Ordering::Relaxed) {
                    mgr.poll_watchdog_tick();
                    thread::sleep(Duration::from_millis(20));
                }
            })
            .ok()
    }

    // ---- Global Active Manager, Media Sink & `--system-client` 24814 Bidirectional Bridge ----

    static ACTIVE_REV_MGR: OnceLock<Mutex<Option<Arc<ReverseClientManager>>>> = OnceLock::new();
    static REV_MEDIA_SINK: OnceLock<Mutex<Option<mpsc::SyncSender<ReverseMediaEvent>>>> =
        OnceLock::new();
    static SYS_IPC_SERVER: OnceLock<Mutex<Option<Arc<Mutex<SystemClientIpc>>>>> = OnceLock::new();

    struct GuiServiceProxy {
        client: Arc<SystemClientIpcClient>,
        snapshot: Arc<Mutex<ClientReverseSnapshot>>,
        stop: Arc<AtomicBool>,
        audio_player: Arc<audio::AudioPlayer>,
        stream_thread: Option<thread::JoinHandle<()>>,
    }

    static GUI_SERVICE_PROXY: OnceLock<Mutex<Option<GuiServiceProxy>>> = OnceLock::new();

    pub fn is_running_as_system_client() -> bool {
        std::env::args().any(|a| a == "--system-client")
    }

    pub struct ActiveReverseManagerGuard;

    impl ActiveReverseManagerGuard {
        pub fn install(mgr: Arc<ReverseClientManager>) -> Self {
            let slot = ACTIVE_REV_MGR.get_or_init(|| Mutex::new(None));
            if let Ok(mut g) = slot.lock() {
                *g = Some(mgr);
            }
            Self
        }
    }

    impl Drop for ActiveReverseManagerGuard {
        fn drop(&mut self) {
            if let Some(slot) = ACTIVE_REV_MGR.get()
                && let Ok(mut g) = slot.lock()
            {
                *g = None;
            }
            let offline = ClientReverseSnapshot::default();
            publish_sys_ipc_state(false, offline.to_ipc_json());
        }
    }

    fn current_active_mgr() -> Option<Arc<ReverseClientManager>> {
        ACTIVE_REV_MGR
            .get()
            .and_then(|m| m.lock().ok())
            .and_then(|g| g.clone())
    }

    fn emit_reverse_media(evt: ReverseMediaEvent) {
        if let Some(slot) = REV_MEDIA_SINK.get()
            && let Ok(g) = slot.lock()
            && let Some(ref tx) = *g
        {
            let _ = tx.try_send(evt);
        }
    }

    fn publish_sys_ipc_state(active: bool, json: String) {
        if let Some(slot) = SYS_IPC_SERVER.get()
            && let Ok(g) = slot.lock()
            && let Some(ref ipc_arc) = *g
            && let Ok(ipc) = ipc_arc.lock()
        {
            ipc.set_reverse_active(active);
            ipc.set_state_json(json);
        }
    }

    fn publish_sys_ipc_event(evt: SystemClientIpcEvent) {
        if let Some(slot) = SYS_IPC_SERVER.get()
            && let Ok(g) = slot.lock()
            && let Some(ref ipc_arc) = *g
            && let Ok(ipc) = ipc_arc.lock()
        {
            ipc.publish_event(evt);
        }
    }

    pub fn handle_system_client_ipc_command(cmd: SystemClientIpcCommand) -> bool {
        let Some(mgr) = current_active_mgr() else {
            return false;
        };
        match cmd {
            SystemClientIpcCommand::ReverseRequest { mode, want_audio } => {
                mgr.request_reverse(mode, want_audio).is_ok()
            }
            SystemClientIpcCommand::ReverseCancel { request_id } => mgr.cancel_pending(request_id),
            SystemClientIpcCommand::ReverseRelease { lease_id } => {
                // Require explicit non-zero lease_id verified atomically under `inner` lock!
                mgr.release_if_lease_matches(lease_id, REV_REASON_RELEASED_BY_CLIENT)
            }
            SystemClientIpcCommand::ReverseScreenCtl {
                lease_id,
                flags,
                max_fps,
                monitor_idx,
            } => {
                let enable = (flags & 0x01) != 0;
                let full_refresh = (flags & 0x02) != 0;
                let quality = (flags >> 2) & 0x0F;
                let want_audio = (flags & 0x40) != 0;
                mgr.send_screen_ctl_for_lease(
                    lease_id,
                    enable,
                    full_refresh,
                    quality,
                    want_audio,
                    max_fps,
                    monitor_idx,
                )
            }
            SystemClientIpcCommand::ReverseAction { lease_id, action } => {
                mgr.send_action_for_lease(lease_id, action)
            }
            SystemClientIpcCommand::ForwardRemoteInput { payload } => {
                mgr.send_raw_remote_input(payload)
            }
        }
    }

    pub struct SystemClientIpcGuard;

    impl Drop for SystemClientIpcGuard {
        fn drop(&mut self) {
            // Release global `SYS_IPC_SERVER` lock BEFORE calling `shutdown()` to prevent AB-BA
            // deadlock with worker threads calling `publish_sys_ipc_state` / `publish_sys_ipc_event`!
            let ipc_arc = SYS_IPC_SERVER
                .get()
                .and_then(|slot| slot.lock().ok())
                .and_then(|mut g| g.take());
            if let Some(ipc_arc) = ipc_arc
                && let Ok(mut ipc) = ipc_arc.lock()
            {
                ipc.shutdown();
            }
        }
    }

    pub fn start_system_client_ipc_bridge(
        base_port: u16,
        fallback_secret: String,
        sink: &EventSink,
    ) -> Option<SystemClientIpcGuard> {
        let ipc_port = service::system_client_ipc_port(base_port);
        let secret_fn = move || {
            let live = config::runtime_snapshot().secret;
            if live.len() >= 6 {
                live
            } else {
                fallback_secret.clone()
            }
        };
        match SystemClientIpc::start(ipc_port, secret_fn, handle_system_client_ipc_command) {
            Ok(ipc) => {
                ipc.set_state_json(ClientReverseSnapshot::default().to_ipc_json());
                let slot = SYS_IPC_SERVER.get_or_init(|| Mutex::new(None));
                if let Ok(mut g) = slot.lock() {
                    *g = Some(Arc::new(Mutex::new(ipc)));
                }
                sink.log(format!(
                    "[RustKVMService] System client reverse-control IPC active on 127.0.0.1:{ipc_port}."
                ));
                Some(SystemClientIpcGuard)
            }
            Err(e) => {
                sink.log(format!(
                    "[RustKVMService] System client IPC bind 127.0.0.1:{ipc_port} failed: {e}"
                ));
                None
            }
        }
    }

    /// Connect the Laptop user-session GUI (`--gui`) to the running Session-1 `--system-client`
    /// loopback IPC proxy (`127.0.0.1:24814`), enabling seamless reverse-control signaling,
    /// state snapshots, H.264/Tile video delivery to `viewer.rs`, and audio playback.
    pub fn attach_service_ipc_proxy(port: u16, secret: String, sink: EventSink) {
        detach_service_ipc_proxy();
        let client = Arc::new(SystemClientIpcClient::new(port, secret.clone()));
        let snapshot = Arc::new(Mutex::new(ClientReverseSnapshot {
            via_system_service: true,
            ..ClientReverseSnapshot::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let log_sink = sink.clone();
        let audio_player = Arc::new(audio::AudioPlayer::start(move |msg| {
            log_sink.log(msg);
        }));

        let snap_c = Arc::clone(&snapshot);
        let stop_c = Arc::clone(&stop);
        let ap_c = Arc::clone(&audio_player);
        let stream_thread = thread::Builder::new()
            .name("gui-sys-cli-proxy".into())
            .spawn(move || {
                let mut prev_active_screen: Option<u64> = None;
                while !stop_c.load(Ordering::Acquire) {
                    let Ok(mut sub) = SystemClientStreamSubscriber::connect(port, &secret) else {
                        thread::sleep(Duration::from_millis(600));
                        continue;
                    };
                    while !stop_c.load(Ordering::Acquire) {
                        match sub.read_event() {
                            Ok(Some(SystemClientIpcEvent::StateJson(json))) => {
                                if let Some(parsed) = ClientReverseSnapshot::from_ipc_json(&json, true) {
                                    let want_audio = parsed
                                        .active
                                        .as_ref()
                                        .map(|a| a.mode == 2 && a.audio_streaming)
                                        .unwrap_or(false);
                                    ap_c.set_active(want_audio);

                                    let cur_screen_lease = parsed.active.as_ref().and_then(|a| {
                                        if a.mode == 2 { Some(a.lease_id) } else { None }
                                    });
                                    if cur_screen_lease != prev_active_screen {
                                        if let Some(lid) = cur_screen_lease {
                                            emit_reverse_media(ReverseMediaEvent::SessionState {
                                                active: true,
                                                lease_id: lid,
                                                host_name: parsed.host_name.clone(),
                                                reason: REV_REASON_OK,
                                            });
                                        } else if let Some(old_lid) = prev_active_screen {
                                            let reason = parsed
                                                .last_event
                                                .as_ref()
                                                .map(|e| e.reason)
                                                .unwrap_or(REV_REASON_RELEASED_BY_CLIENT);
                                            emit_reverse_media(ReverseMediaEvent::SessionState {
                                                active: false,
                                                lease_id: old_lid,
                                                host_name: parsed.host_name.clone(),
                                                reason,
                                            });
                                        }
                                        prev_active_screen = cur_screen_lease;
                                    }

                                    if let Ok(mut g) = snap_c.lock() {
                                        *g = parsed;
                                    }
                                    sink.reverse_state_changed();
                                }
                            }
                            Ok(Some(SystemClientIpcEvent::VideoH264 {
                                seq,
                                width,
                                height,
                                codec,
                                keyframe,
                                data,
                            })) => {
                                emit_reverse_media(ReverseMediaEvent::VideoFrame {
                                    seq,
                                    width,
                                    height,
                                    codec,
                                    keyframe,
                                    data,
                                });
                            }
                            Ok(Some(SystemClientIpcEvent::ScreenTiles {
                                seq,
                                width,
                                height,
                                keyframe,
                                data,
                            })) => {
                                emit_reverse_media(ReverseMediaEvent::ScreenFrame {
                                    seq,
                                    width,
                                    height,
                                    keyframe,
                                    data,
                                });
                            }
                            Ok(Some(SystemClientIpcEvent::AudioPcm { seq, pcm, .. })) => {
                                ap_c.push_pcm(seq, &pcm);
                            }
                            Ok(Some(SystemClientIpcEvent::CursorShape(shape))) => {
                                emit_reverse_media(ReverseMediaEvent::CursorShape(shape));
                            }
                            Ok(Some(SystemClientIpcEvent::HostMeta {
                                lease_id,
                                active_mon,
                                mon_cnt,
                                flags,
                                monitors_raw,
                            })) => {
                                let mut monitors = Vec::with_capacity(mon_cnt as usize);
                                for chunk in monitors_raw.chunks_exact(5) {
                                    monitors.push(ReverseHostMonitor {
                                        width: u16::from_le_bytes([chunk[0], chunk[1]]),
                                        height: u16::from_le_bytes([chunk[2], chunk[3]]),
                                        is_primary: chunk[4] != 0,
                                    });
                                }
                                emit_reverse_media(ReverseMediaEvent::HostMeta {
                                    lease_id,
                                    active_monitor: active_mon,
                                    flags,
                                    monitors,
                                });
                            }
                            Ok(None) => {}
                            Err(_) => break,
                        }
                    }
                    ap_c.set_active(false);
                }
            })
            .ok();

        let slot = GUI_SERVICE_PROXY.get_or_init(|| Mutex::new(None));
        if let Ok(mut g) = slot.lock() {
            *g = Some(GuiServiceProxy {
                client,
                snapshot,
                stop,
                audio_player,
                stream_thread,
            });
        }
    }

    pub fn detach_service_ipc_proxy() {
        let old = GUI_SERVICE_PROXY
            .get()
            .and_then(|m| m.lock().ok())
            .and_then(|mut g| g.take());
        if let Some(mut proxy) = old {
            proxy.stop.store(true, Ordering::SeqCst);
            proxy.audio_player.set_active(false);
            if let Some(h) = proxy.stream_thread.take() {
                let _ = h.join();
            }
        }
    }

    fn proxy_client_and_lease() -> Option<(Arc<SystemClientIpcClient>, ClientReverseSnapshot)> {
        let slot = GUI_SERVICE_PROXY.get()?;
        let g = slot.lock().ok()?;
        let p = g.as_ref()?;
        let snap = p.snapshot.lock().ok()?.clone();
        Some((Arc::clone(&p.client), snap))
    }

    fn encode_tcp_msg_for_ipc(msg: &TcpMessage) -> Option<Vec<u8>> {
        let mut buf = Vec::with_capacity(16);
        msg.write_to(&mut buf).ok()?;
        Some(buf)
    }

    // ---- Public API Surface for `gui.rs` & `viewer.rs` (Wave 2B) ----

    /// Read-only reverse-control snapshot (works transparently for both direct & `--system-client` modes).
    pub fn client_reverse_snapshot() -> ClientReverseSnapshot {
        if let Some(mgr) = current_active_mgr() {
            return mgr.snapshot();
        }
        if let Some((_, snap)) = proxy_client_and_lease() {
            return snap;
        }
        ClientReverseSnapshot::default()
    }

    /// Fast check whether Laptop is currently actively reverse-controlling the Desktop.
    pub fn is_reverse_control_active() -> bool {
        client_reverse_snapshot().phase == ReverseClientPhase::Active
    }

    /// Register or clear the media sink consumed by `viewer.rs` (`ReverseClient` backend).
    pub fn set_reverse_media_sink(tx: Option<mpsc::SyncSender<ReverseMediaEvent>>) {
        let slot = REV_MEDIA_SINK.get_or_init(|| Mutex::new(None));
        if let Ok(mut g) = slot.lock() {
            *g = tx;
        }
    }

    /// Request reverse control of the connected Desktop Host (`mode: 1=InputOnly, 2=InputAndScreen`).
    pub fn request_reverse_control(mode: u8, want_audio: bool) -> Result<u32, String> {
        if let Some(mgr) = current_active_mgr() {
            return mgr.request_reverse(mode, want_audio);
        }
        if let Some((cli, _)) = proxy_client_and_lease() {
            if cli.request_reverse(mode, want_audio) {
                return Ok(0);
            }
            return Err(tr(
                "Reverse control request rejected by system service",
                "系统服务拒绝了反向控制请求（请检查台式机连接与策略）",
            )
            .into());
        }
        Err(tr("Not connected to Desktop host", "未连接到台式机主控端").into())
    }

    /// Cancel an in-flight `Pending` reverse-control request.
    pub fn cancel_reverse_request(request_id: u32) -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.cancel_pending(request_id);
        }
        if let Some((cli, _)) = proxy_client_and_lease() {
            return cli.cancel_reverse(request_id);
        }
        false
    }

    /// Voluntarily return reverse control back to the Desktop Host immediately.
    pub fn release_reverse_control() -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.release_control(REV_REASON_RELEASED_BY_CLIENT);
        }
        if let Some((cli, snap)) = proxy_client_and_lease() {
            let lease_id = snap.active.map(|a| a.lease_id).unwrap_or(0);
            return cli.release_reverse(lease_id);
        }
        false
    }

    /// Fast absolute cursor positioning (UDP fast-path with TCP fallback) for continuous moves.
    pub fn send_reverse_mouse_abs(norm_x: u16, norm_y: u16) -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.send_fast_mouse_abs(norm_x, norm_y);
        }
        if let Some((cli, _)) = proxy_client_and_lease()
            && let Some(raw) = encode_tcp_msg_for_ipc(&TcpMessage::MouseAbs { norm_x, norm_y })
        {
            return cli.forward_remote_input(&raw);
        }
        false
    }

    /// Reliable TCP-ordered absolute cursor positioning (contract #3) used right before
    /// `send_reverse_mouse_btn` clicks so coordinates NEVER reorder behind the TCP button press!
    pub fn send_reverse_mouse_abs_reliable(norm_x: u16, norm_y: u16) -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.send_reliable_input(TcpMessage::MouseAbs { norm_x, norm_y });
        }
        if let Some((cli, _)) = proxy_client_and_lease()
            && let Some(raw) = encode_tcp_msg_for_ipc(&TcpMessage::MouseAbs { norm_x, norm_y })
        {
            return cli.forward_remote_input(&raw);
        }
        false
    }

    pub fn send_reverse_mouse_move(dx: i16, dy: i16) -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.send_fast_mouse_move(dx, dy);
        }
        if let Some((cli, _)) = proxy_client_and_lease()
            && let Some(raw) = encode_tcp_msg_for_ipc(&TcpMessage::MouseMove { dx, dy })
        {
            return cli.forward_remote_input(&raw);
        }
        false
    }

    pub fn send_reverse_mouse_btn(button: MouseButton, down: bool) -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.send_reliable_input(TcpMessage::MouseButton { button, down });
        }
        if let Some((cli, _)) = proxy_client_and_lease()
            && let Some(raw) = encode_tcp_msg_for_ipc(&TcpMessage::MouseButton { button, down })
        {
            return cli.forward_remote_input(&raw);
        }
        false
    }

    pub fn send_reverse_mouse_wheel(delta: i16, horizontal: bool) -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.send_reliable_input(TcpMessage::MouseWheel { delta, horizontal });
        }
        if let Some((cli, _)) = proxy_client_and_lease()
            && let Some(raw) =
                encode_tcp_msg_for_ipc(&TcpMessage::MouseWheel { delta, horizontal })
        {
            return cli.forward_remote_input(&raw);
        }
        false
    }

    pub fn send_reverse_key(vk: u16, scan: u16, down: bool, extended: bool) -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.send_reliable_input(TcpMessage::KeyEvent {
                vk,
                scan,
                down,
                extended,
            });
        }
        if let Some((cli, _)) = proxy_client_and_lease()
            && let Some(raw) = encode_tcp_msg_for_ipc(&TcpMessage::KeyEvent {
                vk,
                scan,
                down,
                extended,
            })
        {
            return cli.forward_remote_input(&raw);
        }
        false
    }

    pub fn send_reverse_combo(vks: &[u16]) -> bool {
        if vks.is_empty() {
            return false;
        }
        let mut ok = true;
        for &vk in vks {
            ok &= send_reverse_key(vk, 0, true, false);
        }
        for &vk in vks.iter().rev() {
            ok &= send_reverse_key(vk, 0, false, false);
        }
        ok
    }

    pub fn send_reverse_release_all() -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.send_reliable_input(TcpMessage::ReleaseAll);
        }
        if let Some((cli, _)) = proxy_client_and_lease()
            && let Some(raw) = encode_tcp_msg_for_ipc(&TcpMessage::ReleaseAll)
        {
            return cli.forward_remote_input(&raw);
        }
        false
    }

    pub fn send_reverse_sas() -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.send_action(REV_ACTION_SEND_SAS);
        }
        if let Some((cli, snap)) = proxy_client_and_lease()
            && let Some(a) = snap.active
        {
            return cli.reverse_action(a.lease_id, REV_ACTION_SEND_SAS);
        }
        false
    }

    pub fn send_reverse_wake_display() -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.send_action(REV_ACTION_WAKE_DISPLAY);
        }
        if let Some((cli, snap)) = proxy_client_and_lease()
            && let Some(a) = snap.active
        {
            return cli.reverse_action(a.lease_id, REV_ACTION_WAKE_DISPLAY);
        }
        false
    }

    pub fn send_reverse_screen_ctl(
        enable: bool,
        full_refresh: bool,
        quality: u8,
        want_audio: bool,
        max_fps: u8,
        monitor_idx: u8,
    ) -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.send_screen_ctl(
                enable,
                full_refresh,
                quality,
                want_audio,
                max_fps,
                monitor_idx,
            );
        }
        if let Some((cli, snap)) = proxy_client_and_lease()
            && let Some(a) = snap.active
        {
            let mut flags = u8::from(enable);
            if full_refresh {
                flags |= 0x02;
            }
            flags |= (quality & 0x0F) << 2;
            if want_audio {
                flags |= 0x40;
            }
            return cli.reverse_screen_ctl(a.lease_id, flags, max_fps, monitor_idx);
        }
        false
    }

    pub fn send_reverse_switch_monitor(monitor_idx: u8) -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.switch_monitor(monitor_idx);
        }
        if let Some((cli, snap)) = proxy_client_and_lease()
            && let Some(a) = snap.active
        {
            let mut flags = u8::from(a.screen_streaming) | 0x02;
            if a.audio_streaming {
                flags |= 0x40;
            }
            return cli.reverse_screen_ctl(a.lease_id, flags, 60, monitor_idx);
        }
        false
    }

    pub fn send_reverse_set_quality(quality: u8) -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.set_quality(quality);
        }
        if let Some((cli, snap)) = proxy_client_and_lease()
            && let Some(a) = snap.active
        {
            let mut flags = u8::from(a.screen_streaming) | 0x02 | ((quality & 0x0F) << 2);
            if a.audio_streaming {
                flags |= 0x40;
            }
            return cli.reverse_screen_ctl(a.lease_id, flags, 60, a.monitor_index);
        }
        false
    }

    pub fn send_reverse_set_audio(want_audio: bool) -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.set_audio(want_audio);
        }
        if let Some((cli, snap)) = proxy_client_and_lease()
            && let Some(a) = snap.active
        {
            let mut flags = u8::from(a.screen_streaming);
            if want_audio {
                flags |= 0x40;
            }
            return cli.reverse_screen_ctl(a.lease_id, flags, 60, a.monitor_index);
        }
        false
    }

    pub fn send_reverse_request_keyframe() -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.request_keyframe();
        }
        if let Some((cli, snap)) = proxy_client_and_lease()
            && let Some(a) = snap.active
        {
            let mut flags = u8::from(a.screen_streaming) | 0x02;
            if a.audio_streaming {
                flags |= 0x40;
            }
            return cli.reverse_screen_ctl(a.lease_id, flags, 60, a.monitor_index);
        }
        false
    }

    pub fn send_reverse_screen_ack(seq: u32) {
        if let Some(mgr) = current_active_mgr() {
            let _ = mgr.send_screen_ack(seq);
        }
    }

    pub fn send_reverse_clipboard_text(text: String) -> bool {
        if let Some(mgr) = current_active_mgr() {
            return mgr.send_reliable_input(TcpMessage::ClipboardText(text));
        }
        if let Some((cli, _)) = proxy_client_and_lease()
            && let Some(raw) = encode_tcp_msg_for_ipc(&TcpMessage::ClipboardText(text))
        {
            return cli.forward_remote_input(&raw);
        }
        false
    }
}

use reverse_ctl::{
    ActiveReverseManagerGuard, RevCtrlCmd, RevInputCmd, ReverseClientManager,
    is_running_as_system_client, spawn_reverse_tx_pump, spawn_reverse_watchdog_thread,
    start_system_client_ipc_bridge,
};

#[allow(unused_imports)]
pub use reverse_ctl::{
    ClientReverseSnapshot, ReverseActiveSnapshot, ReverseClientPhase, ReverseCursorLoc,
    ReverseLastEventSnapshot, ReverseMediaEvent, ReversePendingSnapshot, attach_service_ipc_proxy,
    cancel_reverse_request, client_reverse_snapshot, detach_service_ipc_proxy,
    is_reverse_control_active, release_reverse_control, request_reverse_control,
    send_reverse_clipboard_text, send_reverse_combo, send_reverse_key, send_reverse_mouse_abs,
    send_reverse_mouse_abs_reliable, send_reverse_mouse_btn, send_reverse_mouse_move,
    send_reverse_mouse_wheel, send_reverse_release_all, send_reverse_request_keyframe,
    send_reverse_sas, send_reverse_screen_ack, send_reverse_screen_ctl, send_reverse_set_audio,
    send_reverse_set_quality, send_reverse_switch_monitor, send_reverse_wake_display,
    set_reverse_media_sink,
};

/// Decide whether a Host-forwarded key event should trigger the Laptop's built-in RustKVM
/// screenshot overlay instead of being injected via `SendInput`.
/// Yields to Laptop WeChat (`laptop_has_wechat == true`) so WeChat captures `Ctrl+Alt+A` first.
fn should_client_trigger_builtin_snip(
    down: bool,
    vk: u16,
    ctrl_down: bool,
    alt_down: bool,
    shift_or_win: bool,
    laptop_has_wechat: bool,
) -> bool {
    down && vk == b'A' as u16 && ctrl_down && alt_down && !shift_or_win && !laptop_has_wechat
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{REV_REASON_REJECTED, REV_REASON_REVOKED_BY_HOST};
    use super::reverse_ctl::{
        DecodedRemoteInput, RevHotkeyOutcome, ReverseHookGuard, alloc_rev_udp_seq,
        decode_whitelisted_remote_input, eval_reverse_edge_reenter, eval_reverse_hook_key,
        handle_system_client_ipc_command, should_drop_park_spike,
    };

    #[test]
    fn test_parse_server_endpoint_matrix() {
        let ep = parse_server_endpoint("demo.duckdns.org:24812", 24810).expect("wan host:port");
        assert_eq!(ep.host, "demo.duckdns.org");
        assert_eq!(ep.port, 24812);
        assert!(ep.use_wan_mux);
        assert!(!ep.force_wan_only);

        let ep = parse_server_endpoint("wan://demo.duckdns.org", 24810).expect("wan:// default port");
        assert_eq!(ep.host, "demo.duckdns.org");
        assert_eq!(ep.port, 24812);
        assert!(ep.use_wan_mux);
        assert!(ep.force_wan_only);

        let ep = parse_server_endpoint("wan://demo.duckdns.org:24812", 24810).expect("wan:// explicit port");
        assert_eq!(ep.host, "demo.duckdns.org");
        assert_eq!(ep.port, 24812);
        assert!(ep.use_wan_mux);
        assert!(ep.force_wan_only);

        let ep = parse_server_endpoint("lan://192.168.1.100", 24810).expect("lan:// ipv4");
        assert_eq!(ep.host, "192.168.1.100");
        assert_eq!(ep.port, 24810);
        assert!(!ep.use_wan_mux);
        assert!(!ep.force_wan_only);

        let ep = parse_server_endpoint("192.168.1.100", 24810).expect("bare ipv4");
        assert_eq!(ep.host, "192.168.1.100");
        assert_eq!(ep.port, 24810);
        assert!(!ep.use_wan_mux);
        assert!(!ep.force_wan_only);

        let ep = parse_server_endpoint("[::1]:24812", 24810).expect("ipv6 with port");
        assert_eq!(ep.host, "::1");
        assert_eq!(ep.port, 24812);
        assert!(ep.use_wan_mux);
        assert!(!ep.force_wan_only);

        let ep = parse_server_endpoint("192.168.1.100:24820", 24810).expect("custom lan port");
        assert_eq!(ep.host, "192.168.1.100");
        assert_eq!(ep.port, 24820);
        assert!(!ep.use_wan_mux);
        assert!(!ep.force_wan_only);

        let ep = parse_server_endpoint("demo.duckdns.org", 24812).expect("bare host with default 24812");
        assert_eq!(ep.host, "demo.duckdns.org");
        assert_eq!(ep.port, 24812);
        assert!(ep.use_wan_mux);
        assert!(!ep.force_wan_only);

        assert!(
            parse_server_endpoint("999.999.999.999", 24810).is_err(),
            "invalid ipv4 must fail"
        );
    }

    #[test]
    fn test_reverse_udp_seq_monotonic_and_saturation_stop() {
        let ctr = AtomicU32::new(1);
        assert_eq!(alloc_rev_udp_seq(&ctr), Some(1));
        assert_eq!(alloc_rev_udp_seq(&ctr), Some(2));
        assert_eq!(alloc_rev_udp_seq(&ctr), Some(3));

        // Zero-initialized counter MUST still be strictly monotonic (never emit 1 twice!)
        let zero_ctr = AtomicU32::new(0);
        assert_eq!(alloc_rev_udp_seq(&zero_ctr), Some(1));
        assert_eq!(alloc_rev_udp_seq(&zero_ctr), Some(2));
        assert_eq!(alloc_rev_udp_seq(&zero_ctr), Some(3));

        // Near hard saturation ceiling: stops BEFORE wrapping an AES-256-GCM nonce!
        let sat = AtomicU32::new(UDP_SEQ_SATURATION_LIMIT - 2);
        assert_eq!(alloc_rev_udp_seq(&sat), Some(UDP_SEQ_SATURATION_LIMIT - 2));
        assert_eq!(alloc_rev_udp_seq(&sat), Some(UDP_SEQ_SATURATION_LIMIT - 1));
        assert_eq!(alloc_rev_udp_seq(&sat), None);
        assert_eq!(alloc_rev_udp_seq(&sat), None);
    }

    #[test]
    fn test_reverse_input_only_on_host_on_client_roundtrip_and_park_spike() {
        let rev_active = Arc::new(AtomicBool::new(false));
        let active_lease = Arc::new(AtomicU64::new(0));
        let rev_seq = Arc::new(AtomicU32::new(10));
        let (tx_ctrl, rx_ctrl) = mpsc::channel::<RevCtrlCmd>();
        let (tx_in, _rx_in) = mpsc::sync_channel::<RevInputCmd>(32);
        let mgr = ReverseClientManager::new(
            777,
            "laptop-test-01".into(),
            false,
            4,
            Arc::clone(&rev_active),
            Arc::clone(&active_lease),
            Arc::clone(&rev_seq),
            tx_ctrl,
            tx_in,
            None,
            EventSink::cli(),
        );
        mgr.set_enable_real_hooks_for_test(false);

        // Before HostCaps: reverse request MUST be rejected (legacy host compatibility!)
        assert!(mgr.request_reverse(1, false).is_err());

        // Receive HostCaps dynamically -> unlocks reverse control
        mgr.on_host_caps(
            HOST_CAP_REVERSE_ENABLED | HOST_CAP_REVERSE_SCREEN,
            1,
            2,
            "host-desktop-99".into(),
            "Desktop-4090".into(),
        );
        let req_id = mgr.request_reverse(1, false).expect("request InputOnly");
        assert_eq!(mgr.snapshot().phase, ReverseClientPhase::Pending);
        match rx_ctrl.try_recv().expect("ReverseReq emitted") {
            RevCtrlCmd::AlwaysTcp(TcpMessage::ReverseReq {
                request_id,
                mode,
                want_audio,
                ..
            }) => {
                assert_eq!(request_id, req_id);
                assert_eq!(mode, 1);
                assert!(!want_audio);
            }
            _ => panic!("expected TcpMessage::ReverseReq"),
        }

        // Approve InputOnly lease -> sets rev_active=true & emits ReverseActiveAck fence with floor=9
        let lease_id = 0x0011_2233_4455_6677u64;
        assert!(mgr.on_reverse_decision(
            req_id,
            REV_STATUS_APPROVED,
            REV_REASON_OK,
            1,
            1,
            lease_id,
            0,
            ScreenEdge::Right,
        ));
        assert!(rev_active.load(Ordering::Acquire));
        assert_eq!(active_lease.load(Ordering::Acquire), lease_id);
        let snap = mgr.snapshot();
        assert_eq!(snap.phase, ReverseClientPhase::Active);
        assert_eq!(snap.active.as_ref().unwrap().cursor_loc, ReverseCursorLoc::OnHost);
        match rx_ctrl.try_recv().expect("ReverseActiveAck emitted") {
            RevCtrlCmd::LeaseTcp {
                lease_id: cmd_lid,
                msg:
                    TcpMessage::ReverseActiveAck {
                        lease_id: lid,
                        rev_mouse_seq_floor,
                    },
            } => {
                assert_eq!(cmd_lid, lease_id);
                assert_eq!(lid, lease_id);
                assert_eq!(rev_mouse_seq_floor, 9);
            }
            _ => panic!("expected TcpMessage::ReverseActiveAck"),
        }

        // Host pushes back across return_edge -> Leave switches to OnClient while keeping lease Active!
        mgr.on_host_leave(0.35);
        assert!(rev_active.load(Ordering::Acquire));
        let snap2 = mgr.snapshot();
        assert_eq!(snap2.phase, ReverseClientPhase::Active);
        assert_eq!(
            snap2.active.as_ref().unwrap().cursor_loc,
            ReverseCursorLoc::OnClient
        );

        // Laptop pushes client_entry_edge (Right.opposite() == Left) -> emits Enter & returns to OnHost
        let push = AtomicI32::new(0);
        let bounds = win32::VirtualScreen {
            left: 0,
            top: 0,
            width: 1920,
            height: 1080,
        };
        assert_eq!(
            eval_reverse_edge_reenter(500, 540, 500, 540, bounds, ScreenEdge::Left, 4, &push),
            None
        );
        // Sliding strictly parallel along left edge (raw_x == cur_x == 0, raw_y changes) must NOT trigger!
        for y in 100..120 {
            assert_eq!(
                eval_reverse_edge_reenter(0, y, 0, y + 1, bounds, ScreenEdge::Left, 4, &push),
                None,
                "parallel movement along screen edge must not accumulate push barrier"
            );
        }
        let ratio = eval_reverse_edge_reenter(0, 540, -3, 540, bounds, ScreenEdge::Left, 4, &push)
            .expect("overshoot on left edge must re-enter");
        assert!((ratio - 0.5).abs() < 0.02);
        assert!(mgr.enter_host_from_client(ratio));
        assert_eq!(
            mgr.snapshot().active.as_ref().unwrap().cursor_loc,
            ReverseCursorLoc::OnHost
        );
        match rx_ctrl.try_recv().expect("Enter emitted") {
            RevCtrlCmd::LeaseTcp {
                msg: TcpMessage::Enter { entry_edge, .. },
                ..
            } => {
                assert_eq!(entry_edge, ScreenEdge::Right);
            }
            _ => panic!("expected TcpMessage::Enter"),
        }

        // ScrollLock while OnHost -> emits ReleaseAll and moves to OnClient keeping lease
        assert!(mgr.leave_host_to_client());
        assert_eq!(
            mgr.snapshot().active.as_ref().unwrap().cursor_loc,
            ReverseCursorLoc::OnClient
        );
        assert!(matches!(
            rx_ctrl.try_recv().unwrap(),
            RevCtrlCmd::LeaseTcp {
                msg: TcpMessage::ReleaseAll,
                ..
            }
        ));

        // Release lease -> clears rev_active/active_lease and sends ReleaseAll + ReverseRevoke
        assert!(mgr.release_control(REV_REASON_RELEASED_BY_CLIENT));
        assert!(!rev_active.load(Ordering::Acquire));
        assert_eq!(active_lease.load(Ordering::Acquire), 0);
        assert_eq!(mgr.snapshot().phase, ReverseClientPhase::Idle);

        // Verify park-spike suppression matches server.rs bounds
        assert!(should_drop_park_spike(false, 0, 960, 540, 960, 540, 5, 5));
        assert!(should_drop_park_spike(true, 10, 0, 540, 960, 540, -960, 0));
        assert!(should_drop_park_spike(true, 20, 960, 540, 960, 540, 250, 0));
        assert!(!should_drop_park_spike(true, 20, 960, 540, 960, 540, 12, -8));
        assert!(!should_drop_park_spike(true, 100, 960, 540, 960, 540, 300, 0));
    }

    #[test]
    fn test_reverse_active_blocks_forward_injection_and_hotkeys_ignore_injected() {
        // 1. Key hook evaluator must pass through injected / RKVM-tagged keys (loop prevention!),
        //    track Left/Right Ctrl & Alt independently, and suppress ScrollLock auto-repeat!
        let mods = AtomicU8::new(0);
        let scroll_held = AtomicBool::new(false);
        assert_eq!(
            eval_reverse_hook_key(
                win32::VK_SCROLL,
                win32::LLKHF_INJECTED,
                0,
                true,
                false,
                true,
                &mods,
                &scroll_held
            ),
            RevHotkeyOutcome::PassThrough
        );
        assert_eq!(
            eval_reverse_hook_key(
                win32::VK_Q,
                0,
                win32::RUST_KVM_EXTRA_INFO,
                true,
                false,
                true,
                &mods,
                &scroll_held
            ),
            RevHotkeyOutcome::PassThrough
        );
        // Physical ScrollLock toggles OnHost <-> OnClient once; held auto-repeat is suppressed
        assert_eq!(
            eval_reverse_hook_key(win32::VK_SCROLL, 0, 0, true, false, true, &mods, &scroll_held),
            RevHotkeyOutcome::ToggleOnHost
        );
        assert_eq!(
            eval_reverse_hook_key(win32::VK_SCROLL, 0, 0, true, false, true, &mods, &scroll_held),
            RevHotkeyOutcome::SuppressRepeat
        );
        assert_eq!(
            eval_reverse_hook_key(win32::VK_SCROLL, 0, 0, false, true, true, &mods, &scroll_held),
            RevHotkeyOutcome::PassThrough
        );
        // Physical LCtrl + RCtrl -> releasing LCtrl keeps RCtrl active!
        assert_eq!(
            eval_reverse_hook_key(win32::VK_LCONTROL, 0, 0, true, false, false, &mods, &scroll_held),
            RevHotkeyOutcome::PassThrough
        );
        assert_eq!(
            eval_reverse_hook_key(win32::VK_RCONTROL, 0, 0, true, false, false, &mods, &scroll_held),
            RevHotkeyOutcome::PassThrough
        );
        assert_eq!(
            eval_reverse_hook_key(win32::VK_LCONTROL, 0, 0, false, true, false, &mods, &scroll_held),
            RevHotkeyOutcome::PassThrough
        );
        assert_eq!(
            eval_reverse_hook_key(win32::VK_LMENU, 0, 0, true, false, false, &mods, &scroll_held),
            RevHotkeyOutcome::PassThrough
        );
        assert_eq!(
            eval_reverse_hook_key(win32::VK_Q, 0, 0, true, false, false, &mods, &scroll_held),
            RevHotkeyOutcome::ReleaseLease
        );

        // 2. Anti-LPE remote input whitelist: rejects non-input messages & trailing junk bytes
        let mut bad_buf = Vec::new();
        TcpMessage::TrustGrant {
            grant: true,
            scope: 2,
            host_id: "h1".into(),
            trust_token: Some([7u8; 32]),
        }
        .write_to(&mut bad_buf)
        .unwrap();
        assert!(decode_whitelisted_remote_input(&bad_buf).is_none());

        let mut good_buf = Vec::new();
        TcpMessage::MouseAbs {
            norm_x: 1234,
            norm_y: 5678,
        }
        .write_to(&mut good_buf)
        .unwrap();
        assert!(matches!(
            decode_whitelisted_remote_input(&good_buf),
            Some(DecodedRemoteInput::Reliable(TcpMessage::MouseAbs {
                norm_x: 1234,
                norm_y: 5678
            }))
        ));
        // Trailing unconsumed bytes MUST be rejected
        let mut junk = good_buf.clone();
        junk.push(0xFF);
        assert!(decode_whitelisted_remote_input(&junk).is_none());
    }

    #[test]
    fn test_reverse_hook_guard_raii_cleanup_no_system_cursor_hider() {
        let (tx_ctrl, _rx_ctrl) = mpsc::channel::<RevCtrlCmd>();
        let (tx_in, _rx_in) = mpsc::sync_channel::<RevInputCmd>(16);
        let (tx_ctl, _rx_ctl) = mpsc::sync_channel::<reverse_ctl::RevHookControlAction>(16);
        // Start transparent park window guard in OnClient mode (does not warp test cursor),
        // then drop and verify RAII cleanly tears down hooks & hider window without touching SystemCursorHider.
        let guard = ReverseHookGuard::start(1, ScreenEdge::Right, 4, false, tx_ctrl, tx_in, tx_ctl)
            .expect("ReverseHookGuard::start");
        guard.post_unpark(None);
        drop(guard);
    }

    #[test]
    fn test_reverse_snapshot_ipc_json_roundtrip_and_24814_bridge() {
        // 1. Full 64-bit lease_id survives IPC JSON without 53-bit truncation
        let snap = ClientReverseSnapshot {
            phase: ReverseClientPhase::Active,
            pending: None,
            active: Some(ReverseActiveSnapshot {
                lease_id: 0xFEDC_BA98_7654_3210,
                mode: 2,
                granted_kind: 3,
                remaining_sec: 845,
                cursor_loc: ReverseCursorLoc::OnHost,
                return_edge: ScreenEdge::Left,
                secure_desk: true,
                uipi_warn: false,
                svc_ok: true,
                screen_streaming: true,
                audio_streaming: true,
                monitor_index: 1,
                monitor_count: 2,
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
            }),
            last_event: Some(ReverseLastEventSnapshot {
                reason: REV_REASON_OK,
                host_name: "Previous-Host".into(),
                cooldown_sec: 0,
            }),
            host_connected: true,
            host_id: "host12345678".into(),
            host_name: "Desktop \"4090\"".into(),
            host_reverse_capable: true,
            host_reverse_enabled: true,
            host_screen_supported: true,
            host_reverse_policy: 2,
            host_wan_allowed: true,
            host_svc_ready: true,
            host_trusted_self: true,
            host_trusted_scope: 2,
            host_monitor_count: 2,
            self_is_wan: false,
            via_system_service: true,
        };
        let json = snap.to_ipc_json();
        assert!(json.contains("\"lease_id\":\"fedcba9876543210\""));
        let decoded =
            ClientReverseSnapshot::from_ipc_json(&json, true).expect("parse snapshot json");
        assert_eq!(decoded, snap);

        // 2. End-to-end 24814 IPC bridge roundtrip via SystemClientIpc + ActiveReverseManagerGuard
        let rev_active = Arc::new(AtomicBool::new(false));
        let active_lease = Arc::new(AtomicU64::new(0));
        let rev_seq = Arc::new(AtomicU32::new(1));
        let (tx_ctrl, rx_ctrl) = mpsc::channel::<RevCtrlCmd>();
        let (tx_in, _rx_in) = mpsc::sync_channel::<RevInputCmd>(32);
        let mgr = Arc::new(ReverseClientManager::new(
            42,
            "lap-ipc-01".into(),
            false,
            4,
            Arc::clone(&rev_active),
            Arc::clone(&active_lease),
            Arc::clone(&rev_seq),
            tx_ctrl,
            tx_in,
            None,
            EventSink::cli(),
        ));
        mgr.set_enable_real_hooks_for_test(false);
        mgr.on_host_caps(
            HOST_CAP_REVERSE_ENABLED | HOST_CAP_REVERSE_SCREEN,
            1,
            2,
            "host-ipc".into(),
            "Desktop-IPC".into(),
        );
        let _reg = ActiveReverseManagerGuard::install(Arc::clone(&mgr));

        let secret = "bridge-ipc-secret-2026".to_string();
        let sec_c = secret.clone();
        let mut ipc = SystemClientIpc::start(
            0,
            move || sec_c.clone(),
            handle_system_client_ipc_command,
        )
        .expect("start 24814 test ipc");
        let port = ipc.local_port();
        ipc.set_state_json(mgr.snapshot().to_ipc_json());

        let cli = SystemClientIpcClient::new(port, secret);
        assert!(cli.request_reverse(2, true));
        assert!(matches!(
            rx_ctrl.try_recv().unwrap(),
            RevCtrlCmd::AlwaysTcp(TcpMessage::ReverseReq { mode: 2, want_audio: true, .. })
        ));
        assert!(!cli.forward_remote_input(&[3, 1, 0, 1, 0]));

        // Approve & unlock remote input forwarding
        let req_id = mgr.snapshot().pending.unwrap().request_id;
        assert!(mgr.on_reverse_decision(
            req_id,
            REV_STATUS_APPROVED,
            REV_REASON_OK,
            2,
            1,
            0xABCD_EF01,
            0,
            ScreenEdge::Right,
        ));
        ipc.set_reverse_active(true);

        // Zero lease_id MUST be rejected by 24814 release/action/screen_ctl (anti-wildcard)
        assert!(!cli.release_reverse(0));
        assert!(!cli.reverse_action(0, REV_ACTION_SEND_SAS));
        assert!(!cli.reverse_screen_ctl(0, 0x01, 60, 0));
        assert!(cli.reverse_action(0xABCD_EF01, REV_ACTION_SEND_SAS));

        let mut abs_wire = Vec::new();
        TcpMessage::MouseAbs {
            norm_x: 32000,
            norm_y: 16000,
        }
        .write_to(&mut abs_wire)
        .unwrap();
        assert!(cli.forward_remote_input(&abs_wire));

        // Drain ReverseActiveAck + ReverseScreenCtl + ReverseAction + Reliable MouseAbs
        let mut saw_abs = false;
        while let Ok(item) = rx_ctrl.try_recv() {
            if let RevCtrlCmd::LeaseTcp {
                lease_id: 0xABCD_EF01,
                msg:
                    TcpMessage::MouseAbs {
                        norm_x: 32000,
                        norm_y: 16000,
                    },
            } = item
            {
                saw_abs = true;
            }
        }
        assert!(saw_abs, "expected ForwardRemoteInput MouseAbs to reach reliable TX queue with lease_id");
        ipc.shutdown();
    }

    #[test]
    fn test_reverse_trust_proof_dpapi_roundtrip() {
        let mut tok = [0u8; TRUST_TOKEN_LEN];
        assert!(win32::fill_csprng_bytes(&mut tok));
        let expected = protocol::compute_reverse_trust_proof(&tok, 999, 7, 2, "lap-dpapi-1");
        let cipher = win32::protect_local_secret(&tok).expect("dpapi protect");
        let hex = reverse_ctl::bytes_to_hex(&cipher);
        let mut settings = config::AppSettings::default();
        settings.set_host_trust_token_dpapi("host-dpapi-test", &hex);
        let fetched_hex = settings
            .get_host_trust_token_dpapi("host-dpapi-test")
            .expect("host token stored");
        let raw_cipher = reverse_ctl::hex_to_bytes(&fetched_hex).expect("valid hex");
        let plain = win32::unprotect_local_secret(&raw_cipher).expect("dpapi unprotect");
        let computed = protocol::compute_reverse_trust_proof(&plain, 999, 7, 2, "lap-dpapi-1");
        assert_eq!(computed, expected);
        // Different session_id must produce a completely different proof (anti-replay)
        assert_ne!(
            protocol::compute_reverse_trust_proof(&plain, 1000, 7, 2, "lap-dpapi-1"),
            expected
        );
    }

    #[test]
    fn test_reverse_decision_rejects_late_approval_stale_reject_and_zero_lease() {
        let rev_active = Arc::new(AtomicBool::new(false));
        let active_lease = Arc::new(AtomicU64::new(0));
        let rev_seq = Arc::new(AtomicU32::new(1));
        let (tx_ctrl, rx_ctrl) = mpsc::channel::<RevCtrlCmd>();
        let (tx_in, _rx_in) = mpsc::sync_channel::<RevInputCmd>(16);
        let mgr = ReverseClientManager::new(
            101,
            "lap-p0-test".into(),
            false,
            4,
            Arc::clone(&rev_active),
            Arc::clone(&active_lease),
            Arc::clone(&rev_seq),
            tx_ctrl,
            tx_in,
            None,
            EventSink::cli(),
        );
        mgr.set_enable_real_hooks_for_test(false);
        mgr.on_host_caps(
            HOST_CAP_REVERSE_ENABLED | HOST_CAP_REVERSE_SCREEN,
            1,
            1,
            "host-p0".into(),
            "Host-P0".into(),
        );

        // 1. Request #1 then cancel -> late Approved for #1 MUST be rejected and send ReverseRevoke!
        let req1 = mgr.request_reverse(1, false).expect("req1");
        let _ = rx_ctrl.try_recv(); // ReverseReq
        assert!(!mgr.cancel_pending(0), "zero request_id cancel must be rejected");
        assert!(mgr.cancel_pending(req1));
        let _ = rx_ctrl.try_recv(); // ReverseRevoke(req1)

        let mut cleanup_called = false;
        assert!(!mgr.on_reverse_decision_with_cleanup(
            req1,
            REV_STATUS_APPROVED,
            REV_REASON_OK,
            1,
            1,
            0xDEAD_BEEF,
            0,
            ScreenEdge::Right,
            || cleanup_called = true,
        ));
        assert!(!cleanup_called, "rejected late Approved must NOT tear down forward state");
        assert!(!rev_active.load(Ordering::Acquire));
        assert_eq!(mgr.snapshot().phase, ReverseClientPhase::Idle);
        assert!(matches!(
            rx_ctrl.try_recv(),
            Ok(RevCtrlCmd::AlwaysTcp(TcpMessage::ReverseRevoke {
                lease_id: 0xDEAD_BEEF,
                ..
            }))
        ));

        // 2. Late Pending MUST NOT resurrect a cancelled request
        assert!(!mgr.on_reverse_decision(
            req1,
            REV_STATUS_PENDING,
            REV_REASON_OK,
            1,
            0,
            0,
            30,
            ScreenEdge::Right,
        ));
        assert_eq!(mgr.snapshot().phase, ReverseClientPhase::Idle);

        // 3. New Request #2: stale Rejected for #1 MUST NOT clear Pending #2; zero lease MUST be rejected!
        let req2 = mgr.request_reverse(2, false).expect("req2");
        let _ = rx_ctrl.try_recv();
        assert!(!mgr.on_reverse_decision(
            req1,
            REV_STATUS_REJECTED,
            REV_REASON_REJECTED,
            0,
            0,
            0,
            0,
            ScreenEdge::Right,
        ));
        assert_eq!(mgr.snapshot().phase, ReverseClientPhase::Pending);
        assert_eq!(mgr.snapshot().pending.unwrap().request_id, req2);

        assert!(!mgr.on_reverse_decision(
            req2,
            REV_STATUS_APPROVED,
            REV_REASON_OK,
            2,
            1,
            0, // zero lease_id invalid!
            0,
            ScreenEdge::Right,
        ));
        assert_eq!(mgr.snapshot().phase, ReverseClientPhase::Pending);

        // 4. Valid approval for req2 activates cleanly; duplicate same lease_id is idempotent
        assert!(mgr.on_reverse_decision(
            req2,
            REV_STATUS_APPROVED,
            REV_REASON_OK,
            2,
            1,
            0x5566_7788,
            0,
            ScreenEdge::Right,
        ));
        assert!(rev_active.load(Ordering::Acquire));
        assert_eq!(active_lease.load(Ordering::Acquire), 0x5566_7788);
        assert!(!mgr.on_reverse_decision(
            req2,
            REV_STATUS_APPROVED,
            REV_REASON_OK,
            2,
            1,
            0x5566_7788,
            0,
            ScreenEdge::Right,
        ));
        assert_eq!(active_lease.load(Ordering::Acquire), 0x5566_7788);
    }

    #[test]
    fn test_reverse_revoke_no_wildcard_timed_expiry_and_host_mismatch_trust_grant() {
        let rev_active = Arc::new(AtomicBool::new(false));
        let active_lease = Arc::new(AtomicU64::new(0));
        let rev_seq = Arc::new(AtomicU32::new(1));
        let (tx_ctrl, rx_ctrl) = mpsc::channel::<RevCtrlCmd>();
        let (tx_in, _rx_in) = mpsc::sync_channel::<RevInputCmd>(16);
        let mgr = ReverseClientManager::new(
            202,
            "lap-p1-test".into(),
            false,
            4,
            Arc::clone(&rev_active),
            Arc::clone(&active_lease),
            Arc::clone(&rev_seq),
            tx_ctrl,
            tx_in,
            None,
            EventSink::cli(),
        );
        mgr.set_enable_real_hooks_for_test(false);
        mgr.on_host_caps(
            HOST_CAP_REVERSE_ENABLED | HOST_CAP_REVERSE_SCREEN,
            1,
            1,
            "host-real-A".into(),
            "Host-A".into(),
        );

        // Mismatched host_id TrustGrant MUST be ignored without mutating host_trusted_self
        mgr.on_trust_grant(true, 2, "host-spoof-B".into(), Some([0x33u8; TRUST_TOKEN_LEN]));
        assert!(!mgr.snapshot().host_trusted_self);

        // Activate a timed lease with ttl_sec = 0 (immediately expired)
        let req = mgr.request_reverse(2, false).expect("req");
        let _ = rx_ctrl.try_recv();
        let lease_id = 0x9988_7766u64;
        assert!(mgr.on_reverse_decision(
            req,
            REV_STATUS_APPROVED,
            REV_REASON_OK,
            2,
            REV_GRANT_TIMED,
            lease_id,
            0,
            ScreenEdge::Right,
        ));

        // Wildcard revoke (lease_id = 0) or mismatched lease MUST NOT drop active lease!
        mgr.on_reverse_revoke(0, 0, REV_REASON_REVOKED_BY_HOST);
        mgr.on_reverse_revoke(lease_id ^ 1, 0, REV_REASON_REVOKED_BY_HOST);
        assert_eq!(mgr.snapshot().phase, ReverseClientPhase::Active);
        assert!(rev_active.load(Ordering::Acquire));

        // Watchdog enforces local monotonic timed-lease expiry even if host never sent revoke!
        mgr.poll_watchdog_tick();
        assert_eq!(mgr.snapshot().phase, ReverseClientPhase::Idle);
        assert!(!rev_active.load(Ordering::Acquire));
        assert_eq!(active_lease.load(Ordering::Acquire), 0);
        assert_eq!(
            mgr.snapshot().last_event.map(|e| e.reason),
            Some(REV_REASON_EXPIRED)
        );
    }

    #[test]
    fn test_client_ctrl_alt_a_yields_to_wechat_first() {
        // Laptop has NO WeChat -> Ctrl+Alt+A triggers built-in RustKVM snip
        assert!(should_client_trigger_builtin_snip(
            true,
            b'A' as u16,
            true,
            true,
            false,
            false,
        ));
        // Laptop HAS WeChat -> MUST yield (return false so SendInput delivers Ctrl+Alt+A to WeChat)
        assert!(!should_client_trigger_builtin_snip(
            true,
            b'A' as u16,
            true,
            true,
            false,
            true,
        ));
        // Key-up, extra Shift/Win, missing modifier, or other VK never triggers built-in snip
        assert!(!should_client_trigger_builtin_snip(
            false,
            b'A' as u16,
            true,
            true,
            false,
            false,
        ));
        assert!(!should_client_trigger_builtin_snip(
            true,
            b'A' as u16,
            true,
            true,
            true,
            false,
        ));
        assert!(!should_client_trigger_builtin_snip(
            true,
            b'A' as u16,
            true,
            false,
            false,
            false,
        ));
        assert!(!should_client_trigger_builtin_snip(
            true,
            b'B' as u16,
            true,
            true,
            false,
            false,
        ));
    }
}
