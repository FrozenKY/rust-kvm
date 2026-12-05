//! Zero-dependency Mobile WAN Remote Control Portal (HTTPS + RFC 6455 WSS).
//!
//! Runs directly inside `rust-kvm.exe` on a single configurable TLS port (default `24812`):
//! - Serves an installable full-screen Mobile PWA (`mobile_ui.html`, `/manifest.json`, `/icon.svg`, `/ca.cer`).
//! - Authenticates via zero-plaintext HMAC-SHA256 challenge-response protected by `AuthRateLimiter`.
//! - Streams pure-GPU Hardware H.264 (NVENC / QSV / AMF) at WAN-tuned CBR bitrates (3 / 6 / 10 Mbps)
//!   and 24 kHz Mono WASAPI audio over TLS 1.2/1.3 WebSockets.
//! - Supports instant 1-tap switching between Home Desktop (with multi-monitor switching) and
//!   LAN-connected Laptop (zero re-encoding bridge + Wake-on-LAN / S0ix wake + Privacy Blank).

#![cfg(windows)]

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::auth;
use crate::config::{AppSettings, VoiceAsrMode};
use crate::desktop_hub::{
    self, AudioFormat, AudioSubscription, CaptureBackendState, SubscriptionConfig,
    VideoPayloadKind, VideoSubscription,
};
use crate::events::EventSink;
use crate::hw_enc::enumerate_dxgi_outputs;
use crate::i18n::is_zh;
use crate::protocol::{
    MouseButton, POWER_STATE_AWAKE, POWER_STATE_DISPLAY_OFF, POWER_STATE_SLEEPING,
    REV_REASON_REVOKED_BY_MOBILE, SCREEN_QUALITY_WAN_720P, SCREEN_QUALITY_WAN_1080P,
    SCREEN_QUALITY_WAN_1440P,
};
use crate::server::{self, AuthRateLimiter, MobileLaptopTap, MobileVideoFrame};
use crate::service;
use crate::tls::{self, TlsAcceptor, TlsReader, TlsWriter};
use crate::viewer;
use crate::win32::{self, VirtualScreen};

const MOBILE_HTML: &str = include_str!("mobile_ui.html");
const WEBSOCKET_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_INCOMING_BYTES: usize = 256 * 1024;
const MAX_WS_PHONE_VIDEO_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONCURRENT_PORTAL_CONNS: usize = 64;

struct PortalConnGuard(Arc<AtomicUsize>);

impl Drop for PortalConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_portal_slot(counter: &Arc<AtomicUsize>) -> Option<PortalConnGuard> {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= MAX_CONCURRENT_PORTAL_CONNS {
            return None;
        }
        match counter.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(PortalConnGuard(Arc::clone(counter))),
            Err(next) => cur = next,
        }
    }
}

fn normalize_display_host(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .or_else(|| s.strip_prefix("wss://"))
        .or_else(|| s.strip_prefix("ws://"))
    {
        s = rest;
    }
    if let Some((before_slash, _)) = s.split_once('/') {
        s = before_slash;
    }
    s = s.trim();
    if s.is_empty() {
        return None;
    }
    let host = if let Some(rest) = s.strip_prefix('[') {
        if let Some((v6, _)) = rest.split_once(']') {
            format!("[{}]", v6.trim())
        } else {
            return None;
        }
    } else if s.matches(':').count() == 1 {
        let (h, _) = s.split_once(':').unwrap();
        h.trim().to_string()
    } else if s.contains(':') {
        format!("[{s}]")
    } else {
        s.to_string()
    };
    if host.is_empty() { None } else { Some(host) }
}

fn compute_mobile_server_mac(secret: &str, server_nonce: &str, client_nonce: &str) -> String {
    let mac = auth::hmac_sha256(
        secret.as_bytes(),
        format!("RKVM-MOBILE-SERVER-v1:{server_nonce}:{client_nonce}").as_bytes(),
    );
    hex_encode(&mac)
}

fn format_ok_frame(
    target: TargetKind,
    monitor: u32,
    snap: &MobileDeviceSnapshot,
    server_mac: Option<&str>,
) -> String {
    let mut frame = format_state_frame("ok", target, monitor, snap);
    if let Some(smac) = server_mac
        && frame.ends_with('}')
    {
        frame.pop();
        frame.push_str(",\"server_mac\":\"");
        frame.push_str(smac);
        frame.push_str("\"}");
    }
    frame
}
const WS_BIN_VIDEO: u8 = 0x01;
const WS_BIN_AUDIO: u8 = 0x02;
const WS_BIN_PONG: u8 = 0x03;
const WS_BIN_CURSOR: u8 = 0x04;

const IN_MOUSE_REL: u8 = 0x10;
const IN_MOUSE_ABS: u8 = 0x11;
const IN_MOUSE_BTN: u8 = 0x12;
const IN_MOUSE_WHEEL: u8 = 0x13;
const IN_KEY: u8 = 0x14;
const IN_PING: u8 = 0x15;
const IN_VOICE_PCM: u8 = 0x16;
const MAX_VOICE_PCM_BYTES: usize = 16000 * 2 * 60; // 60s max @ 16kHz 16-bit mono

const MANIFEST_JSON: &str = r##"{"name":"RustKVM Remote Control","short_name":"RustKVM","start_url":"/","display":"standalone","orientation":"any","background_color":"#090d16","theme_color":"#0b0f19","icons":[{"src":"/icon.svg","sizes":"any","type":"image/svg+xml"}]}"##;

const ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 192 192"><defs><linearGradient id="g" x1="0" y1="0" x2="192" y2="192"><stop stop-color="#2563eb"/><stop offset="1" stop-color="#0f172a"/></linearGradient></defs><rect width="192" height="192" rx="44" fill="url(#g)"/><rect x="34" y="46" width="78" height="58" rx="10" fill="none" stroke="#fff" stroke-width="10"/><rect x="78" y="86" width="80" height="58" rx="10" fill="#1e3a8a" stroke="#93c5fd" stroke-width="10"/><path d="M64 146h52" stroke="#fff" stroke-width="10" stroke-linecap="round"/></svg>"##;

#[derive(Debug, Clone)]
pub struct MobileConfig {
    pub port: u16,
    pub secret: String,
    pub wan_host: String,
    pub ddns_token: String,
    pub cert_password: String,
    pub allow_laptop_bridge: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum TargetKind {
    Desktop = 0,
    Laptop = 1,
}

impl TargetKind {
    fn from_u8(v: u8) -> Self {
        if v == 1 {
            Self::Laptop
        } else {
            Self::Desktop
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Laptop => "laptop",
        }
    }
}

/// Spawn the Mobile WAN Portal HTTPS/WSS server thread. Stops cleanly when `shutdown` flips true.
pub fn spawn_mobile_portal(
    cfg: MobileConfig,
    shutdown: Arc<AtomicBool>,
    sink: EventSink,
) -> Option<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("mobile-portal".into())
        .spawn(move || {
            if let Err(e) = run_portal_loop(cfg, shutdown, sink.clone()) {
                sink.log(if is_zh() {
                    format!("[手机公网] 门户启动失败: {e}")
                } else {
                    format!("[Mobile WAN] Portal failed: {e}")
                });
            }
        })
        .ok()
}

/// Run the Mobile WAN Portal standalone (blocking until Ctrl+C) for CLI `rust-kvm mobile`.
pub fn run_standalone(cfg: MobileConfig) -> io::Result<()> {
    win32::enable_per_monitor_dpi();
    let shutdown = Arc::new(AtomicBool::new(false));
    run_portal_loop(cfg, shutdown, EventSink::cli())
}

fn collect_cert_sans(wan_host: &str) -> (Vec<String>, Vec<IpAddr>) {
    let mut dns = vec!["localhost".to_string()];
    let mut ips = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];

    for (ip, _) in win32::local_ipv4_interfaces() {
        ips.push(IpAddr::V4(ip));
    }

    let trimmed = wan_host.trim();
    if !trimmed.is_empty() {
        let bare = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(trimmed);
        let host_only = bare.split('/').next().unwrap_or(bare);
        let host_no_port = if host_only.starts_with('[') {
            host_only
                .trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or(host_only)
        } else {
            host_only.split(':').next().unwrap_or(host_only)
        };
        if let Ok(ip) = host_no_port.parse::<IpAddr>() {
            ips.push(ip);
        } else if !host_no_port.is_empty() {
            dns.push(host_no_port.to_string());
        }
    }
    (dns, ips)
}

fn run_portal_loop(
    cfg: MobileConfig,
    shutdown: Arc<AtomicBool>,
    sink: EventSink,
) -> io::Result<()> {
    if crate::config::is_weak_or_placeholder_secret(&cfg.secret) {
        let msg = if is_zh() {
            "[手机公网] ✖ 已拒绝启动门户：配对密钥为空或仍为公开默认占位值，请先在设置或 --secret 中配置自定义强密钥。"
        } else {
            "[Mobile WAN] ✖ Refused to start portal: pairing secret is empty or still set to a public placeholder. Configure a strong custom secret first."
        };
        sink.log(msg);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to start mobile portal with empty or placeholder pairing secret",
        ));
    }

    let (dns_sans, ip_sans) = collect_cert_sans(&cfg.wan_host);
    let base_dir = tls::cert_base_dir();
    let acceptor = TlsAcceptor::load_or_create(&base_dir, &cfg.cert_password, &dns_sans, &ip_sans)?;

    let listener = win32::bind_dual_stack_tcp(cfg.port)?;
    listener.set_nonblocking(true)?;

    let lan_ips: Vec<String> = win32::local_ipv4_interfaces()
        .into_iter()
        .map(|(ip, _)| ip.to_string())
        .collect();
    let primary_lan = lan_ips
        .iter()
        .find(|ip| ip.starts_with("192.168."))
        .or_else(|| lan_ips.first())
        .cloned()
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let access_host = normalize_display_host(&cfg.wan_host).unwrap_or_else(|| primary_lan.clone());

    if is_zh() {
        sink.log(format!(
            "[手机公网] ✓ HTTPS/WSS 门户已启动：https://{access_host}:{} （局域网 https://{primary_lan}:{}，证书：{}）",
            cfg.port, cfg.port, acceptor.cert_source
        ));
    } else {
        sink.log(format!(
            "[Mobile WAN] ✓ HTTPS/WSS Portal active: https://{access_host}:{} (LAN https://{primary_lan}:{}, cert: {})",
            cfg.port, cfg.port, acceptor.cert_source
        ));
    }

    let ddns_handle = crate::ddns::spawn_ddns_updater(
        cfg.wan_host.clone(),
        cfg.ddns_token.clone(),
        Arc::clone(&shutdown),
        sink.clone(),
    );

    let rate_limiter = Arc::new(AuthRateLimiter::new());
    let active_ws_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>> = Arc::new(Mutex::new(None));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let cfg = Arc::new(cfg);

    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, addr)) => {
                let Some(slot_guard) = try_acquire_portal_slot(&active_conns) else {
                    drop(stream);
                    continue;
                };
                let acc = Arc::clone(&acceptor);
                let cfg_c = Arc::clone(&cfg);
                let rl = Arc::clone(&rate_limiter);
                let active_c = Arc::clone(&active_ws_cancel);
                let stop_c = Arc::clone(&shutdown);
                let sink_c = sink.clone();
                if thread::Builder::new()
                    .name("mobile-conn".into())
                    .spawn(move || {
                        let _guard = slot_guard;
                        handle_connection(stream, addr, acc, cfg_c, rl, active_c, stop_c, sink_c);
                    })
                    .is_err()
                {
                    // Guard is dropped if spawn fails; connection closes cleanly.
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(60));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(120));
            }
        }
    }

    if let Ok(mut g) = active_ws_cancel.lock()
        && let Some(prev) = g.take()
    {
        prev.store(true, Ordering::SeqCst);
    }
    if let Some(dh) = ddns_handle {
        let _ = dh.join();
    }
    Ok(())
}

/// Route an incoming TCP connection on port 24812 by peeking its first byte:
/// - `0x16`: TLS ClientHello -> returns `Some((stream, first))` for HTTPS/WSS handling.
/// - `b"RKVM"`: raw TCP WAN laptop agent -> invokes `on_rkvm(stream, addr)` and returns `None`.
/// - Any other `'R'...` sequence -> closes silently (0 bytes written) and returns `None`.
/// - Anything else -> plain HTTP redirect / `/ca.cer` download via `handle_plain_http_redirect`.
fn route_port_24812_stream<F>(
    mut stream: TcpStream,
    addr: SocketAddr,
    cert_der: &[u8],
    on_rkvm: F,
) -> Option<(TcpStream, [u8; 1])>
where
    F: FnOnce(TcpStream, SocketAddr),
{
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut first = [0u8; 1];
    if stream.read_exact(&mut first).is_err() {
        return None;
    }

    match first[0] {
        0x16 => Some((stream, first)),
        b'R' => {
            let mut rest = [0u8; 3];
            if stream.read_exact(&mut rest).is_ok() && &rest == b"KVM" {
                on_rkvm(stream, addr);
            }
            None
        }
        b => {
            handle_plain_http_redirect(&mut stream, b, cert_der);
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_connection(
    stream: TcpStream,
    addr: SocketAddr,
    acceptor: Arc<TlsAcceptor>,
    cfg: Arc<MobileConfig>,
    rate_limiter: Arc<AuthRateLimiter>,
    active_ws_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    shutdown: Arc<AtomicBool>,
    sink: EventSink,
) {
    let Some((stream, first)) = route_port_24812_stream(
        stream,
        addr,
        &acceptor.cert_der,
        |wan_stream, wan_addr| {
            if cfg.allow_laptop_bridge {
                server::accept_wan_client_stream(wan_stream, wan_addr, Arc::clone(&rate_limiter));
            }
        },
    ) else {
        return;
    };

    let tls = match acceptor.accept(stream, &first) {
        Ok(t) => t,
        Err(_) => return,
    };

    win32::tune_tcp_stream(tls.get_ref());
    let Ok((mut reader, mut writer)) = tls.split() else {
        return;
    };

    let Some(req) = read_http_request(&mut reader) else {
        return;
    };

    if req.is_websocket_upgrade() && req.path == "/ws" {
        let Some(ws_key) = req.header("sec-websocket-key") else {
            let _ = write_http_response(&mut writer, "400 Bad Request", "text/plain", b"missing key");
            return;
        };
        let accept = compute_ws_accept(ws_key);
        let upgrade = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        if writer.write_all(upgrade.as_bytes()).is_err() || writer.flush().is_err() {
            return;
        }
        run_ws_session(
            reader,
            writer,
            addr,
            cfg,
            rate_limiter,
            active_ws_cancel,
            shutdown,
            sink,
        );
        return;
    }

    match req.path.as_str() {
        "/" | "/index.html" => {
            let _ = write_http_response(
                &mut writer,
                "200 OK",
                "text/html; charset=utf-8",
                MOBILE_HTML.as_bytes(),
            );
        }
        "/manifest.json" => {
            let _ = write_http_response(
                &mut writer,
                "200 OK",
                "application/manifest+json; charset=utf-8",
                MANIFEST_JSON.as_bytes(),
            );
        }
        "/icon.svg" => {
            let _ = write_http_response(
                &mut writer,
                "200 OK",
                "image/svg+xml; charset=utf-8",
                ICON_SVG.as_bytes(),
            );
        }
        "/ca.cer" => {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/x-x509-ca-cert\r\n\
                 Content-Disposition: attachment; filename=\"rust-kvm-cert.cer\"\r\n\
                 Content-Length: {}\r\n\
                 Cache-Control: no-store\r\n\
                 Connection: close\r\n\r\n",
                acceptor.cert_der.len()
            );
            let _ = writer.write_all(hdr.as_bytes());
            let _ = writer.write_all(&acceptor.cert_der);
            let _ = writer.flush();
        }
        "/health" => {
            let _ = write_http_response(&mut writer, "200 OK", "application/json", b"{\"ok\":true}");
        }
        _ => {
            let _ = write_http_response(&mut writer, "404 Not Found", "text/plain", b"not found");
        }
    }
}

fn handle_plain_http_redirect(stream: &mut TcpStream, first_byte: u8, cert_der: &[u8]) {
    let mut buf = vec![first_byte];
    let mut tmp = [0u8; 2048];
    while buf.len() < 8192 {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let first_line = text.lines().next().unwrap_or("");
    let path = first_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/");
    if path == "/ca.cer" {
        let hdr = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: application/x-x509-ca-cert\r\n\
             Content-Disposition: attachment; filename=\"rust-kvm-cert.cer\"\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            cert_der.len()
        );
        let _ = stream.write_all(hdr.as_bytes());
        let _ = stream.write_all(cert_der);
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
        return;
    }
    let host = text
        .lines()
        .skip(1)
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("host") {
                Some(v.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let resp = format!(
        "HTTP/1.1 301 Moved Permanently\r\n\
         Location: https://{host}{path}\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\r\n"
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

struct HttpRequest {
    path: String,
    headers: Vec<(String, String)>,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn is_websocket_upgrade(&self) -> bool {
        self.header("upgrade")
            .map(|v| v.eq_ignore_ascii_case("websocket"))
            .unwrap_or(false)
    }
}

fn read_http_request<R: Read>(r: &mut R) -> Option<HttpRequest> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    while buf.len() < 16 * 1024 {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        let n = r.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let header_end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let raw_path = req_line.split_whitespace().nth(1)?;
    let path = raw_path.split('?').next().unwrap_or("/").to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Some(HttpRequest { path, headers })
}

fn write_http_response<W: Write>(
    w: &mut W,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let hdr = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Frame-Options: DENY\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    w.write_all(hdr.as_bytes())?;
    w.write_all(body)?;
    w.flush()
}

// ---- RFC 6455 WebSocket Frame I/O ----

fn ws_write_frame<W: Write>(w: &mut W, opcode: u8, payload: &[u8]) -> io::Result<()> {
    let mut hdr = [0u8; 10];
    hdr[0] = 0x80 | (opcode & 0x0F);
    let hlen = if payload.len() <= 125 {
        hdr[1] = payload.len() as u8;
        2
    } else if payload.len() <= 65535 {
        hdr[1] = 126;
        hdr[2..4].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        4
    } else {
        hdr[1] = 127;
        hdr[2..10].copy_from_slice(&(payload.len() as u64).to_be_bytes());
        10
    };
    w.write_all(&hdr[..hlen])?;
    w.write_all(payload)?;
    w.flush()
}

enum WsFrame {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong,
    Close,
}

fn read_exact_continuing<R: Read>(r: &mut R, buf: &mut [u8], max_wait: Duration) -> io::Result<()> {
    let mut off = 0;
    let deadline = Instant::now() + max_wait;
    while off < buf.len() {
        match r.read(&mut buf[off..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "ws frame truncated",
                ));
            }
            Ok(n) => off += n,
            Err(ref e)
                if e.kind() == io::ErrorKind::Interrupted
                    || ((e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut)
                        && Instant::now() < deadline) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn ws_read_frame<R: Read>(r: &mut R) -> io::Result<WsFrame> {
    ws_read_frame_capped(r, MAX_WS_INCOMING_BYTES)
}

fn ws_read_frame_capped<R: Read>(r: &mut R, max_bytes: usize) -> io::Result<WsFrame> {
    // Wait for first byte only; if idle timeout fires here, caller can cleanly loop without desync.
    let mut b0 = [0u8; 1];
    r.read_exact(&mut b0)?;
    let wait = Duration::from_secs(5);
    let mut b1 = [0u8; 1];
    read_exact_continuing(r, &mut b1, wait)?;
    let opcode = b0[0] & 0x0F;
    let masked = (b1[0] & 0x80) != 0;
    let len7 = (b1[0] & 0x7F) as u64;
    let payload_len = if len7 <= 125 {
        len7 as usize
    } else if len7 == 126 {
        let mut ext = [0u8; 2];
        read_exact_continuing(r, &mut ext, wait)?;
        u16::from_be_bytes(ext) as usize
    } else {
        let mut ext = [0u8; 8];
        read_exact_continuing(r, &mut ext, wait)?;
        let v = u64::from_be_bytes(ext);
        if v > max_bytes as u64 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "ws frame too large"));
        }
        v as usize
    };
    if payload_len > max_bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "ws frame exceeds cap"));
    }
    let mut mask = [0u8; 4];
    if masked {
        read_exact_continuing(r, &mut mask, wait)?;
    }
    let mut data = vec![0u8; payload_len];
    if payload_len > 0 {
        read_exact_continuing(r, &mut data, wait)?;
        if masked {
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
    }
    match opcode {
        0x01 => Ok(WsFrame::Text(String::from_utf8_lossy(&data).to_string())),
        0x02 => Ok(WsFrame::Binary(data)),
        0x08 => Ok(WsFrame::Close),
        0x09 => Ok(WsFrame::Ping(data)),
        0x0A => Ok(WsFrame::Pong),
        _ => Ok(WsFrame::Pong),
    }
}

fn send_ws_text(writer: &Arc<Mutex<TlsWriter>>, text: &str) -> io::Result<()> {
    let mut w = writer
        .lock()
        .map_err(|_| io::Error::other("ws writer poisoned"))?;
    ws_write_frame(&mut *w, 0x01, text.as_bytes())
}

fn send_ws_bin(writer: &Arc<Mutex<TlsWriter>>, data: &[u8]) -> io::Result<()> {
    let mut w = writer
        .lock()
        .map_err(|_| io::Error::other("ws writer poisoned"))?;
    ws_write_frame(&mut *w, 0x02, data)
}

fn encode_video_ws_packet(
    width: u16,
    height: u16,
    keyframe: bool,
    is_laptop: bool,
    seq: u32,
    h264: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + h264.len());
    out.push(WS_BIN_VIDEO);
    let flags = u8::from(keyframe) | (u8::from(is_laptop) << 1);
    out.push(flags);
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(h264);
    out
}

/// Downsample 48 kHz 16-bit stereo PCM (4 bytes/frame) -> 24 kHz 16-bit mono PCM (2 bytes/output sample),
/// cutting mobile cellular audio bandwidth by 4x (1.54 Mbps -> 384 kbps) while keeping speech crisp!
fn downsample_48k_stereo_to_24k_mono(pcm: &[u8], out: &mut Vec<u8>) {
    // 2 stereo frames (8 bytes) -> 1 mono sample (2 bytes)
    for chunk in pcm.chunks_exact(8) {
        let l0 = i16::from_le_bytes([chunk[0], chunk[1]]) as i32;
        let r0 = i16::from_le_bytes([chunk[2], chunk[3]]) as i32;
        let l1 = i16::from_le_bytes([chunk[4], chunk[5]]) as i32;
        let r1 = i16::from_le_bytes([chunk[6], chunk[7]]) as i32;
        let avg = ((l0 + r0 + l1 + r1) >> 2).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        out.extend_from_slice(&avg.to_le_bytes());
    }
}

fn quality_str_to_wire(s: &str) -> u8 {
    match s.trim().to_ascii_lowercase().as_str() {
        "720p" | "low" | "smooth" => SCREEN_QUALITY_WAN_720P,
        "1440p" | "2k" | "uhd" => SCREEN_QUALITY_WAN_1440P,
        _ => SCREEN_QUALITY_WAN_1080P,
    }
}

fn monitors_json() -> String {
    let list = enumerate_dxgi_outputs();
    let mut s = String::from("[");
    for (idx, m) in list.iter().enumerate() {
        if idx > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"i\":{},\"name\":\"{}\",\"w\":{},\"h\":{},\"primary\":{}}}",
            m.index,
            json_escape(&m.name),
            m.rect.width,
            m.rect.height,
            m.is_primary
        ));
    }
    s.push(']');
    s
}

#[allow(clippy::too_many_arguments)]
fn run_ws_session(
    mut reader: TlsReader,
    writer: TlsWriter,
    addr: SocketAddr,
    cfg: Arc<MobileConfig>,
    rate_limiter: Arc<AuthRateLimiter>,
    active_ws_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    shutdown: Arc<AtomicBool>,
    sink: EventSink,
) {
    let peer_ip = addr.ip();
    let writer = Arc::new(Mutex::new(writer));

    if let Some(rem) = rate_limiter.check_blocked(peer_ip) {
        let _ = send_ws_text(
            &writer,
            &format!("{{\"t\":\"err\",\"code\":\"locked\",\"secs\":{rem}}}"),
        );
        return;
    }

    if crate::config::is_weak_or_placeholder_secret(&cfg.secret) {
        let _ = send_ws_text(
            &writer,
            "{\"t\":\"err\",\"code\":\"weak_secret\",\"msg\":\"Server pairing secret is not configured\"}",
        );
        return;
    }

    // 1. Challenge-Response Zero-Plaintext Mutual Auth (never disclose device topology pre-auth)
    let mut nonce_raw = [0u8; 16];
    if !win32::fill_csprng_bytes(&mut nonce_raw) {
        let _ = send_ws_text(
            &writer,
            "{\"t\":\"err\",\"code\":\"rng_error\",\"msg\":\"CSPRNG failure\"}",
        );
        return;
    }
    let nonce_hex = hex_encode(&nonce_raw);
    let hello = format!("{{\"t\":\"hello\",\"nonce\":\"{nonce_hex}\"}}");
    if send_ws_text(&writer, &hello).is_err() {
        return;
    }

    let auth_text = match ws_read_frame(&mut reader) {
        Ok(WsFrame::Text(t)) => t,
        _ => return,
    };
    let Some(client_mac_hex) = json_str(&auth_text, "mac") else {
        return;
    };
    let expected = auth::hmac_sha256(
        cfg.secret.as_bytes(),
        format!("RKVM-MOBILE-v1:{nonce_hex}").as_bytes(),
    );
    let expected_hex = hex_encode(&expected);
    if !auth::constant_time_eq(
        client_mac_hex.to_ascii_lowercase().as_bytes(),
        expected_hex.as_bytes(),
    ) {
        let locked = rate_limiter.record_failure(peer_ip);
        let _ = send_ws_text(
            &writer,
            &format!("{{\"t\":\"err\",\"code\":\"bad_secret\",\"locked\":{locked}}}"),
        );
        sink.log(if is_zh() {
            format!(
                "[手机公网] 拒绝来自 {addr} 的错误密钥登录{}",
                if locked { "（已触发 5 分钟封禁）" } else { "" }
            )
        } else {
            format!(
                "[Mobile WAN] Rejected wrong secret from {addr}{}",
                if locked { " (5-min lockout)" } else { "" }
            )
        });
        return;
    }
    rate_limiter.record_success(peer_ip);

    let server_mac = json_str(&auth_text, "cnonce").and_then(|cn| {
        let trimmed = cn.trim();
        if (16..=128).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            Some(compute_mobile_server_mac(&cfg.secret, &nonce_hex, trimmed))
        } else {
            None
        }
    });

    if json_str(&auth_text, "t").as_deref() == Some("phone_hello") {
        handle_phone_host_ws_session(reader, writer, &auth_text, addr, &shutdown, &sink);
        return;
    }

    // Preempt any stale previous phone session cleanly
    let sess_cancel = Arc::new(AtomicBool::new(false));
    {
        if let Ok(mut g) = active_ws_cancel.lock() {
            if let Some(prev) = g.replace(Arc::clone(&sess_cancel)) {
                prev.store(true, Ordering::SeqCst);
            }
        }
    }

    let initial_quality = json_str(&auth_text, "quality")
        .map(|s| quality_str_to_wire(&s))
        .unwrap_or(SCREEN_QUALITY_WAN_1080P);
    let session_zh = Arc::new(AtomicBool::new(
        parse_mobile_lang_zh(&auth_text).unwrap_or(false),
    ));

    sink.log(if is_zh() {
        format!("[手机公网] ✓ 手机已认证连接 ({addr}) — TLS 加密远控就绪")
    } else {
        format!("[Mobile WAN] ✓ Phone authenticated ({addr}) — TLS encrypted control active")
    });

    let init_snap = snapshot_mobile_devices(cfg.allow_laptop_bridge);
    let ok_msg = format_ok_frame(TargetKind::Desktop, 0, &init_snap, server_mac.as_deref());
    if send_ws_text(&writer, &ok_msg).is_err() {
        return;
    }
    if crate::config::current_voice_asr_mode() == VoiceAsrMode::Pc
        && crate::asr::is_pack_installed()
    {
        crate::asr::prewarm_async();
    }

    // Shared reactive session control knobs
    let target_mode = Arc::new(AtomicU8::new(TargetKind::Desktop as u8));
    let monitor_idx = Arc::new(AtomicU32::new(0));
    let quality_wire = Arc::new(AtomicU8::new(initial_quality));
    let audio_enabled = Arc::new(AtomicBool::new(false));
    let force_kf = Arc::new(AtomicBool::new(true));
    let active_desktop_rect = Arc::new(Mutex::new(win32::primary_screen()));
    let seq_counter = Arc::new(AtomicU32::new(1));
    // Monotonic media stream generation: incremented on every target/device/monitor switch
    // so the WS pump drops any stale queued video/audio frames and clears partial PCM buffers.
    let stream_gen = Arc::new(AtomicU64::new(1));

    // Bounded WebSocket sender channels tagged with `stream_gen`
    let (ws_out_tx, ws_out_rx) = mpsc::sync_channel::<(u64, Vec<u8>)>(12);
    let (ws_audio_tx, ws_audio_rx) = mpsc::sync_channel::<(u64, Vec<u8>)>(16);
    let (ws_mono_audio_tx, ws_mono_audio_rx) = mpsc::sync_channel::<(u64, Vec<u8>)>(16);
    let uipi_warned = Arc::new(AtomicBool::new(false));
    let voice_pcm_buf: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let sys_desk_port = service::system_desktop_port(AppSettings::load().port);
    let sys_desktop = Arc::new(service::SystemDesktopClient::new(
        sys_desk_port,
        cfg.secret.clone(),
    ));
    let _ = sys_desktop.wake();
    desktop_hub::capture_hub().configure_system_capture(sys_desk_port, cfg.secret.clone());

    // 2. Dedicated WebSocket binary pump thread (Video + Audio + 60Hz Cursor Position/Shape)
    let pump_writer = Arc::clone(&writer);
    let pump_cancel = Arc::clone(&sess_cancel);
    let pump_shutdown = Arc::clone(&shutdown);
    let pump_target = Arc::clone(&target_mode);
    let pump_rect = Arc::clone(&active_desktop_rect);
    let pump_gen = Arc::clone(&stream_gen);
    let pump_handle = thread::Builder::new()
        .name("mobile-ws-tx".into())
        .spawn(move || {
            let mut audio_pcm_buf: Vec<u8> = Vec::with_capacity(2048);
            let mut active_gen = pump_gen.load(Ordering::Acquire);
            let mut last_cursor_poll = Instant::now()
                .checked_sub(Duration::from_millis(50))
                .unwrap_or_else(Instant::now);
            let mut last_cursor_sent = Instant::now()
                .checked_sub(Duration::from_secs(1))
                .unwrap_or_else(Instant::now);
            let mut last_cursor_state: (u16, u16, u8) = (u16::MAX, u16::MAX, 0xFF);

            while !pump_cancel.load(Ordering::Relaxed) && !pump_shutdown.load(Ordering::Relaxed) {
                let latest_gen = pump_gen.load(Ordering::Acquire);
                if latest_gen != active_gen {
                    active_gen = latest_gen;
                    audio_pcm_buf.clear();
                }

                let mut did_work = false;
                if let Ok((pkt_gen, pkt)) = ws_out_rx.try_recv() {
                    if pkt_gen == active_gen {
                        if send_ws_bin(&pump_writer, &pkt).is_err() {
                            pump_cancel.store(true, Ordering::SeqCst);
                            break;
                        }
                        did_work = true;
                    }
                }
                for _ in 0..8 {
                    let Ok((aud_gen, pcm)) = ws_audio_rx.try_recv() else {
                        break;
                    };
                    if aud_gen != active_gen {
                        continue;
                    }
                    downsample_48k_stereo_to_24k_mono(&pcm, &mut audio_pcm_buf);
                    // Ship every 20 ms (480 mono samples = 960 bytes) for smooth mobile WebAudio
                    while audio_pcm_buf.len() >= 960 {
                        let mut frame = Vec::with_capacity(3 + 960);
                        frame.push(WS_BIN_AUDIO);
                        frame.push(24); // 24 kHz
                        frame.push(1); // Mono
                        frame.extend_from_slice(&audio_pcm_buf[..960]);
                        audio_pcm_buf.drain(..960);
                        if send_ws_bin(&pump_writer, &frame).is_err() {
                            pump_cancel.store(true, Ordering::SeqCst);
                            break;
                        }
                        did_work = true;
                    }
                    if pump_cancel.load(Ordering::Relaxed) {
                        break;
                    }
                }
                if pump_cancel.load(Ordering::Relaxed) {
                    break;
                }
                for _ in 0..8 {
                    let Ok((aud_gen, frame)) = ws_mono_audio_rx.try_recv() else {
                        break;
                    };
                    if aud_gen != active_gen {
                        continue;
                    }
                    if send_ws_bin(&pump_writer, &frame).is_err() {
                        pump_cancel.store(true, Ordering::SeqCst);
                        break;
                    }
                    did_work = true;
                }
                if pump_cancel.load(Ordering::Relaxed) {
                    break;
                }
                // Stream real Windows Desktop cursor position & shape (6 bytes, only on change / 500ms heartbeat)
                if last_cursor_poll.elapsed() >= Duration::from_millis(16) {
                    last_cursor_poll = Instant::now();
                    if TargetKind::from_u8(pump_target.load(Ordering::Acquire)) == TargetKind::Desktop {
                        if let Some(pt) = win32::get_cursor_pos() {
                            let rect = pump_rect
                                .lock()
                                .map(|g| *g)
                                .unwrap_or_else(|_| win32::primary_screen());
                            let rw = rect.width.max(2) - 1;
                            let rh = rect.height.max(2) - 1;
                            let visible = pt.x >= rect.left
                                && pt.x < rect.left + rect.width
                                && pt.y >= rect.top
                                && pt.y < rect.top + rect.height;
                            let nx = ((((pt.x - rect.left).clamp(0, rw)) as u64) * 65535
                                / (rw as u64)) as u16;
                            let ny = ((((pt.y - rect.top).clamp(0, rh)) as u64) * 65535
                                / (rh as u64)) as u16;
                            let shape = win32::detect_cursor_shape();
                            let flags = u8::from(visible) | ((shape & 0x0F) << 1);
                            let cur = (nx, ny, flags);
                            if cur != last_cursor_state
                                || last_cursor_sent.elapsed() >= Duration::from_millis(500)
                            {
                                last_cursor_state = cur;
                                last_cursor_sent = Instant::now();
                                let mut cpkt = [0u8; 6];
                                cpkt[0] = WS_BIN_CURSOR;
                                cpkt[1..3].copy_from_slice(&nx.to_le_bytes());
                                cpkt[3..5].copy_from_slice(&ny.to_le_bytes());
                                cpkt[5] = flags;
                                if send_ws_bin(&pump_writer, &cpkt).is_err() {
                                    pump_cancel.store(true, Ordering::SeqCst);
                                    break;
                                }
                                did_work = true;
                            }
                        }
                    }
                }
                if !did_work {
                    match ws_out_rx.recv_timeout(Duration::from_millis(12)) {
                        Ok((pkt_gen, pkt)) => {
                            let cur = pump_gen.load(Ordering::Acquire);
                            if cur != active_gen {
                                active_gen = cur;
                                audio_pcm_buf.clear();
                            }
                            if pkt_gen == active_gen && send_ws_bin(&pump_writer, &pkt).is_err() {
                                pump_cancel.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            }
        })
        .ok();

    // 3. Dual-Target Streaming Supervisor Thread (Shared DesktopCaptureHub/AudioHub <-> Laptop Zero-Copy Bridge)
    let sup_target = Arc::clone(&target_mode);
    let sup_mon = Arc::clone(&monitor_idx);
    let sup_q = Arc::clone(&quality_wire);
    let sup_audio = Arc::clone(&audio_enabled);
    let sup_kf = Arc::clone(&force_kf);
    let sup_rect = Arc::clone(&active_desktop_rect);
    let sup_seq = Arc::clone(&seq_counter);
    let sup_gen = Arc::clone(&stream_gen);
    let sup_cancel = Arc::clone(&sess_cancel);
    let sup_shutdown = Arc::clone(&shutdown);
    let sup_writer = Arc::clone(&writer);
    let sup_zh = Arc::clone(&session_zh);
    let sup_vtx = ws_out_tx.clone();
    let sup_atx = ws_audio_tx.clone();
    let sup_mono_atx = ws_mono_audio_tx.clone();
    let allow_laptop = cfg.allow_laptop_bridge;
    let sup_handle = thread::Builder::new()
        .name("mobile-stream-sup".into())
        .spawn(move || {
            let mut desk_video_sub: Option<VideoSubscription> = None;
            let mut desk_audio_sub: Option<AudioSubscription> = None;
            let mut desk_sub_mon: u32 = u32::MAX;
            let mut desk_sub_q: u8 = u8::MAX;
            let mut desk_awaiting_idr = true;
            let mut nvenc_busy_notified = false;
            let mut active_q: u8 = u8::MAX;
            let mut prev_target = TargetKind::from_u8(sup_target.load(Ordering::Acquire));
            let mut laptop_tap_rx: Option<mpsc::Receiver<MobileVideoFrame>> = None;
            let mut laptop_audio_rx: Option<mpsc::Receiver<Vec<u8>>> = None;
            let laptop_dropped = Arc::new(AtomicBool::new(false));
            let mut laptop_awaiting_idr = true;
            let mut last_laptop_kf_req = Instant::now()
                .checked_sub(Duration::from_secs(5))
                .unwrap_or_else(Instant::now);
            let mut last_laptop_audio_try = Instant::now()
                .checked_sub(Duration::from_secs(5))
                .unwrap_or_else(Instant::now);
            let mut prev_snap = snapshot_mobile_devices(allow_laptop);
            let mut prev_voice_mode = crate::config::current_voice_asr_mode();
            let mut prev_asr_ready = crate::asr::is_pack_installed();
            let mut prev_active_sid = server::active_session_id();
            let mut last_state_poll = Instant::now();
            let mut laptop_stream_device: Option<String> = None;
            let mut laptop_audio_device: Option<String> = None;

            let push_state = |t: TargetKind, mon: u32, snap: &MobileDeviceSnapshot| {
                let msg = format_state_frame("state", t, mon, snap);
                let _ = send_ws_text(&sup_writer, &msg);
            };

            while !sup_cancel.load(Ordering::Relaxed) && !sup_shutdown.load(Ordering::Relaxed) {
                let cur_target = TargetKind::from_u8(sup_target.load(Ordering::Acquire));
                let cur_mon = sup_mon.load(Ordering::Acquire);
                let cur_q = sup_q.load(Ordering::Acquire);
                let want_audio = sup_audio.load(Ordering::Acquire);
                let mut cur_gen = if cur_target != prev_target {
                    prev_target = cur_target;
                    sup_gen.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
                } else {
                    sup_gen.load(Ordering::Acquire)
                };

                // Periodic multi-device online/active/blank/WoL/reverse-control status sync (250 ms)
                if last_state_poll.elapsed() >= Duration::from_millis(250) {
                    last_state_poll = Instant::now();
                    let now_snap = snapshot_mobile_devices(allow_laptop);
                    let now_voice_mode = crate::config::current_voice_asr_mode();
                    let now_asr_ready = crate::asr::is_pack_installed();
                    if now_snap.online != prev_snap.online
                        || now_snap.blanked != prev_snap.blanked
                        || now_snap.active_id != prev_snap.active_id
                        || now_snap.can_wake_lan != prev_snap.can_wake_lan
                        || now_snap.devices_json != prev_snap.devices_json
                        || now_snap.reverse_json != prev_snap.reverse_json
                        || now_voice_mode != prev_voice_mode
                        || now_asr_ready != prev_asr_ready
                    {
                        prev_snap = now_snap;
                        prev_voice_mode = now_voice_mode;
                        prev_asr_ready = now_asr_ready;
                        push_state(cur_target, cur_mon, &prev_snap);
                    }
                }

                match cur_target {
                    TargetKind::Desktop => {
                        // Detach Laptop tap and any per-device laptop stream/audio subscriptions
                        // when switching Laptop -> Desktop.
                        if laptop_tap_rx.is_some()
                            || laptop_stream_device.is_some()
                            || laptop_audio_device.is_some()
                        {
                            server::set_mobile_laptop_tap(None);
                            laptop_tap_rx = None;
                            laptop_audio_rx = None;
                            laptop_awaiting_idr = true;
                            laptop_dropped.store(false, Ordering::Release);
                            detach_mobile_laptop_stream_and_audio(
                                &mut laptop_stream_device,
                                &mut laptop_audio_device,
                            );
                        }

                        // Demand-driven shared 24 kHz Mono WASAPI audio subscription (0 subs auto-stops)
                        if want_audio {
                            if desk_audio_sub.is_none() {
                                desk_audio_sub = Some(
                                    desktop_hub::audio_hub()
                                        .subscribe_audio(AudioFormat::Pcm24kMono),
                                );
                            }
                            if let Some(ref asub) = desk_audio_sub {
                                for _ in 0..8 {
                                    let Ok(chunk) = asub.try_recv() else {
                                        break;
                                    };
                                    let mut frame = Vec::with_capacity(3 + chunk.data.len());
                                    frame.push(WS_BIN_AUDIO);
                                    frame.push((chunk.sample_rate / 1000).min(255) as u8);
                                    frame.push(chunk.channels);
                                    frame.extend_from_slice(&chunk.data);
                                    let _ = sup_mono_atx.try_send((cur_gen, frame));
                                }
                            }
                        } else if desk_audio_sub.is_some() {
                            desk_audio_sub = None;
                        }

                        // Demand-driven shared DesktopCaptureHub video subscription (zero DXGI contention)
                        if desk_video_sub.is_none() {
                            win32::wake_display_now();
                            let sub = desktop_hub::capture_hub()
                                .subscribe_video(SubscriptionConfig::mobile(cur_mon, cur_q, 60));
                            if let Ok(mut rg) = sup_rect.lock() {
                                *rg = sub.output_rect();
                            }
                            desk_video_sub = Some(sub);
                            desk_sub_mon = cur_mon;
                            desk_sub_q = cur_q;
                            desk_awaiting_idr = true;
                            nvenc_busy_notified = false;
                        } else if desk_sub_mon != cur_mon || desk_sub_q != cur_q {
                            if desk_sub_mon != cur_mon {
                                cur_gen = sup_gen.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
                            }
                            if let Some(ref mut vsub) = desk_video_sub {
                                desktop_hub::capture_hub().update_subscription_quality_or_monitor(
                                    vsub,
                                    SubscriptionConfig::mobile(cur_mon, cur_q, 60),
                                );
                                if let Ok(mut rg) = sup_rect.lock() {
                                    *rg = vsub.output_rect();
                                }
                            }
                            desk_sub_mon = cur_mon;
                            desk_sub_q = cur_q;
                            desk_awaiting_idr = true;
                            nvenc_busy_notified = false;
                        }

                        let mut reconnect_desk_sub = false;
                        if let Some(ref vsub) = desk_video_sub {
                            if sup_kf.swap(false, Ordering::AcqRel) {
                                vsub.request_keyframe();
                            }
                            match vsub.recv_timeout(Duration::from_millis(20)) {
                                Ok(frame) => {
                                    if frame.output_rect.width > 0 && frame.output_rect.height > 0
                                        && let Ok(mut rg) = sup_rect.lock()
                                    {
                                        *rg = frame.output_rect;
                                    }
                                    if frame.kind == VideoPayloadKind::H264 {
                                        nvenc_busy_notified = false;
                                        if desk_awaiting_idr && !frame.keyframe {
                                            continue;
                                        }
                                        if frame.keyframe {
                                            desk_awaiting_idr = false;
                                        }
                                        let seq = sup_seq.fetch_add(1, Ordering::AcqRel);
                                        let pkt = encode_video_ws_packet(
                                            frame.width,
                                            frame.height,
                                            frame.keyframe,
                                            false,
                                            seq,
                                            &frame.data,
                                        );
                                        if sup_vtx.try_send((cur_gen, pkt)).is_err() {
                                            desk_awaiting_idr = true;
                                            vsub.mark_awaiting_idr();
                                        }
                                    } else {
                                        let st = vsub.backend_state();
                                        if matches!(
                                            st,
                                            CaptureBackendState::NvencBusyForMobile
                                                | CaptureBackendState::CpuTileFallback
                                        ) && !nvenc_busy_notified
                                        {
                                            nvenc_busy_notified = true;
                                            let zh = sup_zh.load(Ordering::Acquire);
                                            let msg = mtr(
                                                zh,
                                                "Desktop GPU encoder is busy (NVENC session limit reached) — reverse-control switched to CPU fallback; close a video task or retry.",
                                                "台式机显卡硬编码通道已满（NVENC 会话上限），反向控制已自动切换纯 CPU 传输；手机端 H.264 暂不可用，请稍后重试。",
                                            );
                                            let _ = send_ws_text(
                                                &sup_writer,
                                                &format!(
                                                    "{{\"t\":\"toast\",\"msg\":\"{}\"}}",
                                                    json_escape(msg)
                                                ),
                                            );
                                        }
                                    }
                                }
                                Err(mpsc::RecvTimeoutError::Timeout) => {
                                    let st = vsub.backend_state();
                                    if matches!(
                                        st,
                                        CaptureBackendState::NvencBusyForMobile
                                            | CaptureBackendState::CpuTileFallback
                                    ) && !nvenc_busy_notified
                                    {
                                        nvenc_busy_notified = true;
                                        let zh = sup_zh.load(Ordering::Acquire);
                                        let msg = mtr(
                                            zh,
                                            "Desktop GPU encoder is busy (NVENC session limit reached) — reverse-control switched to CPU fallback; close a video task or retry.",
                                            "台式机显卡硬编码通道已满（NVENC 会话上限），反向控制已自动切换纯 CPU 传输；手机端 H.264 暂不可用，请稍后重试。",
                                        );
                                        let _ = send_ws_text(
                                            &sup_writer,
                                            &format!(
                                                "{{\"t\":\"toast\",\"msg\":\"{}\"}}",
                                                json_escape(msg)
                                            ),
                                        );
                                    }
                                }
                                Err(mpsc::RecvTimeoutError::Disconnected) => {
                                    reconnect_desk_sub = true;
                                }
                            }
                        }
                        if reconnect_desk_sub {
                            desk_video_sub = None;
                            desk_awaiting_idr = true;
                        }
                    }
                    TargetKind::Laptop => {
                        // Drop shared desktop video & audio subscriptions immediately when watching Laptop
                        // so 0-subscriber DesktopCaptureHub / DesktopAudioHub workers tear down cleanly.
                        if desk_video_sub.is_some() {
                            desk_video_sub = None;
                            desk_awaiting_idr = true;
                            nvenc_busy_notified = false;
                        }
                        if desk_audio_sub.is_some() {
                            desk_audio_sub = None;
                        }

                        if !allow_laptop {
                            sup_target.store(TargetKind::Desktop as u8, Ordering::Release);
                            continue;
                        }

                        if laptop_tap_rx.is_none() {
                            let (ltx, lrx) = mpsc::sync_channel::<MobileVideoFrame>(12);
                            let (latx, larx) = mpsc::sync_channel::<Vec<u8>>(16);
                            laptop_dropped.store(false, Ordering::Release);
                            laptop_awaiting_idr = true;
                            server::set_mobile_laptop_tap(Some(MobileLaptopTap {
                                video_tx: ltx,
                                audio_tx: Some(latx),
                                dropped: Arc::clone(&laptop_dropped),
                            }));
                            laptop_tap_rx = Some(lrx);
                            laptop_audio_rx = Some(larx);
                            active_q = u8::MAX;
                        }

                        // Immediately detect any active laptop switch, offline drop, or same-ID reconnect (<=25ms!).
                        // Always detach the PREVIOUS bound device first (never target whatever device happens to be
                        // active now!) and unconditionally revoke mobile audio demand on the previous device.
                        let cur_sid = server::active_session_id();
                        let cur_dev_id = if cur_sid != 0 {
                            server::active_device_info().map(|d| d.id)
                        } else {
                            None
                        };
                        let video_dev_mismatch = laptop_stream_device.is_some()
                            && laptop_stream_device.as_deref() != cur_dev_id.as_deref();
                        let audio_dev_mismatch = laptop_audio_device.is_some()
                            && laptop_audio_device.as_deref() != cur_dev_id.as_deref();
                        let sid_changed = cur_sid != prev_active_sid;
                        if sid_changed || video_dev_mismatch || audio_dev_mismatch {
                            prev_active_sid = cur_sid;
                            if sid_changed {
                                cur_gen = sup_gen.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
                                laptop_awaiting_idr = true;
                                if let Some(ref lrx) = laptop_tap_rx {
                                    while lrx.try_recv().is_ok() {}
                                }
                                if let Some(ref larx) = laptop_audio_rx {
                                    while larx.try_recv().is_ok() {}
                                }
                            }
                            if video_dev_mismatch || audio_dev_mismatch {
                                let mut detach_v = if video_dev_mismatch {
                                    laptop_stream_device.take()
                                } else {
                                    None
                                };
                                let mut detach_a = if audio_dev_mismatch {
                                    laptop_audio_device.take()
                                } else {
                                    None
                                };
                                detach_mobile_laptop_stream_and_audio(&mut detach_v, &mut detach_a);
                            } else if sid_changed {
                                // Same device reconnected with a new session_id: drop old bindings so the
                                // new session re-subscribes cleanly without sending Stop to the new session.
                                if !want_audio
                                    && let Some(prev_a) = laptop_audio_device.take()
                                {
                                    let _ = server::set_mobile_laptop_audio_for_device(
                                        &prev_a, false,
                                    );
                                } else {
                                    laptop_audio_device = None;
                                }
                                laptop_stream_device = None;
                            }
                            // Allow immediate stream/audio subscription on the newly active device (0 ms delay).
                            last_laptop_kf_req = Instant::now()
                                .checked_sub(Duration::from_secs(5))
                                .unwrap_or_else(Instant::now);
                            last_laptop_audio_try = last_laptop_kf_req;
                        }

                        if want_audio
                            && let Some(ref larx) = laptop_audio_rx
                        {
                            for _ in 0..8 {
                                let Ok(pcm) = larx.try_recv() else {
                                    break;
                                };
                                let _ = sup_atx.try_send((cur_gen, pcm));
                            }
                        } else if let Some(ref larx) = laptop_audio_rx {
                            while larx.try_recv().is_ok() {}
                        }

                        if let Some(ref dev_id) = cur_dev_id {
                            let mut need_kf = sup_kf.swap(false, Ordering::AcqRel);
                            if laptop_dropped.swap(false, Ordering::AcqRel) {
                                // At least one frame overflowed the tap queue -> gate until fresh IDR!
                                laptop_awaiting_idr = true;
                                need_kf = true;
                            }
                            let need_start =
                                laptop_stream_device.as_deref() != Some(dev_id.as_str());
                            let retry_ready =
                                last_laptop_kf_req.elapsed() >= Duration::from_millis(300);
                            if (need_start && retry_ready)
                                || (!need_start && active_q != cur_q)
                                || (!need_start && need_kf && retry_ready)
                            {
                                if need_start {
                                    // Wake Laptop display automatically if it went Display-Off while user was away!
                                    let _ = server::send_wakeup_signal();
                                }
                                last_laptop_kf_req = Instant::now();
                                if server::request_screen_stream_for_device_source(
                                    dev_id, true, 60, true, cur_q, false,
                                ) {
                                    laptop_stream_device = Some(dev_id.clone());
                                    active_q = cur_q;
                                    laptop_awaiting_idr = true;
                                }
                            }
                            if want_audio {
                                if laptop_audio_device.as_deref() != Some(dev_id.as_str())
                                    && last_laptop_audio_try.elapsed() >= Duration::from_millis(300)
                                {
                                    last_laptop_audio_try = Instant::now();
                                    if server::set_mobile_laptop_audio_for_device(dev_id, true) {
                                        laptop_audio_device = Some(dev_id.clone());
                                    }
                                }
                            } else if let Some(prev_audio_dev) = laptop_audio_device.take() {
                                let _ = server::set_mobile_laptop_audio_for_device(
                                    &prev_audio_dev,
                                    false,
                                );
                                last_laptop_audio_try = Instant::now()
                                    .checked_sub(Duration::from_secs(5))
                                    .unwrap_or_else(Instant::now);
                            }
                        }

                        if let Some(ref lrx) = laptop_tap_rx {
                            match lrx.recv_timeout(Duration::from_millis(25)) {
                                Ok(vf) => {
                                    // Strict H.264 IDR gate: never forward orphan P-frames to Android MediaCodec!
                                    if laptop_awaiting_idr && !vf.keyframe {
                                        if let Some(ref dev_id) = laptop_stream_device
                                            && last_laptop_kf_req.elapsed()
                                                >= Duration::from_millis(450)
                                        {
                                            let _ = server::request_screen_stream_for_device_source(
                                                dev_id, true, 60, true, cur_q, false,
                                            );
                                            last_laptop_kf_req = Instant::now();
                                        }
                                        continue;
                                    }
                                    if vf.keyframe {
                                        laptop_awaiting_idr = false;
                                    }
                                    let seq = sup_seq.fetch_add(1, Ordering::AcqRel);
                                    let pkt = encode_video_ws_packet(
                                        vf.width,
                                        vf.height,
                                        vf.keyframe,
                                        true,
                                        seq,
                                        &vf.data,
                                    );
                                    if sup_vtx.try_send((cur_gen, pkt)).is_err() {
                                        laptop_awaiting_idr = true;
                                        if let Some(ref dev_id) = laptop_stream_device
                                            && last_laptop_kf_req.elapsed()
                                                >= Duration::from_millis(300)
                                        {
                                            let _ = server::request_screen_stream_for_device_source(
                                                dev_id, true, 60, true, cur_q, false,
                                            );
                                            last_laptop_kf_req = Instant::now();
                                        }
                                    }
                                }
                                Err(mpsc::RecvTimeoutError::Timeout) => {}
                                Err(mpsc::RecvTimeoutError::Disconnected) => {
                                    laptop_tap_rx = None;
                                    laptop_audio_rx = None;
                                }
                            }
                        }
                    }
                }
            }

            // Cleanup on phone disconnect (dropping subscriptions auto-stops 0-sub hub workers)
            drop(desk_video_sub);
            drop(desk_audio_sub);
            server::set_mobile_laptop_tap(None);
            detach_mobile_laptop_stream_and_audio(
                &mut laptop_stream_device,
                &mut laptop_audio_device,
            );
        })
        .ok();

    // 4. Main Phone -> Server WebSocket Input & Control Loop
    let _ = reader
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(120)));
    while !sess_cancel.load(Ordering::Relaxed) && !shutdown.load(Ordering::Relaxed) {
        match ws_read_frame(&mut reader) {
            Ok(WsFrame::Binary(bin)) => {
                handle_mobile_binary_input(
                    &bin,
                    TargetKind::from_u8(target_mode.load(Ordering::Acquire)),
                    &active_desktop_rect,
                    &writer,
                    &uipi_warned,
                    &session_zh,
                    &voice_pcm_buf,
                    &sys_desktop,
                );
            }
            Ok(WsFrame::Text(txt)) => {
                handle_mobile_json_control(
                    &txt,
                    cfg.allow_laptop_bridge,
                    &target_mode,
                    &monitor_idx,
                    &quality_wire,
                    &audio_enabled,
                    &force_kf,
                    &stream_gen,
                    &writer,
                    &sink,
                    &uipi_warned,
                    &session_zh,
                    &voice_pcm_buf,
                    &sys_desktop,
                );
            }
            Ok(WsFrame::Ping(p)) => {
                if let Ok(mut w) = writer.lock() {
                    let _ = ws_write_frame(&mut *w, 0x0A, &p);
                }
            }
            Ok(WsFrame::Pong) => {}
            Ok(WsFrame::Close) => break,
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        }
    }

    sess_cancel.store(true, Ordering::SeqCst);
    drop(ws_out_tx);
    drop(ws_audio_tx);
    drop(ws_mono_audio_tx);
    if let Some(h) = sup_handle {
        let _ = h.join();
    }
    if let Some(h) = pump_handle {
        let _ = h.join();
    }
    sink.log(if is_zh() {
        format!("[手机公网] 手机已断开连接 ({addr})")
    } else {
        format!("[Mobile WAN] Phone disconnected ({addr})")
    });
}

fn handle_phone_host_ws_session(
    mut reader: TlsReader,
    writer: Arc<Mutex<TlsWriter>>,
    auth_text: &str,
    addr: SocketAddr,
    shutdown: &Arc<AtomicBool>,
    sink: &EventSink,
) {
    let raw_id = json_str(auth_text, "id")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("wan-{}", addr.ip()));
    let name = json_str(auth_text, "name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Android Phone".to_string());

    let is_lan = crate::phone::is_lan_peer_ip(addr.ip());
    let (cmd_tx, cmd_rx) = mpsc::channel::<crate::phone::PhoneCmd>();
    let (sid, init_paused) =
        crate::phone::register_app_phone_session(raw_id.clone(), name.clone(), is_lan, cmd_tx);

    let ok_msg = format!("{{\"t\":\"phone_ok\",\"paused\":{init_paused}}}");
    if send_ws_text(&writer, &ok_msg).is_err() {
        crate::phone::unregister_app_phone_session(&raw_id, sid, false);
        return;
    }

    let route_zh = if is_lan { "局域网" } else { "公网" };
    let route_en = if is_lan { "LAN" } else { "WAN" };
    sink.log(if is_zh() {
        format!("[手机被控/{route_zh}] ✓ 手机已反向接入 ({name}, {addr}) — 可在「手机远控」窗口实时操控")
    } else {
        format!("[Phone Host/{route_en}] ✓ Phone joined ({name}, {addr}) — ready in Phone Control window")
    });

    let alive = Arc::new(AtomicBool::new(true));
    let alive_tx = Arc::clone(&alive);
    let shut_tx = Arc::clone(shutdown);
    let writer_tx = Arc::clone(&writer);
    let tx_handle = thread::Builder::new()
        .name("phone-wan-tx".into())
        .spawn(move || {
            let mut last_ping = Instant::now();
            while alive_tx.load(Ordering::Acquire) && !shut_tx.load(Ordering::Relaxed) {
                match cmd_rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(crate::phone::PhoneCmd::SetPaused(p)) => {
                        let msg = format!("{{\"t\":\"phone_pause\",\"v\":{p}}}");
                        if send_ws_text(&writer_tx, &msg).is_err() {
                            alive_tx.store(false, Ordering::SeqCst);
                            break;
                        }
                        last_ping = Instant::now();
                    }
                    Ok(cmd) => {
                        if let Some(bin) = crate::phone::encode_phone_cmd(&cmd) {
                            if send_ws_bin(&writer_tx, &bin).is_err() {
                                alive_tx.store(false, Ordering::SeqCst);
                                break;
                            }
                            last_ping = Instant::now();
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        // Send WebSocket Ping every 5s so PhoneHostService never hits read timeout when idle
                        if last_ping.elapsed() >= Duration::from_secs(5) {
                            let ok = writer_tx
                                .lock()
                                .map(|mut w| ws_write_frame(&mut *w, 0x09, b"rkvm").is_ok())
                                .unwrap_or(false);
                            if !ok {
                                alive_tx.store(false, Ordering::SeqCst);
                                break;
                            }
                            last_ping = Instant::now();
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        })
        .ok();

    let _ = reader
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(200)));
    let mut graceful_close = false;
    let mut close_reason = String::new();
    while alive.load(Ordering::Acquire) && !shutdown.load(Ordering::Relaxed) {
        match ws_read_frame_capped(&mut reader, MAX_WS_PHONE_VIDEO_BYTES) {
            Ok(WsFrame::Binary(bin)) => {
                if bin.len() > 10 && bin[0] == 0x01 {
                    let is_key = (bin[1] & 1) != 0;
                    let w = u16::from_le_bytes([bin[2], bin[3]]);
                    let h = u16::from_le_bytes([bin[4], bin[5]]);
                    let seq = u32::from_le_bytes([bin[6], bin[7], bin[8], bin[9]]);
                    crate::phone::on_app_video_frame(&raw_id, w, h, seq, is_key, &bin[10..]);
                }
            }
            Ok(WsFrame::Ping(p)) => {
                if let Ok(mut w) = writer.lock() {
                    let _ = ws_write_frame(&mut *w, 0x0A, &p);
                }
            }
            Ok(WsFrame::Pong) => {}
            Ok(WsFrame::Text(txt)) => {
                if json_str(&txt, "t").as_deref() == Some("phone_notice")
                    && let Some(msg) = json_str(&txt, "msg")
                {
                    crate::phone_viewer::set_notice(msg);
                }
            }
            Ok(WsFrame::Close) => {
                graceful_close = true;
                close_reason = "client closed".to_string();
                break;
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => {
                close_reason = e.to_string();
                break;
            }
        }
    }

    alive.store(false, Ordering::SeqCst);
    crate::phone::unregister_app_phone_session(&raw_id, sid, graceful_close);
    if let Some(h) = tx_handle {
        let _ = h.join();
    }
    let detail = if close_reason.is_empty() {
        String::new()
    } else {
        format!(", {close_reason}")
    };
    sink.log(if is_zh() {
        format!("[手机被控] 手机已断开连接 ({name}, {addr}{detail})")
    } else {
        format!("[Phone Host] Phone disconnected ({name}, {addr}{detail})")
    });
}

#[inline]
fn mtr<'a>(zh: bool, en: &'a str, cn: &'a str) -> &'a str {
    if zh { cn } else { en }
}

fn parse_mobile_lang_zh(json: &str) -> Option<bool> {
    let raw = json_str(json, "lang")?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "zh" | "zh-cn" | "cn" | "chinese" => Some(true),
        "en" | "en-us" | "english" => Some(false),
        _ => None,
    }
}

fn format_mobile_target_toast(
    zh: bool,
    next: TargetKind,
    active_dev: Option<&server::ConnectedDeviceInfo>,
) -> String {
    match next {
        TargetKind::Desktop => mtr(zh, "Switched to: Desktop", "已切换至：台式机 (Desktop)").to_string(),
        TargetKind::Laptop => {
            if let Some(dev) = active_dev {
                let tag = if dev.is_wan {
                    mtr(zh, "WAN", "公网")
                } else {
                    mtr(zh, "LAN", "局域网")
                };
                if zh {
                    format!("已切换至：{} ({tag})", dev.name)
                } else {
                    format!("Switched to: {} ({tag})", dev.name)
                }
            } else {
                mtr(zh, "Switched to: Laptop", "已切换至：笔记本 (Laptop)").to_string()
            }
        }
    }
}

fn maybe_warn_desktop_uipi(
    ok: bool,
    uipi_warned: &Arc<AtomicBool>,
    zh: bool,
    writer: &Arc<Mutex<TlsWriter>>,
) {
    if !ok && !uipi_warned.swap(true, Ordering::AcqRel) {
        let msg = mtr(
            zh,
            "⚠️ Desktop is locked or on an admin window: click 'Install System Service' once on Desktop RustKVM for lockscreen/UAC input",
            "⚠️ 台式机处于锁屏或管理员窗口：请在台式机 RustKVM 点「安装系统服务 (锁屏/管理员)」一次，即可永久免提权输入密码和解锁",
        );
        let _ = send_ws_text(
            writer,
            &format!("{{\"t\":\"toast\",\"msg\":\"{}\"}}", json_escape(msg)),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_mobile_binary_input(
    bin: &[u8],
    target: TargetKind,
    desktop_rect: &Arc<Mutex<VirtualScreen>>,
    writer: &Arc<Mutex<TlsWriter>>,
    uipi_warned: &Arc<AtomicBool>,
    session_zh: &Arc<AtomicBool>,
    voice_pcm_buf: &Arc<Mutex<Vec<u8>>>,
    sys_desktop: &Arc<service::SystemDesktopClient>,
) {
    if bin.is_empty() {
        return;
    }
    let zh = session_zh.load(Ordering::Acquire);
    match bin[0] {
        IN_MOUSE_REL if bin.len() >= 5 => {
            let dx = i16::from_le_bytes([bin[1], bin[2]]);
            let dy = i16::from_le_bytes([bin[3], bin[4]]);
            match target {
                TargetKind::Desktop => {
                    if !sys_desktop.mouse_rel(dx as i32, dy as i32) {
                        let _ = win32::sync_thread_to_input_desktop();
                        let ok = win32::send_mouse_rel_local(dx as i32, dy as i32);
                        maybe_warn_desktop_uipi(ok, uipi_warned, zh, writer);
                    }
                }
                TargetKind::Laptop => server::send_viewer_mouse_rel(dx, dy),
            }
        }
        IN_MOUSE_ABS if bin.len() >= 5 => {
            let nx = u16::from_le_bytes([bin[1], bin[2]]);
            let ny = u16::from_le_bytes([bin[3], bin[4]]);
            match target {
                TargetKind::Desktop => {
                    let rect = desktop_rect
                        .lock()
                        .map(|g| *g)
                        .unwrap_or_else(|_| win32::primary_screen());
                    if !sys_desktop.mouse_abs(nx, ny, rect) {
                        let _ = win32::sync_thread_to_input_desktop();
                        let ok = win32::send_mouse_abs_on_rect(nx, ny, rect, true);
                        maybe_warn_desktop_uipi(ok, uipi_warned, zh, writer);
                    }
                }
                // Always reliable=true on TCP so click coordinates strictly precede MouseButton!
                TargetKind::Laptop => server::send_viewer_mouse_abs(nx, ny, true),
            }
        }
        IN_MOUSE_BTN if bin.len() >= 3 => {
            let btn = match bin[1] {
                1 => MouseButton::Right,
                2 => MouseButton::Middle,
                _ => MouseButton::Left,
            };
            let down = bin[2] != 0;
            match target {
                TargetKind::Desktop => {
                    if !sys_desktop.mouse_btn(bin[1], down) {
                        let _ = win32::sync_thread_to_input_desktop();
                        let ok = win32::send_mouse_button_local(btn, down);
                        maybe_warn_desktop_uipi(ok, uipi_warned, zh, writer);
                    }
                }
                TargetKind::Laptop => server::send_viewer_mouse_button(btn, down),
            }
        }
        IN_MOUSE_WHEEL if bin.len() >= 4 => {
            let delta = i16::from_le_bytes([bin[1], bin[2]]);
            let horiz = bin[3] != 0;
            match target {
                TargetKind::Desktop => {
                    if !sys_desktop.mouse_wheel(delta, horiz) {
                        let _ = win32::sync_thread_to_input_desktop();
                        let ok = win32::send_mouse_wheel_local(delta, horiz);
                        maybe_warn_desktop_uipi(ok, uipi_warned, zh, writer);
                    }
                }
                TargetKind::Laptop => server::send_viewer_mouse_wheel(delta, horiz),
            }
        }
        IN_KEY if bin.len() >= 5 => {
            let vk = u16::from_le_bytes([bin[1], bin[2]]);
            let down = bin[3] != 0;
            let ext = bin[4] != 0;
            match target {
                TargetKind::Desktop => {
                    if !sys_desktop.key(vk, 0, down, ext) {
                        let _ = win32::sync_thread_to_input_desktop();
                        let ok = win32::send_key_local(vk, 0, down, ext);
                        maybe_warn_desktop_uipi(ok, uipi_warned, zh, writer);
                    }
                }
                TargetKind::Laptop => server::send_viewer_key(vk, 0, down, ext),
            }
        }
        IN_PING if bin.len() >= 9 => {
            let mut pong = [0u8; 9];
            pong[0] = WS_BIN_PONG;
            pong[1..9].copy_from_slice(&bin[1..9]);
            let _ = send_ws_bin(writer, &pong);
        }
        IN_VOICE_PCM if bin.len() > 1 => {
            if let Ok(mut buf) = voice_pcm_buf.lock() {
                let rem = MAX_VOICE_PCM_BYTES.saturating_sub(buf.len());
                if rem > 0 {
                    let take = (bin.len() - 1).min(rem);
                    buf.extend_from_slice(&bin[1..1 + take]);
                }
            }
        }
        _ => {}
    }
}

fn parse_optional_lease_id_hex(txt: &str) -> Result<u64, ()> {
    match json_str(txt, "lease_id") {
        None => Ok(0),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(0);
            }
            let hex = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(());
            }
            match u64::from_str_radix(hex, 16) {
                Ok(v) if v != 0 => Ok(v),
                _ => Err(()),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_mobile_json_control(
    txt: &str,
    allow_laptop: bool,
    target_mode: &Arc<AtomicU8>,
    monitor_idx: &Arc<AtomicU32>,
    quality_wire: &Arc<AtomicU8>,
    audio_enabled: &Arc<AtomicBool>,
    force_kf: &Arc<AtomicBool>,
    stream_gen: &Arc<AtomicU64>,
    writer: &Arc<Mutex<TlsWriter>>,
    sink: &EventSink,
    uipi_warned: &Arc<AtomicBool>,
    session_zh: &Arc<AtomicBool>,
    voice_pcm_buf: &Arc<Mutex<Vec<u8>>>,
    sys_desktop: &Arc<service::SystemDesktopClient>,
) {
    let Some(kind) = json_str(txt, "t") else {
        return;
    };
    let zh = session_zh.load(Ordering::Acquire);
    match kind.as_str() {
        "lang" => {
            if let Some(v) = json_str(txt, "v") {
                let next_zh = matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "zh" | "zh-cn" | "cn" | "chinese"
                );
                session_zh.store(next_zh, Ordering::Release);
            }
        }
        "target" => {
            if let Some(v) = json_str(txt, "v") {
                let next = if v == "laptop" && allow_laptop {
                    if let Some(dev_id) = json_str(txt, "device")
                        && !dev_id.trim().is_empty()
                    {
                        let _ = server::select_active_device(dev_id.trim());
                    }
                    TargetKind::Laptop
                } else {
                    TargetKind::Desktop
                };
                target_mode.store(next as u8, Ordering::Release);
                stream_gen.fetch_add(1, Ordering::AcqRel);
                force_kf.store(true, Ordering::Release);
                let snap = snapshot_mobile_devices(allow_laptop);
                let state_msg = format_state_frame(
                    "state",
                    next,
                    monitor_idx.load(Ordering::Acquire),
                    &snap,
                );
                let _ = send_ws_text(writer, &state_msg);
                let active_dev = server::active_device_info();
                let toast = format_mobile_target_toast(zh, next, active_dev.as_ref());
                let _ = send_ws_text(
                    writer,
                    &format!("{{\"t\":\"toast\",\"msg\":\"{}\"}}", json_escape(&toast)),
                );
            }
        }
        "select_device" => {
            if allow_laptop
                && let Some(dev_id) = json_str(txt, "id")
                && !dev_id.trim().is_empty()
            {
                if server::select_active_device(dev_id.trim()) {
                    target_mode.store(TargetKind::Laptop as u8, Ordering::Release);
                    stream_gen.fetch_add(1, Ordering::AcqRel);
                    force_kf.store(true, Ordering::Release);
                    let snap = snapshot_mobile_devices(allow_laptop);
                    let state_msg = format_state_frame(
                        "state",
                        TargetKind::Laptop,
                        monitor_idx.load(Ordering::Acquire),
                        &snap,
                    );
                    let _ = send_ws_text(writer, &state_msg);
                    if let Some(dev) = server::active_device_info() {
                        let toast = format_mobile_target_toast(zh, TargetKind::Laptop, Some(&dev));
                        let _ = send_ws_text(
                            writer,
                            &format!("{{\"t\":\"toast\",\"msg\":\"{}\"}}", json_escape(&toast)),
                        );
                    }
                } else {
                    let _ = send_ws_text(
                        writer,
                        &format!(
                            "{{\"t\":\"toast\",\"msg\":\"{}\"}}",
                            json_escape(mtr(zh, "Device is offline", "该设备已离线"))
                        ),
                    );
                }
            }
        }
        "wake_lan" => {
            sink.log(if is_zh() {
                "[手机公网] 收到手机端唤醒家里笔记本请求（LAN WoL / S0ix）..."
            } else {
                "[Mobile WAN] Phone requested home LAN laptop wake (WoL / S0ix)..."
            });
            let ok = server::trigger_lan_wol_only();
            let msg = if ok {
                mtr(
                    zh,
                    "Wake signal sent to home LAN laptop — it will appear once online...",
                    "已向家里局域网笔记本发送唤醒信号，上线后将自动出现在设备列表中...",
                )
            } else {
                mtr(
                    zh,
                    "Home laptop MAC not recorded yet — connect once on LAN first",
                    "未记录家里笔记本 MAC，请先在局域网连过一次笔记本",
                )
            };
            let _ = send_ws_text(
                writer,
                &format!("{{\"t\":\"toast\",\"msg\":\"{}\"}}", json_escape(msg)),
            );
        }
        "monitor" => {
            if let Some(i) = json_u32(txt, "i") {
                monitor_idx.store(i, Ordering::Release);
                stream_gen.fetch_add(1, Ordering::AcqRel);
                force_kf.store(true, Ordering::Release);
            }
        }
        "quality" => {
            if let Some(v) = json_str(txt, "v") {
                let q = quality_str_to_wire(&v);
                quality_wire.store(q, Ordering::Release);
                force_kf.store(true, Ordering::Release);
            }
        }
        "audio" => {
            if let Some(en) = json_bool(txt, "v") {
                audio_enabled.store(en, Ordering::Release);
            }
        }
        "keyframe" => {
            force_kf.store(true, Ordering::Release);
        }
        "text" => {
            if let Some(text) = json_str(txt, "v") {
                let target = TargetKind::from_u8(target_mode.load(Ordering::Acquire));
                match target {
                    TargetKind::Desktop => {
                        if !sys_desktop.text(&text) {
                            win32::wake_display_now();
                            let _ = win32::sync_thread_to_input_desktop();
                            let ok = win32::send_unicode_text(&text, true);
                            maybe_warn_desktop_uipi(ok, uipi_warned, zh, writer);
                        }
                    }
                    TargetKind::Laptop => {
                        server::send_viewer_text(text);
                    }
                }
            }
        }
        "sas" => {
            let target = TargetKind::from_u8(target_mode.load(Ordering::Acquire));
            match target {
                TargetKind::Desktop => {
                    if !sys_desktop.sas() {
                        win32::wake_display_now();
                        let _ = win32::sync_thread_to_input_desktop();
                        if !win32::trigger_secure_attention_sequence() {
                            let ok = win32::send_key_local(0x20, 0, true, false);
                            let _ = win32::send_key_local(0x20, 0, false, false);
                            maybe_warn_desktop_uipi(ok, uipi_warned, zh, writer);
                        }
                    }
                }
                TargetKind::Laptop => {
                    // Laptop's RustKVMService SYSTEM agent intercepts Ctrl+Alt+Del and invokes real SendSAS(0)!
                    server::send_viewer_key(win32::VK_LCONTROL, 0, true, false);
                    server::send_viewer_key(win32::VK_LMENU, 0, true, false);
                    server::send_viewer_key(0x2E, 0, true, true);
                    thread::sleep(Duration::from_millis(30));
                    server::send_viewer_key(0x2E, 0, false, true);
                    server::send_viewer_key(win32::VK_LMENU, 0, false, false);
                    server::send_viewer_key(win32::VK_LCONTROL, 0, false, false);
                }
            }
        }
        "combo" => {
            let keys = json_u16_array(txt, "keys");
            if !keys.is_empty() && keys.len() <= 6 {
                let target = TargetKind::from_u8(target_mode.load(Ordering::Acquire));
                match target {
                    TargetKind::Desktop => {
                        if !sys_desktop.combo(&keys) {
                            let mut ok = true;
                            for &vk in &keys {
                                let _ = win32::sync_thread_to_input_desktop();
                                ok &= win32::send_key_local(vk, 0, true, false);
                            }
                            thread::sleep(Duration::from_millis(25));
                            for &vk in keys.iter().rev() {
                                let _ = win32::sync_thread_to_input_desktop();
                                ok &= win32::send_key_local(vk, 0, false, false);
                            }
                            maybe_warn_desktop_uipi(ok, uipi_warned, zh, writer);
                        }
                    }
                    TargetKind::Laptop => {
                        for &vk in &keys {
                            server::send_viewer_key(vk, 0, true, false);
                        }
                        thread::sleep(Duration::from_millis(25));
                        for &vk in keys.iter().rev() {
                            server::send_viewer_key(vk, 0, false, false);
                        }
                    }
                }
            }
        }
        "wake_laptop" => {
            sink.log(if is_zh() {
                "[手机公网] 收到手机端唤醒笔记本请求（WoL + S0ix）..."
            } else {
                "[Mobile WAN] Phone requested Laptop Wake-on-LAN / S0ix wakeup..."
            });
            server::trigger_wake_from_viewer();
            let cfg = AppSettings::load();
            let _ = send_ws_text(
                writer,
                &format!(
                    "{{\"t\":\"toast\",\"msg\":\"{}\"}}",
                    json_escape(if cfg.wake_mac.trim().is_empty() && !server::is_client_connected() {
                        mtr(
                            zh,
                            "Laptop MAC not recorded yet — connect once on LAN first",
                            "未记录笔记本 MAC，请先在局域网连过一次笔记本",
                        )
                    } else {
                        mtr(
                            zh,
                            "Wake signal sent — waiting for laptop to come online...",
                            "已发送唤醒信号，正在等待笔记本上线...",
                        )
                    })
                ),
            );
        }
        "blank_laptop" => {
            if let Some(en) = json_bool(txt, "v") {
                let _ = server::set_laptop_blanked(en);
            }
        }
        "reverse_revoke" => {
            let Ok(expected_lease_id) = parse_optional_lease_id_hex(txt) else {
                let msg = mtr(
                    zh,
                    "Invalid reverse-control lease identifier",
                    "反向控制租约编号格式无效",
                );
                let _ = send_ws_text(
                    writer,
                    &format!("{{\"t\":\"toast\",\"msg\":\"{}\"}}", json_escape(msg)),
                );
                return;
            };
            let reclaimed =
                server::reverse_revoke_lease(expected_lease_id, REV_REASON_REVOKED_BY_MOBILE);
            sink.log(if is_zh() {
                if reclaimed {
                    "[手机公网] 已按手机端指令强制收回台式机控制权".to_string()
                } else {
                    "[手机公网] 收到手机端收回台式机控制权请求（无匹配的进行中反向控制）"
                        .to_string()
                }
            } else if reclaimed {
                "[Mobile WAN] Reclaimed desktop control per mobile force-revoke command".to_string()
            } else {
                "[Mobile WAN] Mobile requested desktop control reclaim (no matching active reverse session)"
                    .to_string()
            });
            let snap = snapshot_mobile_devices(allow_laptop);
            let state_msg = format_state_frame(
                "state",
                TargetKind::from_u8(target_mode.load(Ordering::Acquire)),
                monitor_idx.load(Ordering::Acquire),
                &snap,
            );
            let _ = send_ws_text(writer, &state_msg);
            let msg = if reclaimed {
                mtr(zh, "Desktop control reclaimed", "已强制收回台式机控制权")
            } else {
                mtr(
                    zh,
                    "No matching active reverse control session",
                    "当前无匹配的反向控制会话",
                )
            };
            let _ = send_ws_text(
                writer,
                &format!("{{\"t\":\"toast\",\"msg\":\"{}\"}}", json_escape(msg)),
            );
        }
        "voice_mode" => {
            if let Some(v) = json_str(txt, "v") {
                let next_mode = VoiceAsrMode::parse(&v);
                crate::config::set_current_voice_asr_mode(next_mode);
                let mut saved = AppSettings::load();
                saved.voice_asr_mode = next_mode;
                let _ = saved.save();
                if next_mode == VoiceAsrMode::Pc && crate::asr::is_pack_installed() {
                    crate::asr::prewarm_async();
                } else if next_mode != VoiceAsrMode::Pc {
                    crate::asr::unload_engine();
                }
                crate::gui::notify_settings_synced();
                let snap = snapshot_mobile_devices(allow_laptop);
                let state_msg = format_state_frame(
                    "state",
                    TargetKind::from_u8(target_mode.load(Ordering::Acquire)),
                    monitor_idx.load(Ordering::Acquire),
                    &snap,
                );
                let _ = send_ws_text(writer, &state_msg);
            }
        }
        "voice_start" => {
            if let Ok(mut buf) = voice_pcm_buf.lock() {
                buf.clear();
            }
        }
        "voice_cancel" => {
            if let Ok(mut buf) = voice_pcm_buf.lock() {
                buf.clear();
            }
        }
        "voice_stop" => {
            let pcm = voice_pcm_buf
                .lock()
                .map(|mut b| std::mem::take(&mut *b))
                .unwrap_or_default();
            let w_c = Arc::clone(writer);
            let sink_c = sink.clone();
            let _ = thread::Builder::new()
                .name("mobile-asr".into())
                .spawn(move || {
                    let t0 = Instant::now();
                    match crate::asr::transcribe_pcm16_le_16k(&pcm) {
                        Ok(text) => {
                            let ms = t0.elapsed().as_millis();
                            let trimmed = text.trim();
                            if !trimmed.is_empty() {
                                sink_c.log(format!("[手机语音] ✓ 本地识别 ({ms}ms): {trimmed}"));
                            }
                            let _ = send_ws_text(
                                &w_c,
                                &format!(
                                    "{{\"t\":\"voice_text\",\"v\":\"{}\"}}",
                                    json_escape(trimmed)
                                ),
                            );
                        }
                        Err(e) => {
                            sink_c.log(format!("[手机语音] 识别失败: {e}"));
                            let _ = send_ws_text(
                                &w_c,
                                &format!(
                                    "{{\"t\":\"voice_err\",\"msg\":\"{}\"}}",
                                    json_escape(&e)
                                ),
                            );
                        }
                    }
                });
        }
        _ => {}
    }
}

// ---- Pure-Rust SHA-1 & Base64 (RFC 6455 Sec-WebSocket-Accept) ----

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let rem = data.len() % 64;
    let pad = if rem < 56 { 56 - rem } else { 120 - rem };
    let mut buf = Vec::with_capacity(data.len() + pad + 8);
    buf.extend_from_slice(data);
    buf.push(0x80);
    buf.resize(buf.len() + pad - 1, 0);
    buf.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in buf.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let v = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((v >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((v >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((v >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(v & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn compute_ws_accept(client_key: &str) -> String {
    let mut combined = String::with_capacity(client_key.len() + WEBSOCKET_GUID.len());
    combined.push_str(client_key.trim());
    combined.push_str(WEBSOCKET_GUID);
    base64_encode(&sha1(combined.as_bytes()))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

// ---- Lightweight Zero-Dependency JSON Helpers ----

pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
fn format_devices_json(devices: &[server::ConnectedDeviceInfo]) -> String {
    let mut out = String::with_capacity(devices.len() * 64 + 2);
    out.push('[');
    for (idx, dev) in devices.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"id\":\"{}\",\"name\":\"{}\",\"wan\":{},\"blanked\":{}}}",
            json_escape(&dev.id),
            json_escape(&dev.name),
            dev.is_wan,
            dev.blanked
        ));
    }
    out.push(']');
    out
}

fn power_state_str(code: u8) -> &'static str {
    match code {
        POWER_STATE_AWAKE => "awake",
        POWER_STATE_DISPLAY_OFF => "display_off",
        POWER_STATE_SLEEPING => "sleeping",
        _ => "offline",
    }
}

fn format_device_cards_json(cards: &[server::DeviceCardInfo]) -> String {
    let mut out = String::with_capacity(cards.len() * 144 + 2);
    out.push('[');
    let mut first = true;
    for card in cards {
        if !card.online {
            continue;
        }
        if !first {
            out.push(',');
        }
        first = false;
        let rtt = match card.rtt_ms {
            Some(ms) => ms.to_string(),
            None => "null".to_string(),
        };
        out.push_str(&format!(
            "{{\"id\":\"{}\",\"name\":\"{}\",\"alias\":\"{}\",\"wan\":{},\"blanked\":{},\"power_state\":\"{}\",\"rtt_ms\":{},\"hotkey_slot\":{},\"reverse_controlling\":{}}}",
            json_escape(&card.id),
            json_escape(&card.name),
            json_escape(&card.alias),
            card.is_wan,
            card.blanked,
            power_state_str(card.power_state),
            rtt,
            card.hotkey_slot,
            card.reverse_controlling
        ));
    }
    out.push(']');
    out
}

fn format_reverse_control_json(summary: &server::MobileReverseSummary) -> String {
    format!(
        "{{\"active\":{},\"lease_id\":\"{}\",\"controller_id\":\"{}\",\"controller_name\":\"{}\",\"mode\":\"{}\",\"pending_count\":{}}}",
        summary.active,
        json_escape(&summary.lease_id_hex),
        json_escape(&summary.controller_id),
        json_escape(&summary.controller_name),
        json_escape(summary.mode),
        summary.pending_count
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MobileLaptopVideoDetach {
    StopStream {
        device_id: String,
    },
    RestoreDesktopViewer {
        device_id: String,
        max_fps: u8,
        quality: u8,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MobileLaptopDetachPlan {
    video: Option<MobileLaptopVideoDetach>,
    revoke_audio_device: Option<String>,
}

/// Plan exact per-device video teardown/handback and unconditional mobile audio revocation
/// when Mobile switches to another laptop, switches back to Desktop, or disconnects.
///
/// Key invariants (Codex P1-15 & P1-16):
/// - Video teardown/handback MUST target the exact `laptop_stream_device` originally subscribed
///   by this mobile session (NEVER query whatever device happens to be active now!).
///   - If Desktop has an open forward viewer for that exact `dev_id` -> hand back THAT device's
///     own `stream_fps_for_device(dev_id)` & `quality_for_device(dev_id)` with remote cursor hidden.
///   - Otherwise (even if Desktop has forward viewers open for OTHER laptops!) -> stop `dev_id`.
/// - Audio revocation MUST ALWAYS target the exact `laptop_audio_device` originally enabled by
///   this mobile session regardless of whether Desktop's viewer is open or muted: `server.rs`
///   tracks `desktop_audio_sid` and `mobile_audio_sid` independently and computes remote capture
///   as their logical OR, so revoking mobile demand stops capture when Desktop is muted while
///   leaving an unmuted Desktop viewer untouched.
fn decide_mobile_laptop_detach(
    laptop_stream_device: Option<&str>,
    laptop_audio_device: Option<&str>,
    is_viewer_open_for: impl FnOnce(&str) -> bool,
    stream_fps_for_device: impl FnOnce(&str) -> u8,
    quality_for_device: impl FnOnce(&str) -> u8,
) -> MobileLaptopDetachPlan {
    let video = laptop_stream_device
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(|dev_id| {
            if is_viewer_open_for(dev_id) {
                let max_fps = stream_fps_for_device(dev_id).clamp(15, 240);
                let quality = quality_for_device(dev_id);
                MobileLaptopVideoDetach::RestoreDesktopViewer {
                    device_id: dev_id.to_string(),
                    max_fps,
                    quality,
                }
            } else {
                MobileLaptopVideoDetach::StopStream {
                    device_id: dev_id.to_string(),
                }
            }
        });
    let revoke_audio_device = laptop_audio_device
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string);
    MobileLaptopDetachPlan {
        video,
        revoke_audio_device,
    }
}

fn detach_mobile_laptop_stream_and_audio(
    laptop_stream_device: &mut Option<String>,
    laptop_audio_device: &mut Option<String>,
) {
    let prev_video_dev = laptop_stream_device.take();
    let prev_audio_dev = laptop_audio_device.take();
    if prev_video_dev.is_none() && prev_audio_dev.is_none() {
        return;
    }
    let plan = decide_mobile_laptop_detach(
        prev_video_dev.as_deref(),
        prev_audio_dev.as_deref(),
        viewer::is_forward_viewer_open_for,
        viewer::stream_fps_for_device,
        viewer::quality_for_device,
    );
    match plan.video {
        Some(MobileLaptopVideoDetach::StopStream { device_id }) => {
            let _ = server::request_screen_stream_for_device_source(
                &device_id,
                false,
                60,
                false,
                viewer::quality_for_device(&device_id),
                false,
            );
        }
        Some(MobileLaptopVideoDetach::RestoreDesktopViewer {
            device_id,
            max_fps,
            quality,
        }) => {
            let _ = server::request_screen_stream_for_device_source(
                &device_id,
                true,
                max_fps,
                true,
                quality,
                true,
            );
        }
        None => {}
    }
    if let Some(audio_dev_id) = plan.revoke_audio_device {
        let _ = server::set_mobile_laptop_audio_for_device(&audio_dev_id, false);
    }
}

struct MobileDeviceSnapshot {
    online: bool,
    blanked: bool,
    active_id: String,
    can_wake_lan: bool,
    devices_json: String,
    reverse_json: String,
}

fn snapshot_mobile_devices(allow_laptop: bool) -> MobileDeviceSnapshot {
    let reverse_json = format_reverse_control_json(&server::reverse_summary_for_mobile());
    if !allow_laptop {
        return MobileDeviceSnapshot {
            online: false,
            blanked: false,
            active_id: String::new(),
            can_wake_lan: false,
            devices_json: "[]".to_string(),
            reverse_json,
        };
    }
    let cards = server::device_cards();
    let online = cards.iter().any(|c| c.online);
    let active_id = cards
        .iter()
        .find(|c| c.online && c.active)
        .map(|c| c.id.clone())
        .or_else(|| server::active_device_info().map(|d| d.id))
        .unwrap_or_default();
    MobileDeviceSnapshot {
        online,
        blanked: server::is_laptop_blanked(),
        active_id,
        can_wake_lan: server::can_wake_lan_device(),
        devices_json: format_device_cards_json(&cards),
        reverse_json,
    }
}

fn format_state_frame(
    kind: &str,
    target: TargetKind,
    monitor: u32,
    snap: &MobileDeviceSnapshot,
) -> String {
    let voice_mode = crate::config::current_voice_asr_mode().as_str();
    let asr_ready = crate::asr::is_pack_installed();
    format!(
        "{{\"t\":\"{kind}\",\"target\":\"{}\",\"laptop\":{},\"laptop_blanked\":{},\"active_device\":\"{}\",\"can_wake_lan\":{},\"devices\":{},\"reverse_control\":{},\"monitor\":{},\"monitors\":{},\"voice_mode\":\"{voice_mode}\",\"asr_ready\":{asr_ready}}}",
        target.as_str(),
        snap.online,
        snap.blanked,
        json_escape(&snap.active_id),
        snap.can_wake_lan,
        snap.devices_json,
        snap.reverse_json,
        monitor,
        monitors_json()
    )
}

fn find_json_value_start<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut rest = json;
    while let Some(pos) = rest.find(&needle) {
        let after_key = rest[pos + needle.len()..].trim_start();
        if let Some(after_colon) = after_key.strip_prefix(':') {
            return Some(after_colon.trim_start());
        }
        rest = &rest[pos + needle.len()..];
    }
    None
}

pub(crate) fn json_str(json: &str, key: &str) -> Option<String> {
    let v = find_json_value_start(json, key)?;
    let mut chars = v.chars();
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => {
                let esc = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000C}'),
                    'u' => {
                        let mut hex = String::with_capacity(4);
                        for _ in 0..4 {
                            hex.push(chars.next()?);
                        }
                        if let Ok(code) = u16::from_str_radix(&hex, 16) {
                            if let Some(c) = char::from_u32(code as u32) {
                                out.push(c);
                            }
                        }
                    }
                    other => out.push(other),
                }
            }
            c => out.push(c),
        }
    }
    None
}

pub(crate) fn json_bool(json: &str, key: &str) -> Option<bool> {
    let v = find_json_value_start(json, key)?;
    if v.starts_with("true") {
        Some(true)
    } else if v.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

pub(crate) fn json_u32(json: &str, key: &str) -> Option<u32> {
    let v = find_json_value_start(json, key)?;
    let digits: String = v.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn json_u16_array(json: &str, key: &str) -> Vec<u16> {
    let Some(v) = find_json_value_start(json, key) else {
        return Vec::new();
    };
    let Some(inner) = v.strip_prefix('[').and_then(|s| s.split(']').next()) else {
        return Vec::new();
    };
    inner
        .split(',')
        .filter_map(|p| p.trim().parse::<u16>().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc6455_websocket_accept_vector() {
        // Official RFC 6455 Section 1.3 test vector
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn test_json_helpers_unicode_and_arrays() {
        let j = r#"{"t":"text","v":"你好 \"世界\" \\ \u4e2d","ok":true,"i":2,"keys":[17, 16, 27]}"#;
        assert_eq!(json_str(j, "t").as_deref(), Some("text"));
        assert_eq!(json_str(j, "v").as_deref(), Some("你好 \"世界\" \\ 中"));
        assert_eq!(json_bool(j, "ok"), Some(true));
        assert_eq!(json_u32(j, "i"), Some(2));
        assert_eq!(json_u16_array(j, "keys"), vec![17, 16, 27]);
    }

    #[test]
    fn test_audio_48k_stereo_to_24k_mono_downsample() {
        // 2 stereo frames of (1000, 3000) and (2000, 2000) -> average = 2000
        let mut pcm = Vec::new();
        for s in [1000i16, 3000, 2000, 2000, -4000, -4000, -4000, -4000] {
            pcm.extend_from_slice(&s.to_le_bytes());
        }
        let mut out = Vec::new();
        downsample_48k_stereo_to_24k_mono(&pcm, &mut out);
        assert_eq!(out.len(), 4);
        assert_eq!(i16::from_le_bytes([out[0], out[1]]), 2000);
        assert_eq!(i16::from_le_bytes([out[2], out[3]]), -4000);
    }

    #[test]
    fn test_auth_rate_limiter_lockout_and_clear() {
        let rl = AuthRateLimiter::new();
        let ip = IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40));
        assert!(rl.check_blocked(ip).is_none());
        for _ in 0..4 {
            assert!(!rl.record_failure(ip));
            assert!(rl.check_blocked(ip).is_none());
        }
        assert!(rl.record_failure(ip));
        assert!(rl.check_blocked(ip).is_some());
        rl.record_success(ip);
        assert!(rl.check_blocked(ip).is_none());
    }

    #[test]
    fn test_mobile_portal_live_https_and_http_redirect() {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let run_curl = |args: &[&str]| {
            Command::new("curl.exe")
                .creation_flags(CREATE_NO_WINDOW)
                .args(args)
                .output()
                .expect("invoke curl.exe")
        };

        // Pick an ephemeral unused TCP port
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let shutdown = Arc::new(AtomicBool::new(false));
        let h = spawn_mobile_portal(
            MobileConfig {
                port,
                secret: "test-mobile-secret-99".to_string(),
                wan_host: "localhost".to_string(),
                ddns_token: String::new(),
                cert_password: String::new(),
                allow_laptop_bridge: false,
            },
            Arc::clone(&shutdown),
            EventSink::cli(),
        )
        .expect("spawn mobile portal");

        // Wait briefly for TLS cert load & listener bind
        thread::sleep(Duration::from_millis(250));

        // 1. HTTPS GET / returns Mobile PWA HTML
        let out_html = run_curl(&[
            "-skS",
            "--noproxy",
            "*",
            "--max-time",
            "5",
            &format!("https://127.0.0.1:{port}/"),
        ]);
        assert!(
            out_html.status.success(),
            "HTTPS GET / failed ({:?}): {}",
            out_html.status.code(),
            String::from_utf8_lossy(&out_html.stderr)
        );
        let body = String::from_utf8_lossy(&out_html.stdout);
        assert!(body.contains("RustKVM Remote Control"));
        assert!(body.contains("RustKVM 公网直连"));
        assert!(body.contains("VideoDecoder"));

        // 2. HTTPS GET /manifest.json returns valid PWA manifest
        let out_man = run_curl(&[
            "-skS",
            "--noproxy",
            "*",
            "--max-time",
            "5",
            &format!("https://127.0.0.1:{port}/manifest.json"),
        ]);
        assert!(
            out_man.status.success(),
            "HTTPS GET /manifest.json failed ({:?}): {}",
            out_man.status.code(),
            String::from_utf8_lossy(&out_man.stderr)
        );
        assert!(String::from_utf8_lossy(&out_man.stdout).contains("\"standalone\""));

        // 3. Plain HTTP GET / redirects 301 -> https://
        let out_redir = run_curl(&[
            "-sSI",
            "--noproxy",
            "*",
            "--max-time",
            "5",
            &format!("http://127.0.0.1:{port}/"),
        ]);
        assert!(
            out_redir.status.success(),
            "HTTP redirect failed ({:?}): {}",
            out_redir.status.code(),
            String::from_utf8_lossy(&out_redir.stderr)
        );
        let hdrs = String::from_utf8_lossy(&out_redir.stdout);
        assert!(hdrs.contains("301 Moved Permanently"), "expected 301, got: {hdrs}");
        assert!(hdrs.contains(&format!("Location: https://127.0.0.1:{port}/")));

        // 4. Plain HTTP GET /ca.cer downloads DER X.509 cert directly
        let out_cer = run_curl(&[
            "-sS",
            "--noproxy",
            "*",
            "--max-time",
            "5",
            &format!("http://127.0.0.1:{port}/ca.cer"),
        ]);
        assert!(
            out_cer.status.success(),
            "HTTP GET /ca.cer failed ({:?}): {}",
            out_cer.status.code(),
            String::from_utf8_lossy(&out_cer.stderr)
        );
        assert!(out_cer.stdout.len() > 200);
        assert_eq!(out_cer.stdout[0], 0x30, "expected ASN.1 DER SEQUENCE tag 0x30");

        // 5. Multi-monitor DXGI output enumeration finds at least 1 primary display
        let mons = enumerate_dxgi_outputs();
        assert!(!mons.is_empty(), "expected at least 1 DXGI display output");
        assert!(mons[0].is_primary);

        shutdown.store(true, Ordering::SeqCst);
        let _ = h.join();
    }

    #[test]
    fn test_format_devices_json_and_escaping() {
        assert_eq!(format_devices_json(&[]), "[]");

        let one = vec![server::ConnectedDeviceInfo {
            id: "dev-lan-1".to_string(),
            name: "外星人".to_string(),
            peer: "192.168.1.20:50000".to_string(),
            is_wan: false,
            blanked: false,
            power_state: 0,
            active: true,
        }];
        assert_eq!(
            format_devices_json(&one),
            "[{\"id\":\"dev-lan-1\",\"name\":\"外星人\",\"wan\":false,\"blanked\":false}]"
        );

        let two = vec![
            one[0].clone(),
            server::ConnectedDeviceInfo {
                id: "dev-wan-2".to_string(),
                name: "办公本 \"Pro\" \\ 2".to_string(),
                peer: "1.2.3.4:50001".to_string(),
                is_wan: true,
                blanked: true,
                power_state: 0,
                active: false,
            },
        ];
        assert_eq!(
            format_devices_json(&two),
            "[{\"id\":\"dev-lan-1\",\"name\":\"外星人\",\"wan\":false,\"blanked\":false},{\"id\":\"dev-wan-2\",\"name\":\"办公本 \\\"Pro\\\" \\\\ 2\",\"wan\":true,\"blanked\":true}]"
        );
    }

    #[test]
    fn test_port_24812_rkvm_mux_and_malformed_r_close() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let rkvm_hits = Arc::new(AtomicU32::new(0));
        let rkvm_hits_srv = Arc::clone(&rkvm_hits);
        let srv = thread::spawn(move || {
            for _ in 0..3 {
                let (stream, addr) = listener.accept().expect("accept");
                let hits = Arc::clone(&rkvm_hits_srv);
                let _ = route_port_24812_stream(stream, addr, b"CERT", move |mut s, _a| {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let _ = s.write_all(b"OK_RKVM");
                    let _ = s.flush();
                });
            }
        });

        // (a) Valid b"RKVM" prelude routes into RKVM handler callback
        {
            let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect rkvm");
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(b"RKVM").unwrap();
            s.flush().unwrap();
            let mut resp = [0u8; 7];
            s.read_exact(&mut resp).expect("read rkvm ack");
            assert_eq!(&resp, b"OK_RKVM");
        }

        // (b) Malformed 'R' prelude (b"RXYZ") closes silently with 0 bytes returned (no HTTP 301)
        {
            let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect rxyz");
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(b"RXYZ").unwrap();
            s.flush().unwrap();
            let mut buf = Vec::new();
            let n = s.read_to_end(&mut buf).expect("read eof on malformed R");
            assert_eq!(n, 0, "malformed R prelude must close silently, got: {:?}", buf);
        }

        // (c) Plain HTTP GET still receives 301 redirect
        {
            let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect http");
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            s.flush().unwrap();
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            let txt = String::from_utf8_lossy(&buf);
            assert!(
                txt.contains("301 Moved Permanently") && txt.contains("Location: https://x/health"),
                "expected HTTP 301 redirect, got: {txt}"
            );
        }

        srv.join().expect("server thread");
        assert_eq!(rkvm_hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_mobile_lang_parsing_and_bilingual_toasts() {
        assert_eq!(parse_mobile_lang_zh("{\"t\":\"auth\",\"mac\":\"ab\"}"), None);
        assert_eq!(
            parse_mobile_lang_zh("{\"t\":\"auth\",\"mac\":\"ab\",\"lang\":\"en\"}"),
            Some(false)
        );
        assert_eq!(
            parse_mobile_lang_zh("{\"t\":\"auth\",\"mac\":\"ab\",\"lang\":\"zh\"}"),
            Some(true)
        );

        let wan_dev = server::ConnectedDeviceInfo {
            id: "wan-1".to_string(),
            name: "OfficeBook".to_string(),
            peer: "1.2.3.4:50000".to_string(),
            is_wan: true,
            blanked: false,
            power_state: 0,
            active: true,
        };
        assert_eq!(
            format_mobile_target_toast(false, TargetKind::Desktop, None),
            "Switched to: Desktop"
        );
        assert_eq!(
            format_mobile_target_toast(true, TargetKind::Desktop, None),
            "已切换至：台式机 (Desktop)"
        );
        assert_eq!(
            format_mobile_target_toast(false, TargetKind::Laptop, Some(&wan_dev)),
            "Switched to: OfficeBook (WAN)"
        );
        assert_eq!(
            format_mobile_target_toast(true, TargetKind::Laptop, Some(&wan_dev)),
            "已切换至：OfficeBook (公网)"
        );
    }

    #[test]
    fn test_ws_read_frame_capped_large_video_idr_and_partial_timeout() {
        // Masked 512 KB binary frame (simulating high-res phone H.264 IDR > old 256 KB cap)
        let payload_len = 512 * 1024;
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut wire = Vec::with_capacity(14 + payload_len);
        wire.push(0x82); // FIN + Binary
        wire.push(0x80 | 127); // Masked + 64-bit length
        wire.extend_from_slice(&(payload_len as u64).to_be_bytes());
        wire.extend_from_slice(&mask);
        for i in 0..payload_len {
            let plain = (i & 0xFF) as u8;
            wire.push(plain ^ mask[i & 3]);
        }

        // Old 256 KB cap rejects it (proving why high-res phone IDR used to disconnect)
        assert!(ws_read_frame(&mut &wire[..]).is_err());

        // Chunked reader injecting a transient TimedOut mid-frame must still reassemble cleanly
        struct FlakyReader {
            data: Vec<u8>,
            pos: usize,
            reads: usize,
        }
        impl Read for FlakyReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.reads += 1;
                if self.reads == 4 {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "mid-frame timeout"));
                }
                let rem = self.data.len().saturating_sub(self.pos);
                let take = rem.min(buf.len()).min(16384);
                buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
                self.pos += take;
                Ok(take)
            }
        }

        let mut fr = FlakyReader {
            data: wire,
            pos: 0,
            reads: 0,
        };
        match ws_read_frame_capped(&mut fr, MAX_WS_PHONE_VIDEO_BYTES).expect("read 512KB frame") {
            WsFrame::Binary(got) => {
                assert_eq!(got.len(), payload_len);
                assert_eq!(got[0], 0);
                assert_eq!(got[12345], (12345 & 0xFF) as u8);
                assert_eq!(got[payload_len - 1], ((payload_len - 1) & 0xFF) as u8);
            }
            _ => panic!("expected binary frame"),
        }
    }

    #[test]
    fn test_format_device_cards_json_and_reverse_control_state_frame() {
        use crate::config::ReverseMode;

        let cards = vec![
            server::DeviceCardInfo {
                id: "lap-lan-1".to_string(),
                name: "Workstation-A".to_string(),
                alias: "游戏本 \"主\"".to_string(),
                peer: "192.168.1.50:51000".to_string(),
                is_wan: false,
                online: true,
                active: true,
                power_state: POWER_STATE_AWAKE,
                blanked: false,
                rtt_ms: Some(2),
                can_wake: true,
                edge: None,
                edge_order: 0,
                hotkey_slot: 1,
                trusted_reverse: true,
                trusted_reverse_scope: ReverseMode::InputAndScreen,
                reverse_capable: true,
                reverse_controlling: true,
                quality: None,
                audio: None,
            },
            server::DeviceCardInfo {
                id: "lap-offline".to_string(),
                name: "OfflineBook".to_string(),
                alias: "离线本".to_string(),
                peer: String::new(),
                is_wan: false,
                online: false,
                active: false,
                power_state: POWER_STATE_SLEEPING,
                blanked: false,
                rtt_ms: None,
                can_wake: true,
                edge: None,
                edge_order: 1,
                hotkey_slot: 2,
                trusted_reverse: false,
                trusted_reverse_scope: ReverseMode::InputOnly,
                reverse_capable: false,
                reverse_controlling: false,
                quality: None,
                audio: None,
            },
            server::DeviceCardInfo {
                id: "lap-wan-2".to_string(),
                name: "Office\\Pro".to_string(),
                alias: String::new(),
                peer: "1.2.3.4:52000".to_string(),
                is_wan: true,
                online: true,
                active: false,
                power_state: POWER_STATE_DISPLAY_OFF,
                blanked: true,
                rtt_ms: None,
                can_wake: false,
                edge: None,
                edge_order: 2,
                hotkey_slot: 3,
                trusted_reverse: false,
                trusted_reverse_scope: ReverseMode::InputOnly,
                reverse_capable: true,
                reverse_controlling: false,
                quality: None,
                audio: None,
            },
        ];

        let devices_json = format_device_cards_json(&cards);
        assert_eq!(
            devices_json,
            concat!(
                "[{\"id\":\"lap-lan-1\",\"name\":\"Workstation-A\",\"alias\":\"游戏本 \\\"主\\\"\",",
                "\"wan\":false,\"blanked\":false,\"power_state\":\"awake\",\"rtt_ms\":2,",
                "\"hotkey_slot\":1,\"reverse_controlling\":true},",
                "{\"id\":\"lap-wan-2\",\"name\":\"Office\\\\Pro\",\"alias\":\"\",",
                "\"wan\":true,\"blanked\":true,\"power_state\":\"display_off\",\"rtt_ms\":null,",
                "\"hotkey_slot\":3,\"reverse_controlling\":false}]"
            )
        );
        assert!(!devices_json.contains("lap-offline"));
        assert_eq!(power_state_str(POWER_STATE_SLEEPING), "sleeping");
        assert_eq!(power_state_str(99), "offline");

        let idle_rev = server::MobileReverseSummary {
            active: false,
            lease_id_hex: String::new(),
            controller_id: String::new(),
            controller_name: String::new(),
            mode: "none",
            pending_count: 1,
        };
        assert_eq!(
            format_reverse_control_json(&idle_rev),
            "{\"active\":false,\"lease_id\":\"\",\"controller_id\":\"\",\"controller_name\":\"\",\"mode\":\"none\",\"pending_count\":1}"
        );

        let active_rev = server::MobileReverseSummary {
            active: true,
            lease_id_hex: "0011223344556677".to_string(),
            controller_id: "lap-lan-1".to_string(),
            controller_name: "游戏本 \"主\"".to_string(),
            mode: "input_and_screen",
            pending_count: 0,
        };
        let rev_json = format_reverse_control_json(&active_rev);
        assert_eq!(
            rev_json,
            "{\"active\":true,\"lease_id\":\"0011223344556677\",\"controller_id\":\"lap-lan-1\",\"controller_name\":\"游戏本 \\\"主\\\"\",\"mode\":\"input_and_screen\",\"pending_count\":0}"
        );

        let snap = MobileDeviceSnapshot {
            online: true,
            blanked: false,
            active_id: "lap-lan-1".to_string(),
            can_wake_lan: true,
            devices_json: devices_json.clone(),
            reverse_json: rev_json.clone(),
        };
        let state_frame = format_state_frame("state", TargetKind::Desktop, 0, &snap);
        assert!(state_frame.contains("\"t\":\"state\""));
        assert!(state_frame.contains(&format!("\"devices\":{devices_json}")));
        assert!(state_frame.contains(&format!("\"reverse_control\":{rev_json}")));
        assert_eq!(json_str(&state_frame, "active_device").as_deref(), Some("lap-lan-1"));
        assert_eq!(json_str(&state_frame, "lease_id").as_deref(), Some("0011223344556677"));
        assert_eq!(json_str(&state_frame, "mode").as_deref(), Some("input_and_screen"));

        // Optional lease_id parser for precise vs emergency mobile revoke
        assert_eq!(parse_optional_lease_id_hex("{\"t\":\"reverse_revoke\"}"), Ok(0));
        assert_eq!(
            parse_optional_lease_id_hex("{\"t\":\"reverse_revoke\",\"lease_id\":\"\"}"),
            Ok(0)
        );
        assert_eq!(
            parse_optional_lease_id_hex(
                "{\"t\":\"reverse_revoke\",\"lease_id\":\"0011223344556677\"}"
            ),
            Ok(0x0011_2233_4455_6677)
        );
        assert_eq!(
            parse_optional_lease_id_hex("{\"t\":\"reverse_revoke\",\"lease_id\":\"0x1a2B\"}"),
            Ok(0x1a2b)
        );
        assert!(parse_optional_lease_id_hex("{\"t\":\"reverse_revoke\",\"lease_id\":\"0\"}").is_err());
        assert!(
            parse_optional_lease_id_hex("{\"t\":\"reverse_revoke\",\"lease_id\":\"0000000000000000\"}")
                .is_err()
        );
        assert!(
            parse_optional_lease_id_hex("{\"t\":\"reverse_revoke\",\"lease_id\":\"not-hex!\"}")
                .is_err()
        );
        assert!(
            parse_optional_lease_id_hex(
                "{\"t\":\"reverse_revoke\",\"lease_id\":\"1234567890abcdef0\"}"
            )
            .is_err()
        );
    }

    #[test]
    fn test_decide_mobile_laptop_detach_per_device_multi_window() {
        let fps_for = |id: &str| match id {
            "lap-a" => 144,
            "lap-b" => 60,
            "lap-zero" => 0,
            _ => 120,
        };
        let quality_for = |id: &str| match id {
            "lap-a" => 3, // Native
            "lap-b" => 1, // Compact
            _ => 2,
        };

        // 1. Desktop has an independent forward viewer open ONLY for laptop B.
        // Mobile was bound to laptop A (video + audio) and switches to B / Desktop:
        // - MUST target bound "lap-a" (StopStream), NEVER touch B!
        // - MUST unconditionally revoke mobile audio demand for "lap-a".
        let only_b_open = |id: &str| id == "lap-b";
        assert_eq!(
            decide_mobile_laptop_detach(
                Some("lap-a"),
                Some("lap-a"),
                only_b_open,
                fps_for,
                quality_for,
            ),
            MobileLaptopDetachPlan {
                video: Some(MobileLaptopVideoDetach::StopStream {
                    device_id: "lap-a".to_string(),
                }),
                revoke_audio_device: Some("lap-a".to_string()),
            }
        );

        // 2. Desktop has a MUTED forward viewer open for laptop B (60Hz / quality 1),
        // while laptop A has an open viewer (144Hz / quality 3).
        // Mobile exits after watching & listening to laptop B:
        // - Video restores B's OWN per-device FPS (60) and quality (1), NOT A's (144/3)!
        // - Audio MUST STILL unconditionally revoke mobile demand for "lap-b" (Codex P1-16),
        //   so server.rs stops remote capture when Desktop's B window is muted while keeping
        //   remote capture running if Desktop's B window is unmuted.
        let a_and_b_open = |id: &str| id == "lap-a" || id == "lap-b";
        assert_eq!(
            decide_mobile_laptop_detach(
                Some("lap-b"),
                Some("lap-b"),
                a_and_b_open,
                fps_for,
                quality_for,
            ),
            MobileLaptopDetachPlan {
                video: Some(MobileLaptopVideoDetach::RestoreDesktopViewer {
                    device_id: "lap-b".to_string(),
                    max_fps: 60,
                    quality: 1,
                }),
                revoke_audio_device: Some("lap-b".to_string()),
            }
        );

        // 3. Mobile was watching laptop A (144Hz / quality 3) and switches to C:
        // restores A's own 144Hz / quality 3 and revokes A's mobile audio demand.
        assert_eq!(
            decide_mobile_laptop_detach(
                Some("lap-a"),
                Some("lap-a"),
                a_and_b_open,
                fps_for,
                quality_for,
            ),
            MobileLaptopDetachPlan {
                video: Some(MobileLaptopVideoDetach::RestoreDesktopViewer {
                    device_id: "lap-a".to_string(),
                    max_fps: 144,
                    quality: 3,
                }),
                revoke_audio_device: Some("lap-a".to_string()),
            }
        );

        // 4. Desktop has BOTH A and B open, mobile detaches from C (no viewer): stops C only!
        assert_eq!(
            decide_mobile_laptop_detach(
                Some("lap-c"),
                Some("lap-c"),
                a_and_b_open,
                fps_for,
                quality_for,
            ),
            MobileLaptopDetachPlan {
                video: Some(MobileLaptopVideoDetach::StopStream {
                    device_id: "lap-c".to_string(),
                }),
                revoke_audio_device: Some("lap-c".to_string()),
            }
        );

        // 5. Distinct video vs audio bound devices are each detached accurately without cross-talk.
        assert_eq!(
            decide_mobile_laptop_detach(
                Some("lap-b"),
                Some("lap-a"),
                only_b_open,
                fps_for,
                quality_for,
            ),
            MobileLaptopDetachPlan {
                video: Some(MobileLaptopVideoDetach::RestoreDesktopViewer {
                    device_id: "lap-b".to_string(),
                    max_fps: 60,
                    quality: 1,
                }),
                revoke_audio_device: Some("lap-a".to_string()),
            }
        );

        // 6. Degenerate 0 FPS from viewer is safely clamped to >= 15 FPS.
        assert_eq!(
            decide_mobile_laptop_detach(
                Some("lap-zero"),
                None,
                |id| id == "lap-zero",
                fps_for,
                quality_for,
            ),
            MobileLaptopDetachPlan {
                video: Some(MobileLaptopVideoDetach::RestoreDesktopViewer {
                    device_id: "lap-zero".to_string(),
                    max_fps: 15,
                    quality: 2,
                }),
                revoke_audio_device: None,
            }
        );

        // 7. Empty/whitespace/None device bindings are complete no-ops and never invoke callbacks.
        let mut called = false;
        assert_eq!(
            decide_mobile_laptop_detach(
                Some("   "),
                Some("  "),
                |_| {
                    called = true;
                    true
                },
                fps_for,
                quality_for,
            ),
            MobileLaptopDetachPlan {
                video: None,
                revoke_audio_device: None,
            }
        );
        assert!(!called);
        assert_eq!(
            decide_mobile_laptop_detach(None, Some("lap-a"), |_| true, fps_for, quality_for),
            MobileLaptopDetachPlan {
                video: None,
                revoke_audio_device: Some("lap-a".to_string()),
            }
        );
    }

    #[test]
    fn test_portal_rejects_weak_secrets_and_formats_mutual_auth_ok() {
        use crate::config::is_weak_or_placeholder_secret;

        assert!(is_weak_or_placeholder_secret(""));
        assert!(is_weak_or_placeholder_secret("   "));
        assert!(is_weak_or_placeholder_secret("change-me-before-use"));
        assert!(is_weak_or_placeholder_secret("CHANGE-ME-BEFORE-USE"));
        assert!(is_weak_or_placeholder_secret("my-kvm-2026"));
        assert!(!is_weak_or_placeholder_secret("Custom-Strong-Secret-2026!"));

        // Portal startup must refuse placeholder secrets before binding any socket
        let stop = Arc::new(AtomicBool::new(false));
        let cfg = MobileConfig {
            port: 0,
            secret: "change-me-before-use".to_string(),
            wan_host: String::new(),
            ddns_token: String::new(),
            cert_password: String::new(),
            allow_laptop_bridge: false,
        };
        let err = run_portal_loop(cfg, stop, EventSink::cli()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Mutual-auth server_mac is deterministic and embedded into the `ok` frame
        let smac = compute_mobile_server_mac("StrongSecret!42", "00112233445566778899aabbccddeeff", "fedcba9876543210fedcba9876543210");
        assert_eq!(smac.len(), 64);
        assert_eq!(
            smac,
            compute_mobile_server_mac("StrongSecret!42", "00112233445566778899aabbccddeeff", "fedcba9876543210fedcba9876543210")
        );
        assert_ne!(
            smac,
            compute_mobile_server_mac("OtherSecret!42", "00112233445566778899aabbccddeeff", "fedcba9876543210fedcba9876543210")
        );

        let snap = MobileDeviceSnapshot {
            online: false,
            blanked: false,
            active_id: String::new(),
            can_wake_lan: false,
            devices_json: "[]".to_string(),
            reverse_json: "{\"active\":false,\"lease_id\":\"\",\"controller_id\":\"\",\"controller_name\":\"\",\"mode\":\"none\",\"pending_count\":0}".to_string(),
        };
        let ok = format_ok_frame(TargetKind::Desktop, 0, &snap, Some(&smac));
        assert_eq!(json_str(&ok, "t").as_deref(), Some("ok"));
        assert_eq!(json_str(&ok, "server_mac").as_deref(), Some(smac.as_str()));

        // Display host normalization prevents duplicated schemes/ports
        assert_eq!(normalize_display_host("https://demo.duckdns.org:24812/"), Some("demo.duckdns.org".to_string()));
        assert_eq!(normalize_display_host("[2001:db8::1]:24812"), Some("[2001:db8::1]".to_string()));
        assert_eq!(normalize_display_host("2001:db8::1"), Some("[2001:db8::1]".to_string()));

        // Bounded concurrency slot acquires up to MAX_CONCURRENT_PORTAL_CONNS and releases on Drop
        let counter = Arc::new(AtomicUsize::new(MAX_CONCURRENT_PORTAL_CONNS - 1));
        let g = try_acquire_portal_slot(&counter).expect("final slot available");
        assert!(try_acquire_portal_slot(&counter).is_none());
        drop(g);
        assert!(try_acquire_portal_slot(&counter).is_some());
    }
}
