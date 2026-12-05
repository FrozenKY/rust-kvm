//! Zero-Accessibility Wi-Fi Android Phone Control Hub for RustKVM Desktop Host:
//! - Primary Mode (`PhoneTransport::AdbWifiDirect` / `AdbWifi` / `AdbUsb`):
//!   Discovers LAN Wi-Fi phones automatically (strict RFC 1035/6762 mDNS `_adb-tls-connect`/
//!   `_adb-tls-pairing` + `adb mdns services` + subnet-aware ADB `CNXN` `:5555` scan + saved phone
//!   probe), pairs/connects wirelessly without any phone app or Accessibility Service, pushes
//!   embedded `rustkvm-adb.jar`, performs mutual HMAC-SHA256 authentication + AES-256-GCM stream
//!   encryption on BOTH Wi-Fi Direct TCP and `adb forward` channels, and streams 60fps hardware
//!   H.264 + native `InputManagerGlobal` control directly over LAN Wi-Fi.
//! - Legacy Compatibility (`PhoneTransport::AppLan` / `AppWan`): kept for `mobile.rs` reverse tunnel
//!   interoperability, always deprioritized below zero-a11y ADB devices.

use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::auth;
use crate::config::AppSettings;
use crate::crypto::{Aes256GcmKey, EncryptedReader, EncryptedWriter};
use crate::phone_viewer;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const EMBEDDED_ADB_JAR: &[u8] = include_bytes!("assets/rustkvm-adb.jar");
const REMOTE_ADB_JAR_PATH: &str = "/data/local/tmp/rustkvm-adb.jar";
const ADB_ABSTRACT_SOCKET: &str = "rustkvm_adb_v1";
const WIFI_HANDSHAKE_OK: u8 = 0xAA;

pub const ANDROID_KEY_HOME: u16 = 3;
pub const ANDROID_KEY_BACK: u16 = 4;
pub const ANDROID_KEY_POWER: u16 = 26;
pub const ANDROID_KEY_ENTER: u16 = 66;
pub const ANDROID_KEY_DEL: u16 = 67;
pub const ANDROID_KEY_RECENTS: u16 = 187;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneTransport {
    AdbWifiDirect,
    AdbWifi,
    AdbUsb,
    AppLan,
    AppWan,
}

impl PhoneTransport {
    pub fn is_adb(self) -> bool {
        matches!(self, Self::AdbWifiDirect | Self::AdbWifi | Self::AdbUsb)
    }

    pub fn tag(self, zh: bool) -> &'static str {
        match (self, zh) {
            (Self::AdbWifiDirect, false) => "Wi-Fi Direct",
            (Self::AdbWifiDirect, true) => "Wi-Fi直连",
            (Self::AdbWifi, false) => "Wi-Fi",
            (Self::AdbWifi, true) => "Wi-Fi",
            (Self::AdbUsb, false) => "USB",
            (Self::AdbUsb, true) => "USB",
            (Self::AppLan, false) => "App/LAN",
            (Self::AppLan, true) => "局域网App",
            (Self::AppWan, false) => "App/WAN",
            (Self::AppWan, true) => "公网App",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiPhoneKind {
    ConnectedWifi,
    ConnectedUsb,
    DiscoveredMdnsConnect,
    DiscoveredTcp5555,
    SavedWifiOnline,
    DiscoveredMdnsPairing,
}

impl WifiPhoneKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConnectedWifi => "connected_wifi",
            Self::ConnectedUsb => "connected_usb",
            Self::DiscoveredMdnsConnect => "mdns_connect",
            Self::DiscoveredTcp5555 => "tcp_5555",
            Self::SavedWifiOnline => "saved_online",
            Self::DiscoveredMdnsPairing => "mdns_pairing",
        }
    }

    fn sort_rank(self) -> u8 {
        match self {
            Self::ConnectedWifi => 0,
            Self::ConnectedUsb => 1,
            Self::DiscoveredMdnsConnect => 2,
            Self::DiscoveredTcp5555 => 3,
            Self::SavedWifiOnline => 4,
            Self::DiscoveredMdnsPairing => 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedWifiPhone {
    pub id: String,
    pub endpoint: String,
    pub ip: String,
    pub port: u16,
    pub name: String,
    pub kind: WifiPhoneKind,
    pub connected: bool,
    pub active: bool,
    pub direct_wifi: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiScanSnapshot {
    pub adb_ready: bool,
    pub adb_path: String,
    pub scanning: bool,
    pub last_error: String,
    pub phones: Vec<ScannedWifiPhone>,
}

/// Run an external command with a hard wall-clock deadline (bounds BOTH child exit AND pipe EOF
/// so inherited descendant handles can never stall the caller).
fn run_cmd_with_timeout(cmd: &mut Command, timeout: Duration) -> Option<Output> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .ok()?;
    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>();
    let (err_tx, err_rx) = mpsc::channel::<Vec<u8>>();
    let _ = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = out_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = out_tx.send(buf);
    });
    let _ = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = err_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = err_tx.send(buf);
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    }?;

    let rem_out = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(150));
    let stdout = out_rx.recv_timeout(rem_out).ok()?;
    let rem_err = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(150));
    let stderr = err_rx.recv_timeout(rem_err).unwrap_or_default();
    Some(Output {
        status,
        stdout,
        stderr,
    })
}

/// Classify whether a connecting phone peer IP is a local LAN address (handles IPv4-mapped IPv6
/// like `::ffff:192.168.1.100` on Windows dual-stack listeners, while keeping WireGuard `10.77.x.x`
/// classified as non-LAN/WAN).
pub fn is_lan_peer_ip(ip: IpAddr) -> bool {
    let v4 = match ip {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                Some(mapped)
            } else {
                let seg0 = v6.segments()[0];
                return v6.is_loopback()
                    || (seg0 & 0xfe00) == 0xfc00
                    || (seg0 & 0xffc0) == 0xfe80;
            }
        }
    };
    if let Some(a) = v4 {
        let o = a.octets();
        if o[0] == 127
            || (o[0] == 192 && o[1] == 168)
            || (o[0] == 172 && (16..=31).contains(&o[1]))
        {
            return true;
        }
        if o[0] == 10 && o[1] != 77 {
            return true;
        }
    }
    false
}

fn is_scannable_lan_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[0] == 127 || o[0] == 0 || (o[0] == 169 && o[1] == 254) {
        return false;
    }
    // Exclude Clash fake-IP (198.18.0.0/15) and WireGuard tunnel (10.77.0.0/16)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    if o[0] == 10 && o[1] == 77 {
        return false;
    }
    (o[0] == 192 && o[1] == 168)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || o[0] == 10
}

/// Derive exact scannable host IPv4 addresses for an interface from `(local_ip, subnet_mask)`.
/// Honors real OS netmasks (`/25`, `/24`, `/23`, etc.) without ambiguity even for `.253`/`.254`,
/// and safely bounds huge subnets (`/16`..`/22`) to the local `/24` neighborhood.
pub fn subnet_hosts_to_scan(local_ip: Ipv4Addr, subnet_mask: Ipv4Addr) -> Vec<Ipv4Addr> {
    let l = u32::from(local_ip);
    let m = u32::from(subnet_mask);
    // Validate contiguous netmask (e.g. 255.255.255.0); fallback to /24 if malformed.
    let valid_contiguous = m != 0 && (!m).wrapping_add(1).is_power_of_two();
    let effective_mask = if valid_contiguous {
        let prefix = m.leading_ones();
        if prefix >= 31 {
            // Point-to-point (/31) and host (/32) interfaces must NEVER expand to /24.
            return Vec::new();
        } else if (23..=30).contains(&prefix) {
            m
        } else {
            0xFFFF_FF00u32
        }
    } else {
        0xFFFF_FF00u32
    };
    let host_mask = !effective_mask;
    let net_addr = l & effective_mask;
    let bcast_addr = net_addr | host_mask;
    let mut out = Vec::new();
    let mut cur = net_addr.saturating_add(1);
    while cur < bcast_addr {
        let ip = Ipv4Addr::from(cur);
        if ip != local_ip {
            out.push(ip);
        }
        cur = cur.saturating_add(1);
    }
    out
}

/// Build the standard 24-byte ADB `CNXN` probe header (`magic = !CNXN`).
pub fn build_adb_cnxn_probe() -> [u8; 24] {
    let mut pkt = [0u8; 24];
    pkt[0..4].copy_from_slice(b"CNXN");
    pkt[4..8].copy_from_slice(&0x0100_0000u32.to_le_bytes()); // A_VERSION
    pkt[8..12].copy_from_slice(&4096u32.to_le_bytes()); // maxdata
    // data_length = 0, data_crc32 = 0
    let magic = !u32::from_le_bytes(*b"CNXN");
    pkt[20..24].copy_from_slice(&magic.to_le_bytes());
    pkt
}

/// Validate a full 24-byte ADB response header (`cmd` is `AUTH` or `CNXN` AND `magic == !cmd`).
pub fn is_valid_adb_banner_header(hdr: &[u8; 24]) -> bool {
    let cmd = &hdr[0..4];
    if cmd != b"AUTH" && cmd != b"CNXN" {
        return false;
    }
    let cmd_u32 = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let magic_u32 = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
    magic_u32 == !cmd_u32
}

/// Verify whether a TCP endpoint speaks the ADB protocol (full 24-byte `AUTH`/`CNXN` header + magic).
fn probe_adb_tcp_5555(addr: SocketAddr, timeout: Duration) -> bool {
    let Ok(mut s) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = s.set_nodelay(true);
    let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
    let _ = s.set_read_timeout(Some(Duration::from_millis(220)));
    let probe = build_adb_cnxn_probe();
    if s.write_all(&probe).is_err() || s.flush().is_err() {
        return false;
    }
    let mut hdr = [0u8; 24];
    if s.read_exact(&mut hdr).is_err() {
        return false;
    }
    is_valid_adb_banner_header(&hdr)
}

/// Parse an `ip:port` IPv4 endpoint strictly.
pub fn parse_ipv4_endpoint(s: &str) -> Option<(Ipv4Addr, u16)> {
    let trimmed = s.trim();
    let (host, port_s) = trimmed.rsplit_once(':')?;
    let ip = host.trim().parse::<Ipv4Addr>().ok()?;
    let port = port_s.trim().parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some((ip, port))
}

/// Normalize user input for Wi-Fi ADB connect: accepts `192.168.1.100` (defaults to `:5555`)
/// or `192.168.1.100:34727`.
pub fn normalize_wifi_endpoint(input: &str) -> Option<String> {
    let t = input.trim();
    if t.is_empty() {
        return None;
    }
    if let Some((ip, port)) = parse_ipv4_endpoint(t) {
        return Some(format!("{ip}:{port}"));
    }
    if let Ok(ip) = t.parse::<Ipv4Addr>() {
        return Some(format!("{ip}:5555"));
    }
    None
}

pub fn is_wifi_adb_serial(serial: &str) -> bool {
    parse_ipv4_endpoint(serial).is_some()
        || serial.contains("._adb-tls-connect._tcp")
        || serial.contains("._adb._tcp")
}

/// Parse `RKVM_ADB_READY 1600x2560 WIFI_PORT=34751` -> `Some(34751)`.
pub fn parse_ready_wifi_port(line: &str) -> Option<u16> {
    for tok in line.split_whitespace() {
        if let Some(rest) = tok.strip_prefix("WIFI_PORT=")
            && let Ok(port) = rest.trim().parse::<u16>()
            && port > 0
        {
            return Some(port);
        }
    }
    None
}

/// Extract device Wi-Fi IPv4 from `ip -4 addr show wlan0` or `ip route` shell output.
pub fn parse_wlan_ip_from_shell(stdout: &str) -> Option<Ipv4Addr> {
    for line in stdout.lines() {
        let mut toks = line.split_whitespace();
        while let Some(tok) = toks.next() {
            if tok == "inet"
                && let Some(cidr) = toks.next()
            {
                let ip_str = cidr.split('/').next().unwrap_or("");
                if let Ok(ip) = ip_str.parse::<Ipv4Addr>()
                    && is_scannable_lan_ipv4(ip)
                {
                    return Some(ip);
                }
            } else if tok == "src"
                && let Some(ip_str) = toks.next()
                && let Ok(ip) = ip_str.parse::<Ipv4Addr>()
                && is_scannable_lan_ipv4(ip)
            {
                return Some(ip);
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneDeviceInfo {
    pub id: String,
    pub serial: String,
    pub name: String,
    pub transport: PhoneTransport,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhoneCmd {
    Touch { action: u8, nx: u16, ny: u16 },
    NavKey(u16),
    Scroll { nx: u16, ny: u16, vdelta: i16 },
    Text(String),
    Keyframe,
    SetMaxDim(u16),
    UnlockPrompt,
    SetPaused(bool),
}

/// Encode binary control payload shared identically by Wi-Fi Direct / ADB TCP stream and AppWan WSS.
pub fn encode_phone_cmd(cmd: &PhoneCmd) -> Option<Vec<u8>> {
    match cmd {
        PhoneCmd::Touch { action, nx, ny } => {
            let bx = nx.to_le_bytes();
            let by = ny.to_le_bytes();
            Some(vec![0x10, *action, bx[0], bx[1], by[0], by[1]])
        }
        PhoneCmd::NavKey(keycode) => {
            let bk = keycode.to_le_bytes();
            Some(vec![0x11, bk[0], bk[1]])
        }
        PhoneCmd::Scroll { nx, ny, vdelta } => {
            let bx = nx.to_le_bytes();
            let by = ny.to_le_bytes();
            let bd = vdelta.to_le_bytes();
            Some(vec![0x12, bx[0], bx[1], by[0], by[1], bd[0], bd[1]])
        }
        PhoneCmd::Text(text) => {
            let bytes = text.as_bytes();
            if bytes.is_empty() || bytes.len() > 16384 {
                return None;
            }
            let bl = (bytes.len() as u16).to_le_bytes();
            let mut out = Vec::with_capacity(3 + bytes.len());
            out.push(0x13);
            out.extend_from_slice(&bl);
            out.extend_from_slice(bytes);
            Some(out)
        }
        PhoneCmd::Keyframe => Some(vec![0x14]),
        PhoneCmd::SetMaxDim(dim) => {
            let bd = dim.to_le_bytes();
            Some(vec![0x15, bd[0], bd[1]])
        }
        PhoneCmd::UnlockPrompt => Some(vec![0x16]),
        PhoneCmd::SetPaused(_) => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAdbDevice {
    pub serial: String,
    pub model: String,
    pub device_code: String,
}

/// Parse `adb devices -l` stdout, filtering only `device` rows and deduplicating mDNS TLS aliases
/// (`_adb-tls-connect._tcp`) against a direct `ip:port` or USB serial of the same model/device,
/// while preserving two distinct physical phones of the exact same model.
pub fn parse_adb_devices_output(stdout: &str) -> Vec<ParsedAdbDevice> {
    let mut raw: Vec<ParsedAdbDevice> = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("List of devices")
            || trimmed.starts_with('*')
        {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(serial) = parts.next() else { continue };
        let Some(state) = parts.next() else { continue };
        if state != "device" {
            continue;
        }
        let mut model = String::new();
        let mut device_code = String::new();
        for tok in parts {
            if let Some(m) = tok.strip_prefix("model:") {
                model = m.replace('_', " ");
            } else if let Some(d) = tok.strip_prefix("device:") {
                device_code = d.to_string();
            }
        }
        if model.is_empty() {
            model = serial.to_string();
        }
        raw.push(ParsedAdbDevice {
            serial: serial.to_string(),
            model,
            device_code,
        });
    }

    // Deduplicate ONLY mDNS alias vs non-mDNS entry (never merge two distinct direct/USB phones!)
    let mut out: Vec<ParsedAdbDevice> = Vec::new();
    for dev in raw {
        if out.iter().any(|e| e.serial == dev.serial) {
            continue;
        }
        let is_mdns = dev.serial.contains("._adb-tls-connect._tcp");
        if let Some(pos) = out.iter().position(|e| {
            let existing_is_mdns = e.serial.contains("._adb-tls-connect._tcp");
            existing_is_mdns != is_mdns
                && !dev.device_code.is_empty()
                && e.device_code == dev.device_code
                && e.model == dev.model
        }) {
            let existing_is_mdns = out[pos].serial.contains("._adb-tls-connect._tcp");
            if existing_is_mdns && !is_mdns {
                out[pos] = dev;
            }
            continue;
        }
        out.push(dev);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsAdbService {
    pub instance: String,
    pub ip: Ipv4Addr,
    pub port: u16,
    pub is_pairing: bool,
}

/// Build an RFC 1035 / RFC 6762 mDNS PTR query packet with the QU (unicast-response) bit set.
pub fn build_mdns_ptr_query(service_name: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in service_name.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            continue;
        }
        pkt.push(b.len() as u8);
        pkt.extend_from_slice(b);
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x0C]); // QTYPE = PTR (12)
    pkt.extend_from_slice(&[0x80, 0x01]); // QCLASS = IN (1) | QU unicast-response bit
    pkt
}

/// Strict RFC 1035 DNS name reader enforcing `direct_limit` on the unjumped wire span,
/// backward-only compression pointers, 255-byte expanded length cap, and rejecting reserved prefixes.
fn read_dns_name(pkt: &[u8], mut offset: usize, direct_limit: usize) -> Option<(String, usize)> {
    let direct_limit = direct_limit.min(pkt.len());
    let mut labels: Vec<String> = Vec::new();
    let mut total_wire_len = 0usize;
    let mut jumped = false;
    let mut end_offset = offset;
    let mut hops = 0usize;
    loop {
        let limit = if jumped { pkt.len() } else { direct_limit };
        if offset >= limit || hops >= 16 {
            return None;
        }
        let len = pkt[offset];
        if len == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            break;
        }
        match len & 0xC0 {
            0xC0 => {
                if offset + 1 >= limit {
                    return None;
                }
                let ptr = (((len & 0x3F) as usize) << 8) | (pkt[offset + 1] as usize);
                // Strictly require backward pointers (prevents forward tricks and pointer loops)
                if ptr >= offset {
                    return None;
                }
                if !jumped {
                    end_offset = offset + 2;
                    jumped = true;
                }
                offset = ptr;
                hops += 1;
            }
            0x00 => {
                let l = len as usize;
                if offset + 1 + l > limit {
                    return None;
                }
                total_wire_len = total_wire_len.saturating_add(l + 1);
                if total_wire_len > 255 {
                    return None;
                }
                let part = String::from_utf8_lossy(&pkt[offset + 1..offset + 1 + l]).to_string();
                labels.push(part);
                offset += 1 + l;
            }
            _ => return None, // Reserved 01 / 10 label type bits
        }
    }
    Some((labels.join("."), end_offset))
}

fn classify_adb_ptr_service(name_lc: &str) -> Option<bool> {
    match name_lc.trim_end_matches('.') {
        "_adb-tls-connect._tcp.local" | "_adb._tcp.local" => Some(false),
        "_adb-tls-pairing._tcp.local" => Some(true),
        _ => None,
    }
}

fn classify_adb_srv_instance(name_lc: &str) -> Option<bool> {
    let norm = name_lc.trim_end_matches('.');
    if norm.ends_with("._adb-tls-connect._tcp.local") || norm.ends_with("._adb._tcp.local") {
        Some(false)
    } else if norm.ends_with("._adb-tls-pairing._tcp.local") {
        Some(true)
    } else {
        None
    }
}

/// Parse an mDNS response packet returning `(active_services, revoked_goodbye_services)`.
/// Enforces RR `RDLENGTH` exact fit, `CLASS == IN`, valid response flags, and tracks `TTL == 0` goodbyes.
fn parse_mdns_response_with_revocations(
    pkt: &[u8],
    sender_ip: Ipv4Addr,
) -> (Vec<MdnsAdbService>, Vec<MdnsAdbService>) {
    if pkt.len() < 12 {
        return (Vec::new(), Vec::new());
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    // Must be a standard DNS response (QR=1, OPCODE=0, RCODE=0)
    if (flags & 0x8000) == 0 || (flags & 0x780F) != 0 {
        return (Vec::new(), Vec::new());
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;

    let mut off = 12usize;
    for _ in 0..qdcount {
        let Some((_, next)) = read_dns_name(pkt, off, pkt.len()) else {
            return (Vec::new(), Vec::new());
        };
        if next + 4 > pkt.len() {
            return (Vec::new(), Vec::new());
        }
        off = next + 4;
    }

    let mut ptr_instances: Vec<(String, bool, bool)> = Vec::new(); // (inst, is_pairing, is_goodbye)
    let mut srv_map: HashMap<String, (u16, String, bool)> = HashMap::new();
    let mut a_map: HashMap<String, Ipv4Addr> = HashMap::new();

    let total_rr = ancount.saturating_add(nscount).saturating_add(arcount).min(128);
    for _ in 0..total_rr {
        let Some((rr_name, next)) = read_dns_name(pkt, off, pkt.len()) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]) & 0x7FFF;
        let ttl = u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_off = next + 10;
        let rdata_end = rdata_off.saturating_add(rdlen);
        if rdata_end > pkt.len() {
            break;
        }
        if rclass == 1 {
            let is_goodbye = ttl == 0;
            let name_lc = rr_name.to_ascii_lowercase();
            match rtype {
                12 => {
                    if let Some(is_pairing) = classify_adb_ptr_service(&name_lc)
                        && let Some((target, end_pos)) = read_dns_name(pkt, rdata_off, rdata_end)
                        && end_pos == rdata_end
                    {
                        ptr_instances.push((target, is_pairing, is_goodbye));
                    }
                }
                33 => {
                    if rdlen >= 7 {
                        let port = u16::from_be_bytes([pkt[rdata_off + 4], pkt[rdata_off + 5]]);
                        if port > 0
                            && let Some((target_host, end_pos)) =
                                read_dns_name(pkt, rdata_off + 6, rdata_end)
                            && end_pos == rdata_end
                        {
                            srv_map.insert(
                                name_lc.trim_end_matches('.').to_string(),
                                (
                                    port,
                                    target_host.trim_end_matches('.').to_ascii_lowercase(),
                                    is_goodbye,
                                ),
                            );
                            if let Some(is_pairing) = classify_adb_srv_instance(&name_lc)
                                && !ptr_instances
                                    .iter()
                                    .any(|(n, _, _)| n.eq_ignore_ascii_case(&rr_name))
                            {
                                ptr_instances.push((rr_name, is_pairing, is_goodbye));
                            }
                        }
                    }
                }
                1 => {
                    if rdlen == 4 && !is_goodbye {
                        let ip = Ipv4Addr::new(
                            pkt[rdata_off],
                            pkt[rdata_off + 1],
                            pkt[rdata_off + 2],
                            pkt[rdata_off + 3],
                        );
                        if is_scannable_lan_ipv4(ip) {
                            a_map.insert(name_lc.trim_end_matches('.').to_string(), ip);
                        }
                    }
                }
                _ => {}
            }
        }
        off = rdata_end;
    }

    let mut active = Vec::new();
    let mut revoked = Vec::new();
    for (inst_full, is_pairing, ptr_goodbye) in ptr_instances {
        let key = inst_full.trim_end_matches('.').to_ascii_lowercase();
        if let Some((port, target_host, srv_goodbye)) = srv_map.get(&key) {
            let ip = a_map
                .get(target_host)
                .copied()
                .filter(|a| is_scannable_lan_ipv4(*a))
                .or_else(|| {
                    // Only fall back to sender_ip when no explicit A record exists (single-host responder)
                    if a_map.is_empty() && is_scannable_lan_ipv4(sender_ip) {
                        Some(sender_ip)
                    } else {
                        None
                    }
                });
            if let Some(ip) = ip {
                let short_inst = inst_full
                    .split("._adb")
                    .next()
                    .unwrap_or(&inst_full)
                    .trim()
                    .to_string();
                let svc = MdnsAdbService {
                    instance: short_inst,
                    ip,
                    port: *port,
                    is_pairing,
                };
                if ptr_goodbye || *srv_goodbye {
                    revoked.push(svc);
                } else {
                    active.push(svc);
                }
            }
        }
    }
    (active, revoked)
}

#[cfg(test)]
pub fn parse_mdns_response(pkt: &[u8], sender_ip: Ipv4Addr) -> Vec<MdnsAdbService> {
    parse_mdns_response_with_revocations(pkt, sender_ip).0
}

/// Parse `adb mdns services` stdout (format: `<instance>\t<service>\t<ip:port>`).
pub fn parse_adb_mdns_services_output(stdout: &str) -> Vec<MdnsAdbService> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("List of discovered")
            || trimmed.starts_with('*')
        {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let instance = cols[0].trim();
        let svc = cols[1].trim().trim_end_matches('.').to_ascii_lowercase();
        let addr_str = cols[2].trim();
        let is_pairing = match svc.as_str() {
            "_adb-tls-pairing._tcp" => true,
            "_adb-tls-connect._tcp" | "_adb._tcp" => false,
            _ => continue,
        };
        if let Some((ip, port)) = parse_ipv4_endpoint(addr_str)
            && is_scannable_lan_ipv4(ip)
        {
            out.push(MdnsAdbService {
                instance: instance.to_string(),
                ip,
                port,
                is_pairing,
            });
        }
    }
    out
}

fn discover_mdns_adb_services(adb: Option<&PathBuf>) -> Vec<MdnsAdbService> {
    let mut results: Vec<MdnsAdbService> = Vec::new();
    let mut seen: HashSet<(Ipv4Addr, u16, bool)> = HashSet::new();

    let mdns_addr: SocketAddr =
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353));
    let queries = [
        build_mdns_ptr_query("_adb-tls-connect._tcp.local"),
        build_mdns_ptr_query("_adb-tls-pairing._tcp.local"),
        build_mdns_ptr_query("_adb._tcp.local"),
    ];
    let lan_ips: Vec<Ipv4Addr> = crate::win32::local_ipv4_interfaces()
        .into_iter()
        .map(|(ip, _)| ip)
        .filter(|ip| is_scannable_lan_ipv4(*ip))
        .collect();

    let mut handles = Vec::new();
    for local_ip in lan_ips.into_iter().take(3) {
        let qs = queries.clone();
        handles.push(thread::spawn(move || {
            let mut found = Vec::new();
            let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(local_ip, 0)) else {
                return found;
            };
            let _ = sock.set_multicast_ttl_v4(2);
            let _ = sock.set_read_timeout(Some(Duration::from_millis(160)));
            for q in &qs {
                let _ = sock.send_to(q, mdns_addr);
            }
            let deadline = Instant::now() + Duration::from_millis(680);
            let mut resent = false;
            let mut buf = [0u8; 4096];
            while Instant::now() < deadline {
                if !resent
                    && deadline.saturating_duration_since(Instant::now())
                        < Duration::from_millis(450)
                {
                    resent = true;
                    for q in &qs {
                        let _ = sock.send_to(q, mdns_addr);
                    }
                }
                if let Ok((n, SocketAddr::V4(src))) = sock.recv_from(&mut buf) {
                    let (act, rev) = parse_mdns_response_with_revocations(&buf[..n], *src.ip());
                    for r in rev {
                        found.retain(|x: &MdnsAdbService| {
                            !(x.ip == r.ip && x.port == r.port && x.is_pairing == r.is_pairing)
                        });
                    }
                    found.extend(act);
                }
            }
            found
        }));
    }

    let adb_mdns_handle = adb.cloned().map(|adb_path| {
        thread::spawn(move || {
            let mut cmd = Command::new(&adb_path);
            cmd.env("ADB_MDNS_OPENSCREEN", "1")
                .args(["mdns", "services"]);
            run_cmd_with_timeout(&mut cmd, Duration::from_millis(2200))
                .filter(|o| o.status.success())
                .map(|o| parse_adb_mdns_services_output(&String::from_utf8_lossy(&o.stdout)))
                .unwrap_or_default()
        })
    });

    for h in handles {
        if let Ok(items) = h.join() {
            for item in items {
                if seen.insert((item.ip, item.port, item.is_pairing)) {
                    results.push(item);
                }
            }
        }
    }
    if let Some(h) = adb_mdns_handle
        && let Ok(items) = h.join()
    {
        for item in items {
            if seen.insert((item.ip, item.port, item.is_pairing)) {
                results.push(item);
            }
        }
    }
    results
}

/// Fast concurrent subnet-aware ADB `:5555` probe (validating ADB `CNXN`/`AUTH` banner)
/// plus liveness check on previously saved Wi-Fi phone endpoints.
fn scan_lan_tcp_phones(
    saved: &[(String, String)],
    already_connected: &HashSet<String>,
) -> (Vec<(Ipv4Addr, u16)>, Vec<(Ipv4Addr, u16, String)>) {
    let ifaces: Vec<(Ipv4Addr, Ipv4Addr)> = crate::win32::local_ipv4_subnets()
        .into_iter()
        .filter(|(ip, _)| is_scannable_lan_ipv4(*ip))
        .collect();
    let self_set: HashSet<Ipv4Addr> = ifaces.iter().map(|(ip, _)| *ip).collect();

    let mut targets_5555: Vec<SocketAddrV4> = Vec::new();
    let mut seen_host: HashSet<Ipv4Addr> = HashSet::new();
    for (lip, mask) in ifaces.into_iter().take(2) {
        for candidate in subnet_hosts_to_scan(lip, mask) {
            if self_set.contains(&candidate) || !seen_host.insert(candidate) {
                continue;
            }
            let ep = format!("{candidate}:5555");
            if already_connected.contains(&ep) {
                continue;
            }
            targets_5555.push(SocketAddrV4::new(candidate, 5555));
        }
    }

    let mut saved_targets: Vec<(SocketAddrV4, String)> = Vec::new();
    for (ep, name) in saved {
        if already_connected.contains(ep) {
            continue;
        }
        if let Some((ip, port)) = parse_ipv4_endpoint(ep)
            && is_scannable_lan_ipv4(ip)
            && !self_set.contains(&ip)
        {
            saved_targets.push((SocketAddrV4::new(ip, port), name.clone()));
        }
    }

    let mut all_jobs: Vec<(SocketAddrV4, Option<String>)> =
        Vec::with_capacity(targets_5555.len() + saved_targets.len());
    for (addr, name) in saved_targets {
        all_jobs.push((addr, Some(name)));
    }
    for addr in targets_5555 {
        if !all_jobs.iter().any(|(a, _)| a == &addr) {
            all_jobs.push((addr, None));
        }
    }
    if all_jobs.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let jobs = Arc::new(all_jobs);
    let idx = Arc::new(AtomicUsize::new(0));
    let found_5555 = Arc::new(Mutex::new(Vec::<(Ipv4Addr, u16)>::new()));
    let found_saved = Arc::new(Mutex::new(Vec::<(Ipv4Addr, u16, String)>::new()));

    let worker_count = jobs.len().min(48);
    let mut workers = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let jobs_c = Arc::clone(&jobs);
        let idx_c = Arc::clone(&idx);
        let f5555 = Arc::clone(&found_5555);
        let fsaved = Arc::clone(&found_saved);
        workers.push(thread::spawn(move || {
            loop {
                let i = idx_c.fetch_add(1, Ordering::Relaxed);
                let Some((addr, saved_name)) = jobs_c.get(i) else {
                    break;
                };
                if let Some(name) = saved_name {
                    // Saved endpoints may be Android 11+ TLS ports (non-5555) or 5555
                    let alive = if addr.port() == 5555 {
                        probe_adb_tcp_5555(SocketAddr::V4(*addr), Duration::from_millis(160))
                    } else {
                        TcpStream::connect_timeout(
                            &SocketAddr::V4(*addr),
                            Duration::from_millis(180),
                        )
                        .is_ok()
                    };
                    if alive && let Ok(mut g) = fsaved.lock() {
                        g.push((*addr.ip(), addr.port(), name.clone()));
                    }
                } else if probe_adb_tcp_5555(SocketAddr::V4(*addr), Duration::from_millis(150))
                    && let Ok(mut g) = f5555.lock()
                {
                    g.push((*addr.ip(), addr.port()));
                }
            }
        }));
    }
    for w in workers {
        let _ = w.join();
    }

    let mut r5555 = found_5555.lock().map(|g| g.clone()).unwrap_or_default();
    r5555.sort();
    let rsaved = found_saved.lock().map(|g| g.clone()).unwrap_or_default();
    (r5555, rsaved)
}

const APP_RECONNECT_GRACE: Duration = Duration::from_secs(8);

struct AppPhoneEntry {
    id: String,
    name: String,
    is_lan: bool,
    session_id: u32,
    tx: mpsc::Sender<PhoneCmd>,
    last_sent_paused: Option<bool>,
    last_sent_max_dim: Option<u16>,
}

struct PendingAppReconnect {
    raw_id: String,
    full_id: String,
    name: String,
    is_lan: bool,
    disconnected_at: Instant,
}

struct ActiveAdbSession {
    device_id: String,
    tx: mpsc::Sender<PhoneCmd>,
    cancel: Arc<AtomicBool>,
    direct_wifi: Arc<AtomicBool>,
    shutdown_sock: Arc<Mutex<Option<TcpStream>>>,
}

struct HubState {
    adb_devices: Vec<ParsedAdbDevice>,
    market_names: HashMap<String, String>,
    usb_wlan_ips: HashMap<String, String>,
    discovered_mdns: Vec<MdnsAdbService>,
    discovered_5555: Vec<(Ipv4Addr, u16)>,
    discovered_saved: Vec<(Ipv4Addr, u16, String)>,
    last_scan_error: String,
    app_devices: Vec<AppPhoneEntry>,
    active_id: Option<String>,
    user_selected_id: Option<String>,
    recent_app_seen: HashMap<String, Instant>,
    pending_app_reconnect: Option<PendingAppReconnect>,
    active_adb: Option<ActiveAdbSession>,
    adb_exe: Option<PathBuf>,
}

impl HubState {
    fn new() -> Self {
        Self {
            adb_devices: Vec::new(),
            market_names: HashMap::new(),
            usb_wlan_ips: HashMap::new(),
            discovered_mdns: Vec::new(),
            discovered_5555: Vec::new(),
            discovered_saved: Vec::new(),
            last_scan_error: String::new(),
            app_devices: Vec::new(),
            active_id: None,
            user_selected_id: None,
            recent_app_seen: HashMap::new(),
            pending_app_reconnect: None,
            active_adb: None,
            adb_exe: locate_adb_exe(),
        }
    }

    fn transport_for_adb_serial(&self, serial: &str) -> PhoneTransport {
        let id = format!("adb:{serial}");
        if self
            .active_adb
            .as_ref()
            .is_some_and(|s| s.device_id == id && s.direct_wifi.load(Ordering::Acquire))
        {
            return PhoneTransport::AdbWifiDirect;
        }
        if is_wifi_adb_serial(serial) {
            PhoneTransport::AdbWifi
        } else {
            PhoneTransport::AdbUsb
        }
    }

    fn build_device_list(&mut self) -> Vec<PhoneDeviceInfo> {
        if let Some(ref pending) = self.pending_app_reconnect {
            let reconnected = self.app_devices.iter().any(|a| a.id == pending.raw_id);
            if reconnected || pending.disconnected_at.elapsed() >= APP_RECONNECT_GRACE {
                self.pending_app_reconnect = None;
            }
        }

        let mut list = Vec::new();
        for d in &self.adb_devices {
            let id = format!("adb:{}", d.serial);
            let name = self
                .market_names
                .get(&d.serial)
                .cloned()
                .unwrap_or_else(|| d.model.clone());
            let transport = self.transport_for_adb_serial(&d.serial);
            list.push(PhoneDeviceInfo {
                id,
                serial: d.serial.clone(),
                name,
                transport,
                active: false,
            });
        }
        for app in &self.app_devices {
            list.push(PhoneDeviceInfo {
                id: format!("app:{}", app.id),
                serial: app.id.clone(),
                name: app.name.clone(),
                transport: if app.is_lan {
                    PhoneTransport::AppLan
                } else {
                    PhoneTransport::AppWan
                },
                active: false,
            });
        }
        if let Some(ref p) = self.pending_app_reconnect {
            list.push(PhoneDeviceInfo {
                id: p.full_id.clone(),
                serial: p.raw_id.clone(),
                name: p.name.clone(),
                transport: if p.is_lan {
                    PhoneTransport::AppLan
                } else {
                    PhoneTransport::AppWan
                },
                active: false,
            });
        }

        let active_valid = self
            .active_id
            .as_deref()
            .is_some_and(|aid| list.iter().any(|d| d.id == aid));
        if !active_valid {
            // If the user explicitly pinned a specific phone and that phone went offline,
            // NEVER silently hijack control to a different phone! Wait until they pick another.
            if self.user_selected_id.is_some() {
                self.active_id = None;
            } else {
                self.active_id = list.first().map(|d| d.id.clone());
            }
        }
        if let Some(ref aid) = self.active_id {
            for d in &mut list {
                if &d.id == aid {
                    d.active = true;
                }
            }
        }
        list
    }

    fn build_scanned_wifi_phones(&mut self) -> Vec<ScannedWifiPhone> {
        let _ = self.build_device_list();
        let active_id = self.active_id.clone();
        let direct_wifi_id = self
            .active_adb
            .as_ref()
            .filter(|s| !s.cancel.load(Ordering::Acquire) && s.direct_wifi.load(Ordering::Acquire))
            .map(|s| s.device_id.clone());

        merge_wifi_scan_results(
            &self.adb_devices,
            &self.market_names,
            &self.usb_wlan_ips,
            &self.discovered_mdns,
            &self.discovered_5555,
            &self.discovered_saved,
            active_id.as_deref(),
            direct_wifi_id.as_deref(),
        )
    }
}

/// Merge connected ADB devices + mDNS wireless debugging + LAN `:5555` scan + saved online phones
/// into a deduplicated, cleanly ranked list for UI rendering.
#[allow(clippy::too_many_arguments)]
pub fn merge_wifi_scan_results(
    adb_devices: &[ParsedAdbDevice],
    market_names: &HashMap<String, String>,
    usb_wlan_ips: &HashMap<String, String>,
    mdns: &[MdnsAdbService],
    tcp_5555: &[(Ipv4Addr, u16)],
    saved_online: &[(Ipv4Addr, u16, String)],
    active_id: Option<&str>,
    direct_wifi_id: Option<&str>,
) -> Vec<ScannedWifiPhone> {
    let mut out: Vec<ScannedWifiPhone> = Vec::new();
    let mut seen_endpoints: HashSet<String> = HashSet::new();
    let mut connected_wifi_ips: HashSet<String> = HashSet::new();

    for d in adb_devices {
        let id = format!("adb:{}", d.serial);
        let name = market_names
            .get(&d.serial)
            .cloned()
            .unwrap_or_else(|| d.model.clone());
        let is_wifi = is_wifi_adb_serial(&d.serial);
        let (ip, port) = if let Some((v4, p)) = parse_ipv4_endpoint(&d.serial) {
            connected_wifi_ips.insert(v4.to_string());
            (v4.to_string(), p)
        } else {
            (usb_wlan_ips.get(&d.serial).cloned().unwrap_or_default(), 0)
        };
        seen_endpoints.insert(d.serial.clone());
        out.push(ScannedWifiPhone {
            active: active_id == Some(id.as_str()),
            direct_wifi: direct_wifi_id == Some(id.as_str()),
            id,
            endpoint: d.serial.clone(),
            ip,
            port,
            name,
            kind: if is_wifi {
                WifiPhoneKind::ConnectedWifi
            } else {
                WifiPhoneKind::ConnectedUsb
            },
            connected: true,
        });
    }

    for m in mdns {
        let ep = format!("{}:{}", m.ip, m.port);
        if seen_endpoints.contains(&ep) {
            continue;
        }
        if m.is_pairing && connected_wifi_ips.contains(&m.ip.to_string()) {
            continue;
        }
        seen_endpoints.insert(ep.clone());
        let name = if m.instance.is_empty() {
            format!("Android ({})", m.ip)
        } else {
            m.instance.clone()
        };
        out.push(ScannedWifiPhone {
            id: if m.is_pairing {
                format!("pair:{ep}")
            } else {
                format!("wifi:{ep}")
            },
            endpoint: ep,
            ip: m.ip.to_string(),
            port: m.port,
            name,
            kind: if m.is_pairing {
                WifiPhoneKind::DiscoveredMdnsPairing
            } else {
                WifiPhoneKind::DiscoveredMdnsConnect
            },
            connected: false,
            active: false,
            direct_wifi: false,
        });
    }

    for (ip, port, saved_name) in saved_online {
        let ep = format!("{ip}:{port}");
        if seen_endpoints.contains(&ep) {
            continue;
        }
        seen_endpoints.insert(ep.clone());
        let name = if saved_name.trim().is_empty() {
            format!("Wi-Fi Phone ({ip})")
        } else {
            saved_name.clone()
        };
        out.push(ScannedWifiPhone {
            id: format!("wifi:{ep}"),
            endpoint: ep,
            ip: ip.to_string(),
            port: *port,
            name,
            kind: WifiPhoneKind::SavedWifiOnline,
            connected: false,
            active: false,
            direct_wifi: false,
        });
    }

    for (ip, port) in tcp_5555 {
        let ep = format!("{ip}:{port}");
        if seen_endpoints.contains(&ep) {
            continue;
        }
        seen_endpoints.insert(ep.clone());
        out.push(ScannedWifiPhone {
            id: format!("wifi:{ep}"),
            endpoint: ep,
            ip: ip.to_string(),
            port: *port,
            name: format!("Android Wi-Fi ({ip})"),
            kind: WifiPhoneKind::DiscoveredTcp5555,
            connected: false,
            active: false,
            direct_wifi: false,
        });
    }

    out.sort_by(|a, b| {
        a.kind
            .sort_rank()
            .cmp(&b.kind.sort_rank())
            .then_with(|| a.endpoint.cmp(&b.endpoint))
    });
    out
}

struct PhoneHub {
    state: Mutex<HubState>,
    viewer_open: AtomicBool,
    max_dim: AtomicU16,
    next_session_id: AtomicU32,
    scanner_started: AtomicBool,
    wifi_scanning: AtomicBool,
}

static PHONE_HUB: OnceLock<PhoneHub> = OnceLock::new();

fn hub() -> &'static PhoneHub {
    PHONE_HUB.get_or_init(|| PhoneHub {
        state: Mutex::new(HubState::new()),
        viewer_open: AtomicBool::new(false),
        max_dim: AtomicU16::new(1920),
        next_session_id: AtomicU32::new(1),
        scanner_started: AtomicBool::new(false),
        wifi_scanning: AtomicBool::new(false),
    })
}

fn notify_all_phone_ui() {
    phone_viewer::notify_state_changed();
    crate::gui::notify_phone_state_changed();
}

fn locate_adb_exe() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let local_adb = dir.join("adb.exe");
        if local_adb.is_file() {
            return Some(local_adb);
        }
    }
    let mut candidates = Vec::new();
    for env_key in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Ok(sdk) = std::env::var(env_key) {
            let p = PathBuf::from(sdk.trim()).join(r"platform-tools\adb.exe");
            if p.is_file() {
                return Some(p);
            }
            candidates.push(p);
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let p = PathBuf::from(local).join(r"Android\Sdk\platform-tools\adb.exe");
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() || dir == std::path::Path::new(".") {
                continue;
            }
            let p = dir.join("adb.exe");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn ensure_adb_exe() -> Result<PathBuf, String> {
    let mut g = hub()
        .state
        .lock()
        .map_err(|_| "Phone hub lock error".to_string())?;
    if g.adb_exe.as_ref().is_none_or(|p| !p.is_file()) {
        g.adb_exe = locate_adb_exe();
    }
    g.adb_exe.clone().ok_or_else(|| {
        "未找到 adb.exe（请安装 Android Platform-Tools 或将 adb.exe 放到程序同目录）".to_string()
    })
}

fn ensure_scanner_started() {
    let h = hub();
    if h.scanner_started.swap(true, Ordering::AcqRel) {
        return;
    }
    let _ = thread::Builder::new()
        .name("phone-adb-scan".into())
        .spawn(|| {
            loop {
                let open = hub().viewer_open.load(Ordering::Acquire);
                if open {
                    refresh_adb_devices_once();
                    ensure_active_transport_running();
                    thread::sleep(Duration::from_millis(2200));
                } else {
                    stop_active_adb_session();
                    thread::sleep(Duration::from_millis(600));
                }
            }
        });
}

fn query_market_name(adb: &PathBuf, serial: &str) -> Option<String> {
    let mut cmd = Command::new(adb);
    cmd.args(["-s", serial, "shell", "getprop ro.product.marketname"]);
    let out = run_cmd_with_timeout(&mut cmd, Duration::from_millis(2200))?;
    if !out.status.success() {
        return None;
    }
    let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if name.is_empty() { None } else { Some(name) }
}

fn query_device_wlan_ip(adb: &PathBuf, serial: &str) -> Option<Ipv4Addr> {
    if let Some((ip, _)) = parse_ipv4_endpoint(serial) {
        return Some(ip);
    }
    let mut cmd = Command::new(adb);
    cmd.args(["-s", serial, "shell", "ip -4 addr show wlan0; ip route"]);
    let out = run_cmd_with_timeout(&mut cmd, Duration::from_millis(2200))?;
    if !out.status.success() {
        return None;
    }
    parse_wlan_ip_from_shell(&String::from_utf8_lossy(&out.stdout))
}

pub fn refresh_adb_devices_once() {
    let Ok(adb) = ensure_adb_exe() else {
        return;
    };
    let mut cmd = Command::new(&adb);
    cmd.args(["devices", "-l"]);
    let Some(out) = run_cmd_with_timeout(&mut cmd, Duration::from_millis(3500)) else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let parsed = parse_adb_devices_output(&String::from_utf8_lossy(&out.stdout));

    let (unknown_names, unknown_ips): (Vec<String>, Vec<String>) = {
        let g = match hub().state.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        let names = parsed
            .iter()
            .filter(|d| !g.market_names.contains_key(&d.serial))
            .map(|d| d.serial.clone())
            .collect();
        let ips = parsed
            .iter()
            .filter(|d| {
                parse_ipv4_endpoint(&d.serial).is_none() && !g.usb_wlan_ips.contains_key(&d.serial)
            })
            .map(|d| d.serial.clone())
            .collect();
        (names, ips)
    };

    let mut fetched_names = Vec::new();
    for s in unknown_names {
        if let Some(mn) = query_market_name(&adb, &s) {
            fetched_names.push((s, mn));
        }
    }
    let mut fetched_ips = Vec::new();
    for s in unknown_ips {
        if let Some(ip) = query_device_wlan_ip(&adb, &s) {
            fetched_ips.push((s, ip.to_string()));
        }
    }

    let (changed, switched, wifi_to_save) = {
        let mut g = match hub().state.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        for (s, mn) in fetched_names {
            g.market_names.insert(s, mn);
        }
        for (s, ip) in fetched_ips {
            g.usb_wlan_ips.insert(s, ip);
        }
        let mut to_save = Vec::new();
        for d in &parsed {
            if parse_ipv4_endpoint(&d.serial).is_some() {
                let friendly = g
                    .market_names
                    .get(&d.serial)
                    .cloned()
                    .unwrap_or_else(|| d.model.clone());
                to_save.push((d.serial.clone(), friendly));
            }
        }
        let prev_active = g.active_id.clone();
        let changed = g.adb_devices != parsed;
        g.adb_devices = parsed;
        let _ = g.build_device_list();
        let switched = prev_active.as_deref() != g.active_id.as_deref();
        (changed, switched, to_save)
    };

    if changed && !wifi_to_save.is_empty() {
        let mut cfg = AppSettings::load();
        let before = cfg.wifi_phones.clone();
        for (ep, name) in wifi_to_save {
            cfg.upsert_saved_wifi_phone(&ep, &name);
        }
        if cfg.wifi_phones != before {
            let _ = cfg.save();
        }
    }

    if switched {
        phone_viewer::notify_device_switched();
        crate::gui::notify_phone_state_changed();
    } else if changed {
        notify_all_phone_ui();
    }
}

struct ScanResetGuard;
impl Drop for ScanResetGuard {
    fn drop(&mut self) {
        hub().wifi_scanning.store(false, Ordering::Release);
        notify_all_phone_ui();
    }
}

/// Run a full 4-source LAN Wi-Fi phone scan (connected ADB + native mDNS + `adb mdns services`
/// + subnet-aware ADB `CNXN` `:5555` probe + saved Wi-Fi phone liveness probe).
pub fn scan_wifi_phones_blocking() -> WifiScanSnapshot {
    let h = hub();
    if h.wifi_scanning.swap(true, Ordering::AcqRel) {
        return get_wifi_scan_snapshot();
    }
    let _reset_guard = ScanResetGuard;
    notify_all_phone_ui();

    let adb_res = ensure_adb_exe();
    let adb_opt = adb_res.as_ref().ok().cloned();
    if let Err(ref e) = adb_res
        && let Ok(mut g) = h.state.lock()
    {
        g.last_scan_error = e.clone();
    } else if let Ok(mut g) = h.state.lock() {
        g.last_scan_error.clear();
    }

    if adb_opt.is_some() {
        refresh_adb_devices_once();
    }

    let already_connected: HashSet<String> = h
        .state
        .lock()
        .map(|g| g.adb_devices.iter().map(|d| d.serial.clone()).collect())
        .unwrap_or_default();
    let saved = AppSettings::load().parse_saved_wifi_phones();

    let adb_for_mdns = adb_opt.clone();
    let mdns_handle = thread::spawn(move || discover_mdns_adb_services(adb_for_mdns.as_ref()));
    let (tcp_5555, saved_online) = scan_lan_tcp_phones(&saved, &already_connected);
    let mdns_found = mdns_handle.join().unwrap_or_default();

    if let Ok(mut g) = h.state.lock() {
        g.discovered_mdns = mdns_found;
        g.discovered_5555 = tcp_5555;
        g.discovered_saved = saved_online;
    }

    drop(_reset_guard);
    get_wifi_scan_snapshot()
}

/// Trigger an asynchronous LAN Wi-Fi phone scan (no-op if a scan is already in progress).
pub fn trigger_wifi_scan() {
    if hub().wifi_scanning.load(Ordering::Acquire) {
        return;
    }
    let _ = thread::Builder::new()
        .name("phone-wifi-scan".into())
        .spawn(|| {
            let _ = scan_wifi_phones_blocking();
        });
}

pub fn get_wifi_scan_snapshot() -> WifiScanSnapshot {
    let scanning = hub().wifi_scanning.load(Ordering::Acquire);
    let Ok(mut g) = hub().state.lock() else {
        return WifiScanSnapshot {
            adb_ready: false,
            adb_path: String::new(),
            scanning,
            last_error: String::new(),
            phones: Vec::new(),
        };
    };
    if g.adb_exe.is_none() {
        g.adb_exe = locate_adb_exe();
    }
    let adb_path = g
        .adb_exe
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let adb_ready = !adb_path.is_empty();
    let last_error = g.last_scan_error.clone();
    let phones = g.build_scanned_wifi_phones();
    WifiScanSnapshot {
        adb_ready,
        adb_path,
        scanning,
        last_error,
        phones,
    }
}

pub fn list_devices() -> Vec<PhoneDeviceInfo> {
    let Ok(mut g) = hub().state.lock() else {
        return Vec::new();
    };
    g.build_device_list()
}

pub fn active_device() -> Option<PhoneDeviceInfo> {
    list_devices().into_iter().find(|d| d.active)
}

pub fn current_max_dim() -> u16 {
    hub().max_dim.load(Ordering::Acquire)
}

pub fn set_viewer_open(open: bool) {
    ensure_scanner_started();
    if open {
        hub().viewer_open.store(true, Ordering::Release);
        thread::spawn(|| {
            refresh_adb_devices_once();
            ensure_active_transport_running();
            notify_all_phone_ui();
        });
    } else {
        // Atomically mark closed, cancel active ADB session (shutting down its socket immediately),
        // and pause all app streams under the same lock so background threads cannot race past close.
        let old_adb = if let Ok(mut g) = hub().state.lock() {
            hub().viewer_open.store(false, Ordering::Release);
            for app in &mut g.app_devices {
                if app.last_sent_paused != Some(true) {
                    let _ = app.tx.send(PhoneCmd::SetPaused(true));
                    app.last_sent_paused = Some(true);
                }
            }
            g.active_adb.take()
        } else {
            hub().viewer_open.store(false, Ordering::Release);
            None
        };
        if let Some(sess) = old_adb {
            abort_adb_session(&sess);
        }
        crate::gui::notify_phone_state_changed();
    }
}

/// Start transport for the current active phone ONLY if the viewer is still open.
pub fn refresh_active_if_viewer_open() {
    if hub().viewer_open.load(Ordering::Acquire) {
        ensure_active_transport_running();
        notify_all_phone_ui();
    }
}

pub fn select_device(device_id: &str) -> bool {
    let found = {
        let Ok(mut g) = hub().state.lock() else {
            return false;
        };
        let list = g.build_device_list();
        if list.iter().any(|d| d.id == device_id) {
            if g.pending_app_reconnect
                .as_ref()
                .is_some_and(|p| p.full_id != device_id)
            {
                g.pending_app_reconnect = None;
            }
            g.user_selected_id = Some(device_id.to_string());
            g.active_id = Some(device_id.to_string());
            true
        } else {
            false
        }
    };
    if found {
        phone_viewer::notify_device_switched();
        ensure_active_transport_running();
        notify_all_phone_ui();
    }
    found
}

/// Connect a LAN/Wi-Fi ADB phone (`ip` or `ip:port`) via `adb connect`, persist it, and select it.
pub fn connect_wifi_adb(endpoint: &str) -> Result<String, String> {
    let ep = normalize_wifi_endpoint(endpoint).ok_or_else(|| {
        "请输入有效的 IP 或 IP:端口（如 192.168.1.100 或 192.168.1.100:34727）".to_string()
    })?;
    let adb = ensure_adb_exe()?;
    let mut cmd = Command::new(&adb);
    cmd.args(["connect", &ep]);
    let out = run_cmd_with_timeout(&mut cmd, Duration::from_secs(6))
        .ok_or_else(|| "adb connect 超时，请确认手机与电脑在同一 Wi-Fi".to_string())?;
    let txt = format!(
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .trim()
    .to_string();
    let lower = txt.to_ascii_lowercase();
    if out.status.success() && (lower.contains("connected to") || lower.contains("already connected"))
    {
        refresh_adb_devices_once();
        let target_id = format!("adb:{ep}");
        if !select_device(&target_id) {
            return Err(format!(
                "已连接 {ep}，但设备尚未就绪（请在手机上确认允许此电脑调试后重试）"
            ));
        }
        let friendly = hub()
            .state
            .lock()
            .ok()
            .and_then(|g| {
                g.market_names.get(&ep).cloned().or_else(|| {
                    g.adb_devices
                        .iter()
                        .find(|d| d.serial == ep)
                        .map(|d| d.model.clone())
                })
            })
            .unwrap_or_default();
        let mut cfg = AppSettings::load();
        cfg.upsert_saved_wifi_phone(&ep, &friendly);
        let _ = cfg.save();

        notify_all_phone_ui();
        Ok(if friendly.is_empty() {
            ep
        } else {
            format!("{friendly} ({ep})")
        })
    } else {
        Err(if txt.is_empty() {
            "无线连接失败，请确认手机与电脑在同一 Wi-Fi 且已开启无线调试".to_string()
        } else {
            txt
        })
    }
}

/// Disconnect a Wi-Fi ADB phone cleanly.
pub fn disconnect_wifi_adb(endpoint: &str) -> Result<String, String> {
    let ep = endpoint.trim();
    if ep.is_empty() {
        return Err("Empty endpoint".to_string());
    }
    let target_id = format!("adb:{ep}");
    let was_active_adb = hub()
        .state
        .lock()
        .ok()
        .is_some_and(|g| g.active_adb.as_ref().is_some_and(|s| s.device_id == target_id));
    if was_active_adb {
        stop_active_adb_session();
    }
    let adb = ensure_adb_exe()?;
    let mut cmd = Command::new(&adb);
    cmd.args(["disconnect", ep]);
    let out = run_cmd_with_timeout(&mut cmd, Duration::from_secs(3))
        .ok_or_else(|| "adb disconnect 超时".to_string())?;
    refresh_adb_devices_once();
    notify_all_phone_ui();
    if out.status.success() {
        Ok(ep.to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Pair an Android 11+ phone over Wi-Fi using the 6-digit Wireless Debugging pairing code
/// (`adb pair ip:pair_port code`), then auto-discover and connect its wireless debugging port.
pub fn pair_wifi_adb(pair_endpoint: &str, code: &str) -> Result<String, String> {
    let (ip, port) = parse_ipv4_endpoint(pair_endpoint).ok_or_else(|| {
        "配对地址格式错误，请填写 IP:配对端口（如 192.168.1.100:37821）".to_string()
    })?;
    let clean_code: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    if clean_code.len() != 6 {
        return Err("请输入手机上显示的 6 位数字配对码".to_string());
    }
    let ep = format!("{ip}:{port}");
    let adb = ensure_adb_exe()?;
    let mut cmd = Command::new(&adb);
    cmd.args(["pair", &ep, &clean_code]);
    let out = run_cmd_with_timeout(&mut cmd, Duration::from_secs(8))
        .ok_or_else(|| "adb pair 超时，请确认手机停留在配对码界面".to_string())?;
    let txt = format!(
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .trim()
    .to_string();
    let lower = txt.to_ascii_lowercase();
    if !(out.status.success() && lower.contains("successfully paired")) {
        return Err(if txt.is_empty() {
            "无线配对失败，请检查配对端口和 6 位配对码是否过期".to_string()
        } else {
            txt
        });
    }

    thread::sleep(Duration::from_millis(350));
    let mdns = discover_mdns_adb_services(Some(&adb));
    if let Some(svc) = mdns.iter().find(|m| !m.is_pairing && m.ip == ip) {
        let connect_ep = format!("{}:{}", svc.ip, svc.port);
        if let Ok(connected_label) = connect_wifi_adb(&connect_ep) {
            return Ok(format!("配对并自动连接成功：{connected_label}"));
        }
    }
    refresh_adb_devices_once();
    let _ = scan_wifi_phones_blocking();
    Ok(format!(
        "配对成功（{ip}）！请点击下方扫描到的该手机「一键连接」或输入无线调试界面的连接端口"
    ))
}

/// Convert an attached USB ADB phone to wireless Wi-Fi mode (`adb tcpip 5555` -> `adb connect <wlan_ip>:5555`).
pub fn enable_usb_wifi_mode(usb_serial: &str) -> Result<String, String> {
    let serial = usb_serial.trim();
    if serial.is_empty() || is_wifi_adb_serial(serial) {
        return Err("当前设备已是无线连接或序列号无效".to_string());
    }
    let adb = ensure_adb_exe()?;
    let wlan_ip = query_device_wlan_ip(&adb, serial)
        .ok_or_else(|| "未检测到手机 Wi-Fi IP，请确认手机已连接到与电脑相同的 Wi-Fi".to_string())?;
    let mut tcpip_cmd = Command::new(&adb);
    tcpip_cmd.args(["-s", serial, "tcpip", "5555"]);
    let tcpip_out = run_cmd_with_timeout(&mut tcpip_cmd, Duration::from_secs(4))
        .ok_or_else(|| "开启手机无线端口超时".to_string())?;
    if !tcpip_out.status.success() {
        let err = String::from_utf8_lossy(&tcpip_out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "开启手机 Wi-Fi 5555 端口失败".to_string()
        } else {
            err
        });
    }

    let wifi_ep = format!("{wlan_ip}:5555");
    let mut last_err = String::new();
    for attempt in 0..6 {
        thread::sleep(Duration::from_millis(if attempt == 0 { 700 } else { 450 }));
        match connect_wifi_adb(&wifi_ep) {
            Ok(label) => {
                return Ok(format!("已切换为 Wi-Fi 无线直控：{label}（可拔掉数据线）"));
            }
            Err(e) => last_err = e,
        }
    }
    Err(format!("已开启 5555 端口但无线连接失败：{last_err}"))
}

pub fn register_app_phone_session(
    raw_id: String,
    name: String,
    is_lan: bool,
    tx: mpsc::Sender<PhoneCmd>,
) -> (u32, bool) {
    let sid = hub().next_session_id.fetch_add(1, Ordering::Relaxed);
    let full_id = format!("app:{raw_id}");
    let open = hub().viewer_open.load(Ordering::Acquire);
    let (is_active, switched) = {
        let Ok(mut g) = hub().state.lock() else {
            return (sid, true);
        };
        let now = Instant::now();
        let existed = g.app_devices.iter().any(|e| e.id == raw_id);
        let is_recent_reconnect = g
            .recent_app_seen
            .get(&raw_id)
            .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(60));
        g.recent_app_seen.insert(raw_id.clone(), now);

        let prev_active = g.active_id.clone();
        let was_pending_this = g
            .pending_app_reconnect
            .as_ref()
            .is_some_and(|p| p.full_id == full_id);
        if was_pending_this {
            g.pending_app_reconnect = None;
        }
        let user_pinned_other = g
            .user_selected_id
            .as_deref()
            .is_some_and(|uid| uid != full_id && prev_active.as_deref() == Some(uid));
        let has_active_adb = prev_active
            .as_deref()
            .is_some_and(|aid| aid.starts_with("adb:"));
        let other_app_active = prev_active
            .as_deref()
            .is_some_and(|aid| aid.starts_with("app:") && aid != full_id);
        let will_focus = !user_pinned_other
            && !has_active_adb
            && (!other_app_active || !existed && !is_recent_reconnect || was_pending_this);
        if will_focus {
            g.active_id = Some(full_id.clone());
        }
        let init_paused = !(open && will_focus);
        g.app_devices.retain(|e| e.id != raw_id);
        g.app_devices.push(AppPhoneEntry {
            id: raw_id,
            name,
            is_lan,
            session_id: sid,
            tx,
            last_sent_paused: Some(init_paused),
            last_sent_max_dim: None,
        });
        let list = g.build_device_list();
        let now_active = list.iter().any(|d| d.id == full_id && d.active);
        let did_switch = prev_active.as_deref() != g.active_id.as_deref();
        (now_active, did_switch)
    };
    if switched {
        phone_viewer::notify_device_switched();
    } else {
        phone_viewer::notify_state_changed();
    }
    if open && is_active {
        ensure_active_transport_running();
    }
    (sid, !(open && is_active))
}

pub fn unregister_app_phone_session(raw_id: &str, session_id: u32, graceful_close: bool) {
    let full_id = format!("app:{raw_id}");
    let switched = if let Ok(mut g) = hub().state.lock() {
        let prev_active = g.active_id.clone();
        let removed = g
            .app_devices
            .iter()
            .find(|e| e.id == raw_id && e.session_id == session_id)
            .map(|e| (e.name.clone(), e.is_lan));
        g.app_devices
            .retain(|e| !(e.id == raw_id && e.session_id == session_id));
        if let Some((name, is_lan)) = removed {
            let was_active = prev_active.as_deref() == Some(full_id.as_str())
                || g.user_selected_id.as_deref() == Some(full_id.as_str());
            if !graceful_close
                && was_active
                && !g.app_devices.iter().any(|e| e.id == raw_id)
            {
                g.pending_app_reconnect = Some(PendingAppReconnect {
                    raw_id: raw_id.to_string(),
                    full_id: full_id.clone(),
                    name,
                    is_lan,
                    disconnected_at: Instant::now(),
                });
            } else if g
                .pending_app_reconnect
                .as_ref()
                .is_some_and(|p| p.full_id == full_id)
            {
                g.pending_app_reconnect = None;
            }
        }
        let _ = g.build_device_list();
        prev_active.as_deref() != g.active_id.as_deref()
    } else {
        false
    };
    if switched {
        phone_viewer::notify_device_switched();
    } else {
        phone_viewer::notify_state_changed();
    }
    if hub().viewer_open.load(Ordering::Acquire) {
        ensure_active_transport_running();
    }
}

pub fn on_app_video_frame(raw_id: &str, w: u16, h: u16, seq: u32, is_key: bool, h264: &[u8]) {
    if !hub().viewer_open.load(Ordering::Acquire) {
        return;
    }
    let full_id = format!("app:{raw_id}");
    let is_active = hub()
        .state
        .lock()
        .ok()
        .and_then(|g| g.active_id.clone())
        .as_deref()
        == Some(full_id.as_str());
    if is_active {
        phone_viewer::push_h264_frame(w, h, seq, is_key, h264);
    }
}

fn abort_adb_session(sess: &ActiveAdbSession) {
    sess.cancel.store(true, Ordering::SeqCst);
    if let Ok(mut guard) = sess.shutdown_sock.lock()
        && let Some(s) = guard.take()
    {
        let _ = s.shutdown(Shutdown::Both);
    }
}

fn stop_active_adb_session() {
    let old = hub()
        .state
        .lock()
        .ok()
        .and_then(|mut g| g.active_adb.take());
    if let Some(sess) = old {
        abort_adb_session(&sess);
        drop(sess.tx);
    }
}

struct PendingAdbSpawn {
    device_id: String,
    serial: String,
    adb_exe: PathBuf,
    rx: mpsc::Receiver<PhoneCmd>,
    cancel: Arc<AtomicBool>,
    direct_wifi: Arc<AtomicBool>,
    shutdown_sock: Arc<Mutex<Option<TcpStream>>>,
}

/// Atomically reconcile the active phone transport under a single lock acquisition
/// (eliminates viewer-close and concurrent double-spawn races).
fn ensure_active_transport_running() {
    let (old_to_abort, pending_spawn): (Option<ActiveAdbSession>, Option<PendingAdbSpawn>) = {
        let Ok(mut g) = hub().state.lock() else {
            return;
        };
        if !hub().viewer_open.load(Ordering::Acquire) {
            for app in &mut g.app_devices {
                if app.last_sent_paused != Some(true) {
                    let _ = app.tx.send(PhoneCmd::SetPaused(true));
                    app.last_sent_paused = Some(true);
                }
            }
            (g.active_adb.take(), None)
        } else {
            let list = g.build_device_list();
            let active = list.into_iter().find(|d| d.active);
            let active_id = active.as_ref().map(|d| d.id.clone());

            let want_dim = hub().max_dim.load(Ordering::Acquire);
            for app in &mut g.app_devices {
                let full = format!("app:{}", app.id);
                let should_stream = active_id.as_deref() == Some(full.as_str());
                let want_paused = !should_stream;
                let pause_changed = app.last_sent_paused != Some(want_paused);
                if pause_changed {
                    let _ = app.tx.send(PhoneCmd::SetPaused(want_paused));
                    app.last_sent_paused = Some(want_paused);
                }
                if should_stream {
                    let dim_changed = app.last_sent_max_dim != Some(want_dim);
                    if dim_changed {
                        let _ = app.tx.send(PhoneCmd::SetMaxDim(want_dim));
                        app.last_sent_max_dim = Some(want_dim);
                    }
                    if pause_changed || dim_changed {
                        let _ = app.tx.send(PhoneCmd::Keyframe);
                    }
                }
            }

            let mut keep_existing = false;
            if let Some(ref cur) = g.active_adb
                && !cur.cancel.load(Ordering::Acquire)
                && active_id.as_deref() == Some(cur.device_id.as_str())
            {
                keep_existing = true;
            }
            let old = if !keep_existing {
                g.active_adb.take()
            } else {
                None
            };

            let spawn_plan = if !keep_existing
                && let Some(dev) = active
                && dev.transport.is_adb()
                && let Some(adb_exe) = g.adb_exe.clone()
            {
                let (tx, rx) = mpsc::channel::<PhoneCmd>();
                let cancel = Arc::new(AtomicBool::new(false));
                let direct_wifi = Arc::new(AtomicBool::new(false));
                let shutdown_sock = Arc::new(Mutex::new(None));
                g.active_adb = Some(ActiveAdbSession {
                    device_id: dev.id.clone(),
                    tx,
                    cancel: Arc::clone(&cancel),
                    direct_wifi: Arc::clone(&direct_wifi),
                    shutdown_sock: Arc::clone(&shutdown_sock),
                });
                Some(PendingAdbSpawn {
                    device_id: dev.id,
                    serial: dev.serial,
                    adb_exe,
                    rx,
                    cancel,
                    direct_wifi,
                    shutdown_sock,
                })
            } else {
                None
            };
            (old, spawn_plan)
        }
    };

    if let Some(old) = old_to_abort {
        abort_adb_session(&old);
        drop(old.tx);
    }

    if let Some(sp) = pending_spawn {
        let cancel_fail = Arc::clone(&sp.cancel);
        let dev_id_fail = sp.device_id.clone();
        if thread::Builder::new()
            .name("phone-adb-sess".into())
            .spawn(move || {
                run_adb_mirror_session(
                    &sp.device_id,
                    &sp.serial,
                    &sp.adb_exe,
                    sp.rx,
                    &sp.cancel,
                    &sp.direct_wifi,
                    &sp.shutdown_sock,
                );
                sp.cancel.store(true, Ordering::SeqCst);
                sp.direct_wifi.store(false, Ordering::Release);
                if let Ok(mut g) = sp.shutdown_sock.lock() {
                    *g = None;
                }
                if let Ok(mut g) = hub().state.lock()
                    && g.active_adb.as_ref().is_some_and(|s| {
                        s.device_id == sp.device_id && Arc::ptr_eq(&s.cancel, &sp.cancel)
                    })
                {
                    g.active_adb = None;
                }
                notify_all_phone_ui();
            })
            .is_err()
        {
            // Roll back reserved active_adb slot if OS thread spawn failed so scanner can retry
            cancel_fail.store(true, Ordering::SeqCst);
            if let Ok(mut g) = hub().state.lock()
                && g.active_adb.as_ref().is_some_and(|s| {
                    s.device_id == dev_id_fail && Arc::ptr_eq(&s.cancel, &cancel_fail)
                })
            {
                g.active_adb = None;
            }
        }
    }
}

fn write_embedded_jar_to_temp() -> io::Result<PathBuf> {
    let path = std::env::temp_dir().join("rustkvm-adb.jar");
    let need_write = match std::fs::read(&path) {
        Ok(existing) => existing != EMBEDDED_ADB_JAR,
        Err(_) => true,
    };
    if need_write {
        std::fs::write(&path, EMBEDDED_ADB_JAR)?;
    }
    Ok(path)
}

fn generate_session_key() -> Option<([u8; 32], String)> {
    let mut raw = [0u8; 32];
    if !crate::win32::fill_csprng_bytes(&mut raw) {
        return None;
    }
    let mut hex = String::with_capacity(64);
    for b in raw {
        let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}"));
    }
    Some((raw, hex))
}

fn hmac_domain(key: &[u8; 32], domain: &[u8], nonce_c: &[u8; 16], nonce_s: &[u8; 16]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(domain.len() + 32);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(nonce_c);
    msg.extend_from_slice(nonce_s);
    auth::hmac_sha256(key, &msg)
}

fn read_exact_with_deadline(stream: &mut TcpStream, dst: &mut [u8], deadline: Instant) -> bool {
    let mut off = 0usize;
    while off < dst.len() {
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let rem = deadline.saturating_duration_since(now);
        let _ = stream.set_read_timeout(Some(rem.min(Duration::from_millis(500))));
        match stream.read(&mut dst[off..]) {
            Ok(0) => return false,
            Ok(n) => off += n,
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => return false,
        }
    }
    true
}

/// Mutual HMAC-SHA256 challenge-response + AES-256-GCM stream setup with strict total deadline,
/// enforced identically on BOTH Wi-Fi Direct TCP and `adb forward` channels.
fn handshake_and_wrap_encrypted(
    mut stream: TcpStream,
    session_key: &[u8; 32],
) -> Option<(EncryptedReader<TcpStream>, EncryptedWriter<TcpStream>, TcpStream)> {
    let deadline = Instant::now() + Duration::from_millis(2200);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_millis(900)));

    let mut nonce_c = [0u8; 16];
    if !crate::win32::fill_csprng_bytes(&mut nonce_c) {
        return None;
    }
    stream.write_all(&nonce_c).ok()?;
    stream.flush().ok()?;

    let mut srv_hello = [0u8; 48];
    if !read_exact_with_deadline(&mut stream, &mut srv_hello, deadline) {
        return None;
    }
    let mut nonce_s = [0u8; 16];
    nonce_s.copy_from_slice(&srv_hello[0..16]);
    let expected_mac_s = hmac_domain(session_key, b"RKVM-PHONE-S:", &nonce_c, &nonce_s);
    if !auth::constant_time_eq(&srv_hello[16..48], &expected_mac_s) {
        return None;
    }

    let mac_c = hmac_domain(session_key, b"RKVM-PHONE-C:", &nonce_c, &nonce_s);
    stream.write_all(&mac_c).ok()?;
    stream.flush().ok()?;

    let mut ack = [0u8; 1];
    if !read_exact_with_deadline(&mut stream, &mut ack, deadline) {
        return None;
    }
    if ack[0] != WIFI_HANDSHAKE_OK {
        return None;
    }

    let s2c_key_bytes = hmac_domain(session_key, b"RKVM-S2C-KEY:", &nonce_c, &nonce_s);
    let c2s_key_bytes = hmac_domain(session_key, b"RKVM-C2S-KEY:", &nonce_c, &nonce_s);
    let s2c_iv_full = hmac_domain(session_key, b"RKVM-S2C-IV:", &nonce_c, &nonce_s);
    let c2s_iv_full = hmac_domain(session_key, b"RKVM-C2S-IV:", &nonce_c, &nonce_s);
    let s2c_iv: [u8; 4] = s2c_iv_full[0..4].try_into().ok()?;
    let c2s_iv: [u8; 4] = c2s_iv_full[0..4].try_into().ok()?;

    let tx_stream = stream.try_clone().ok()?;
    let shutdown_handle = stream.try_clone().ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
    let _ = tx_stream.set_write_timeout(Some(Duration::from_millis(800)));

    let enc_rx = EncryptedReader::new(stream, Aes256GcmKey::new(&s2c_key_bytes), s2c_iv);
    let enc_tx = EncryptedWriter::new(tx_stream, Aes256GcmKey::new(&c2s_key_bytes), c2s_iv);
    Some((enc_rx, enc_tx, shutdown_handle))
}

fn run_adb_mirror_session(
    device_id: &str,
    serial: &str,
    adb_exe: &PathBuf,
    rx: mpsc::Receiver<PhoneCmd>,
    cancel: &Arc<AtomicBool>,
    direct_wifi: &Arc<AtomicBool>,
    shutdown_sock: &Arc<Mutex<Option<TcpStream>>>,
) {
    let jar_local = match write_embedded_jar_to_temp() {
        Ok(p) => p,
        Err(e) => {
            phone_viewer::set_notice(format!("ADB temp jar error: {e}"));
            return;
        }
    };
    let Some((session_key, session_key_hex)) = generate_session_key() else {
        phone_viewer::set_notice("OS CSPRNG unavailable for phone session".to_string());
        return;
    };

    let wifi_target_ip: Option<Ipv4Addr> = if is_wifi_adb_serial(serial) {
        parse_ipv4_endpoint(serial)
            .map(|(ip, _)| ip)
            .or_else(|| query_device_wlan_ip(adb_exe, serial))
    } else {
        None
    };

    // 1. Push embedded ~20KB zero-a11y agent jar
    let mut push_cmd = Command::new(adb_exe);
    push_cmd
        .args(["-s", serial, "push"])
        .arg(&jar_local)
        .arg(REMOTE_ADB_JAR_PATH);
    let push_ok = run_cmd_with_timeout(&mut push_cmd, Duration::from_secs(8))
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !push_ok || cancel.load(Ordering::Acquire) {
        return;
    }

    // 2. Reserve fallback `adb forward` port (used for USB or if phone blocks inbound LAN TCP)
    let mut fwd_cmd = Command::new(adb_exe);
    fwd_cmd.args([
        "-s",
        serial,
        "forward",
        "tcp:0",
        &format!("localabstract:{ADB_ABSTRACT_SOCKET}"),
    ]);
    let local_port: u16 = run_cmd_with_timeout(&mut fwd_cmd, Duration::from_secs(3))
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u16>().ok())
        .unwrap_or(0);

    struct ForwardGuard {
        adb: PathBuf,
        serial: String,
        port: u16,
    }
    impl Drop for ForwardGuard {
        fn drop(&mut self) {
            if self.port > 0 {
                let mut rm = Command::new(&self.adb);
                rm.args([
                    "-s",
                    &self.serial,
                    "forward",
                    "--remove",
                    &format!("tcp:{}", self.port),
                ]);
                let _ = run_cmd_with_timeout(&mut rm, Duration::from_secs(2));
            }
        }
    }
    let mut fwd_guard = Some(ForwardGuard {
        adb: adb_exe.clone(),
        serial: serial.to_string(),
        port: local_port,
    });

    if wifi_target_ip.is_none() && local_port == 0 {
        return;
    }

    // 3. Launch on-device `app_process` AdbServer with mandatory 256-bit ephemeral session key
    let init_dim = hub().max_dim.load(Ordering::Acquire);
    let shell_cmd = if wifi_target_ip.is_some() {
        format!(
            "CLASSPATH={REMOTE_ADB_JAR_PATH} app_process / com.rustkvm.adb.AdbServer {init_dim} {session_key_hex} wifi"
        )
    } else {
        format!(
            "CLASSPATH={REMOTE_ADB_JAR_PATH} app_process / com.rustkvm.adb.AdbServer {init_dim} {session_key_hex}"
        )
    };
    let mut child: Child = match Command::new(adb_exe)
        .args(["-s", serial, "shell", &shell_cmd])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return,
    };

    let ready = Arc::new(AtomicBool::new(false));
    let wifi_direct_port = Arc::new(AtomicU16::new(0));
    if let Some(stdout) = child.stdout.take() {
        let ready_c = Arc::clone(&ready);
        let port_c = Arc::clone(&wifi_direct_port);
        let _ = thread::Builder::new()
            .name("phone-adb-out".into())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line.contains("RKVM_ADB_READY") {
                        if let Some(p) = parse_ready_wifi_port(&line) {
                            port_c.store(p, Ordering::Release);
                        }
                        ready_c.store(true, Ordering::Release);
                    }
                    line.clear();
                }
            });
    }

    // 4. Wait for `RKVM_ADB_READY`, then prefer encrypted Wi-Fi Direct TCP with encrypted `adb forward` fallback
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut wrapped: Option<(EncryptedReader<TcpStream>, EncryptedWriter<TcpStream>, TcpStream)> =
        None;
    while Instant::now() < deadline && !cancel.load(Ordering::Acquire) {
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        if ready.load(Ordering::Acquire) {
            let dp = wifi_direct_port.load(Ordering::Acquire);
            if let Some(ip) = wifi_target_ip
                && dp > 0
                && let Ok(s) = TcpStream::connect_timeout(
                    &SocketAddr::V4(SocketAddrV4::new(ip, dp)),
                    Duration::from_millis(700),
                )
                && let Some(pair) = handshake_and_wrap_encrypted(s, &session_key)
            {
                direct_wifi.store(true, Ordering::Release);
                drop(fwd_guard.take());
                notify_all_phone_ui();
                wrapped = Some(pair);
                break;
            }
            if local_port > 0
                && let Ok(s) = TcpStream::connect_timeout(
                    &SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, local_port)),
                    Duration::from_millis(700),
                )
                && let Some(pair) = handshake_and_wrap_encrypted(s, &session_key)
            {
                wrapped = Some(pair);
                break;
            }
        }
        thread::sleep(Duration::from_millis(35));
    }

    if let Some((mut reader, mut tx_writer, shutdown_handle)) = wrapped {
        if let Ok(sh_clone) = shutdown_handle.try_clone()
            && let Ok(mut slot) = shutdown_sock.lock()
        {
            *slot = Some(sh_clone);
            if cancel.load(Ordering::Acquire) {
                if let Some(s) = slot.take() {
                    let _ = s.shutdown(Shutdown::Both);
                }
            }
        }
        let cancel_tx = Arc::clone(cancel);
        let tx_handle = thread::Builder::new()
            .name("phone-adb-tx".into())
            .spawn(move || {
                while !cancel_tx.load(Ordering::Acquire) {
                    match rx.recv_timeout(Duration::from_millis(200)) {
                        Ok(cmd) => {
                            if let Some(bytes) = encode_phone_cmd(&cmd)
                                && (tx_writer.write_all(&bytes).is_err()
                                    || tx_writer.flush().is_err())
                            {
                                cancel_tx.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .ok();

        let mut tag = [0u8; 1];
        while !cancel.load(Ordering::Acquire) {
            match reader.read_exact(&mut tag) {
                Ok(()) => match tag[0] {
                    0x01 => {
                        let mut hdr = [0u8; 13];
                        if reader.read_exact(&mut hdr).is_err() {
                            break;
                        }
                        let is_key = (hdr[0] & 1) != 0;
                        let w = u16::from_le_bytes([hdr[1], hdr[2]]);
                        let h = u16::from_le_bytes([hdr[3], hdr[4]]);
                        let seq = u32::from_le_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
                        let len = u32::from_le_bytes([hdr[9], hdr[10], hdr[11], hdr[12]]) as usize;
                        if len == 0 || len > 8 * 1024 * 1024 {
                            break;
                        }
                        let mut payload = vec![0u8; len];
                        if reader.read_exact(&mut payload).is_err() {
                            break;
                        }
                        let still_active = hub()
                            .state
                            .lock()
                            .ok()
                            .and_then(|g| g.active_id.clone())
                            .as_deref()
                            == Some(device_id);
                        if still_active {
                            phone_viewer::push_h264_frame(w, h, seq, is_key, &payload);
                        }
                    }
                    0x05 => {
                        let mut lb = [0u8; 2];
                        if reader.read_exact(&mut lb).is_err() {
                            break;
                        }
                        let len = u16::from_le_bytes(lb) as usize;
                        if len > 0 && len <= 4096 {
                            let mut buf = vec![0u8; len];
                            if reader.read_exact(&mut buf).is_err() {
                                break;
                            }
                            let msg = String::from_utf8_lossy(&buf).to_string();
                            phone_viewer::set_notice(msg);
                        }
                    }
                    _ => break,
                },
                Err(ref e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
        cancel.store(true, Ordering::SeqCst);
        // Unblock any stalled write_all in tx_handle BEFORE joining!
        let _ = shutdown_handle.shutdown(Shutdown::Both);
        let _ = child.kill();
        if let Some(h) = tx_handle {
            let _ = h.join();
        }
    }

    drop(fwd_guard);
    let _ = child.kill();
    let _ = child.wait();
}

fn send_cmd_to_active(cmd: PhoneCmd) {
    let Ok(g) = hub().state.lock() else {
        return;
    };
    let Some(ref active_id) = g.active_id else {
        return;
    };
    if let Some(ref adb) = g.active_adb
        && &adb.device_id == active_id
        && !adb.cancel.load(Ordering::Acquire)
    {
        let _ = adb.tx.send(cmd);
        return;
    }
    for app in &g.app_devices {
        if format!("app:{}", app.id) == *active_id {
            let _ = app.tx.send(cmd);
            return;
        }
    }
}

pub fn send_touch(action: u8, nx: u16, ny: u16) {
    send_cmd_to_active(PhoneCmd::Touch { action, nx, ny });
}

pub fn send_nav_key(keycode: u16) {
    send_cmd_to_active(PhoneCmd::NavKey(keycode));
}

pub fn send_scroll(nx: u16, ny: u16, vdelta: i16) {
    send_cmd_to_active(PhoneCmd::Scroll { nx, ny, vdelta });
}

pub fn send_text(text: String) {
    if !text.is_empty() {
        send_cmd_to_active(PhoneCmd::Text(text));
    }
}

pub fn request_unlock_prompt() {
    send_cmd_to_active(PhoneCmd::UnlockPrompt);
}

pub fn request_keyframe() {
    send_cmd_to_active(PhoneCmd::Keyframe);
}

pub fn set_max_dim(dim: u16) {
    let clamped = if dim == 0 { 0 } else { dim.clamp(480, 4096) };
    hub().max_dim.store(clamped, Ordering::Release);
    if let Ok(mut g) = hub().state.lock()
        && let Some(active_id) = g.active_id.clone()
    {
        for app in &mut g.app_devices {
            if format!("app:{}", app.id) == active_id {
                app.last_sent_max_dim = Some(clamped);
            }
        }
    }
    send_cmd_to_active(PhoneCmd::SetMaxDim(clamped));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_adb_devices_filters_and_deduplicates_mdns() {
        let sample = "\
List of devices attached
192.168.1.102:34727    device product:demo_phone model:DemoPhone15 device:demo_phone transport_id:17
192.168.1.101:45455    device product:demo_tab model:Demo_Tablet_Pro device:demo_tab transport_id:16
adb-0000demo-ab12cd._adb-tls-connect._tcp. device product:demo_phone model:DemoPhone15 device:demo_phone transport_id:18
192.168.1.99:5555      offline transport_id:19
emulator-5554          unauthorized transport_id:20
";
        let devs = parse_adb_devices_output(sample);
        assert_eq!(devs.len(), 2);
        assert_eq!(devs[0].serial, "192.168.1.102:34727");
        assert_eq!(devs[0].model, "DemoPhone15");
        assert_eq!(devs[1].serial, "192.168.1.101:45455");
        assert_eq!(devs[1].model, "Demo Tablet Pro");

        // Even when mDNS appears BEFORE ip:port, direct ip:port replaces mDNS
        let reversed = "\
List of devices attached
adb-0000demo-ab12cd._adb-tls-connect._tcp. device product:demo_phone model:DemoPhone15 device:demo_phone transport_id:18
192.168.1.102:34727    device product:demo_phone model:DemoPhone15 device:demo_phone transport_id:17
";
        let devs2 = parse_adb_devices_output(reversed);
        assert_eq!(devs2.len(), 1);
        assert_eq!(devs2[0].serial, "192.168.1.102:34727");

        // Two distinct physical phones of the SAME model MUST NOT be merged!
        let two_same_model = "\
List of devices attached
192.168.1.102:34727    device product:demo_phone model:DemoPhone15 device:demo_phone transport_id:17
192.168.1.103:41002    device product:demo_phone model:DemoPhone15 device:demo_phone transport_id:19
";
        let devs3 = parse_adb_devices_output(two_same_model);
        assert_eq!(devs3.len(), 2);
        assert_eq!(devs3[0].serial, "192.168.1.102:34727");
        assert_eq!(devs3[1].serial, "192.168.1.103:41002");
    }

    #[test]
    fn test_encode_phone_cmd_binary_layout() {
        assert_eq!(
            encode_phone_cmd(&PhoneCmd::Touch {
                action: 0,
                nx: 0x1234,
                ny: 0xABCD,
            }),
            Some(vec![0x10, 0x00, 0x34, 0x12, 0xCD, 0xAB])
        );
        assert_eq!(
            encode_phone_cmd(&PhoneCmd::NavKey(ANDROID_KEY_BACK)),
            Some(vec![0x11, 0x04, 0x00])
        );
        assert_eq!(
            encode_phone_cmd(&PhoneCmd::Scroll {
                nx: 1000,
                ny: 2000,
                vdelta: -120,
            }),
            Some(vec![0x12, 0xE8, 0x03, 0xD0, 0x07, 0x88, 0xFF])
        );
        let txt = encode_phone_cmd(&PhoneCmd::Text("你好".to_string())).unwrap();
        assert_eq!(txt[0], 0x13);
        assert_eq!(u16::from_le_bytes([txt[1], txt[2]]), 6);
        assert_eq!(&txt[3..], "你好".as_bytes());
        assert_eq!(encode_phone_cmd(&PhoneCmd::Keyframe), Some(vec![0x14]));
        assert_eq!(
            encode_phone_cmd(&PhoneCmd::SetMaxDim(1920)),
            Some(vec![0x15, 0x80, 0x07])
        );
        assert_eq!(encode_phone_cmd(&PhoneCmd::UnlockPrompt), Some(vec![0x16]));
        assert_eq!(encode_phone_cmd(&PhoneCmd::SetPaused(true)), None);
    }

    #[test]
    fn test_embedded_adb_jar_is_valid_zip_archive() {
        assert!(EMBEDDED_ADB_JAR.len() > 2000);
        assert_eq!(&EMBEDDED_ADB_JAR[..2], b"PK");
    }

    #[test]
    fn test_is_lan_peer_ip_handles_ipv4_mapped_and_wireguard() {
        assert!(is_lan_peer_ip("192.168.1.102".parse::<IpAddr>().unwrap()));
        assert!(is_lan_peer_ip(
            "::ffff:192.168.1.102".parse::<IpAddr>().unwrap()
        ));
        assert!(is_lan_peer_ip("10.0.0.5".parse::<IpAddr>().unwrap()));
        assert!(is_lan_peer_ip("172.16.8.9".parse::<IpAddr>().unwrap()));
        assert!(!is_lan_peer_ip("10.77.26.2".parse::<IpAddr>().unwrap()));
        assert!(!is_lan_peer_ip(
            "::ffff:203.0.113.42".parse::<IpAddr>().unwrap()
        ));
        assert!(!is_lan_peer_ip("203.0.113.42".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_wifi_endpoint_normalization_subnet_and_adb_probe() {
        assert_eq!(
            normalize_wifi_endpoint("192.168.1.102"),
            Some("192.168.1.102:5555".to_string())
        );
        assert_eq!(
            normalize_wifi_endpoint(" 192.168.1.101:45455 "),
            Some("192.168.1.101:45455".to_string())
        );
        assert_eq!(normalize_wifi_endpoint("192.168.1.101:0"), None);
        assert_eq!(normalize_wifi_endpoint("not-an-ip"), None);
        assert_eq!(
            parse_ready_wifi_port("RKVM_ADB_READY 1600x2560 WIFI_PORT=34751\n"),
            Some(34751)
        );
        assert_eq!(parse_ready_wifi_port("RKVM_ADB_READY 1080x2400"), None);
        assert_eq!(
            parse_wlan_ip_from_shell(
                "    inet 192.168.1.101/24 brd 192.168.1.255 scope global wlan0\n"
            ),
            Some(Ipv4Addr::new(192, 168, 1, 101))
        );
        // /24 with .253 host MUST still scan all 253 other hosts (regression: previously misdetected /30!)
        let h24_edge = subnet_hosts_to_scan(
            Ipv4Addr::new(192, 168, 1, 253),
            Ipv4Addr::new(255, 255, 255, 0),
        );
        assert_eq!(h24_edge.len(), 253);
        assert!(h24_edge.contains(&Ipv4Addr::new(192, 168, 1, 1)));
        // /25 subnet (126 hosts minus self = 125)
        let h25 = subnet_hosts_to_scan(
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(255, 255, 255, 128),
        );
        assert_eq!(h25.len(), 125);
        assert!(!h25.contains(&Ipv4Addr::new(192, 168, 1, 128)));
        // /31 and /32 masks must never expand to /24
        assert!(
            subnet_hosts_to_scan(Ipv4Addr::new(192, 168, 1, 10), Ipv4Addr::new(255, 255, 255, 254))
                .is_empty()
        );
        assert!(
            subnet_hosts_to_scan(Ipv4Addr::new(192, 168, 1, 10), Ipv4Addr::new(255, 255, 255, 255))
                .is_empty()
        );
        // /23 subnet (510 hosts minus self = 509)
        let h23 = subnet_hosts_to_scan(
            Ipv4Addr::new(192, 168, 2, 10),
            Ipv4Addr::new(255, 255, 254, 0),
        );
        assert_eq!(h23.len(), 509);
        assert!(h23.contains(&Ipv4Addr::new(192, 168, 3, 254)));
        // ADB CNXN probe & 24-byte banner validation check
        let probe = build_adb_cnxn_probe();
        assert_eq!(&probe[0..4], b"CNXN");
        assert!(is_valid_adb_banner_header(&probe));
        let mut bad_banner = probe;
        bad_banner[20] ^= 0xFF;
        assert!(!is_valid_adb_banner_header(&bad_banner));
    }

    #[test]
    fn test_mdns_parser_extracts_adb_and_rejects_ttl0_and_malformed_bounds() {
        let q = build_mdns_ptr_query("_adb-tls-connect._tcp.local");
        assert!(q.len() > 20);
        assert_eq!(&q[q.len() - 4..], &[0x00, 0x0C, 0x80, 0x01]);

        fn push_name(buf: &mut Vec<u8>, name: &str) {
            for label in name.split('.') {
                buf.push(label.len() as u8);
                buf.extend_from_slice(label.as_bytes());
            }
            buf.push(0);
        }
        let build_resp = |ttl: u32, svc: &str| {
            let mut resp = Vec::new();
            resp.extend_from_slice(&[0x00, 0x00, 0x84, 0x00, 0, 0, 0, 3, 0, 0, 0, 0]);
            push_name(&mut resp, svc);
            let mut ptr_rdata = Vec::new();
            let full_inst = format!("adb-demo.{svc}");
            push_name(&mut ptr_rdata, &full_inst);
            resp.extend_from_slice(&[0, 12, 0, 1]);
            resp.extend_from_slice(&ttl.to_be_bytes());
            resp.extend_from_slice(&(ptr_rdata.len() as u16).to_be_bytes());
            resp.extend_from_slice(&ptr_rdata);

            push_name(&mut resp, &full_inst);
            let mut srv_rdata = vec![0, 0, 0, 0];
            srv_rdata.extend_from_slice(&41235u16.to_be_bytes());
            push_name(&mut srv_rdata, "phone.local");
            resp.extend_from_slice(&[0, 33, 0, 1]);
            resp.extend_from_slice(&ttl.to_be_bytes());
            resp.extend_from_slice(&(srv_rdata.len() as u16).to_be_bytes());
            resp.extend_from_slice(&srv_rdata);

            push_name(&mut resp, "phone.local");
            resp.extend_from_slice(&[0, 1, 0, 1]);
            resp.extend_from_slice(&ttl.to_be_bytes());
            resp.extend_from_slice(&[0, 4, 192, 168, 1, 102]);
            resp
        };

        let valid = build_resp(120, "_adb-tls-connect._tcp.local");
        let parsed = parse_mdns_response(&valid, Ipv4Addr::new(192, 168, 1, 102));
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].instance, "adb-demo");
        assert_eq!(parsed[0].ip, Ipv4Addr::new(192, 168, 1, 102));
        assert_eq!(parsed[0].port, 41235);
        assert!(!parsed[0].is_pairing);

        // TTL == 0 goodbye revocation MUST be ignored
        let goodbye = build_resp(0, "_adb-tls-connect._tcp.local");
        assert!(parse_mdns_response(&goodbye, Ipv4Addr::new(192, 168, 1, 102)).is_empty());

        // Non-ADB service containing `_adb._tcp` substring with extra suffix MUST be ignored
        let fake_svc = build_resp(120, "_adb._tcp.evil.local");
        assert!(parse_mdns_response(&fake_svc, Ipv4Addr::new(192, 168, 1, 102)).is_empty());

        // Reserved label prefix 0x40 and RDLENGTH overflow MUST be rejected cleanly
        assert_eq!(read_dns_name(&[0x40, b'a', 0], 0, 3), None);
        assert_eq!(read_dns_name(&[5, b'a', b'b', b'c', b'd', b'e', 0], 0, 4), None);

        let cli_mdns = parse_adb_mdns_services_output(
            "List of discovered mdns services\n\
             adb-0000demo-xyz\t_adb-tls-connect._tcp.\t192.168.1.102:34727\n\
             studio-pair123\t_adb-tls-pairing._tcp.\t192.168.1.102:37821\n\
             fake-svc\t_adb._tcp.custom.\t192.168.1.102:9999\n",
        );
        assert_eq!(cli_mdns.len(), 2);
        assert!(!cli_mdns[0].is_pairing);
        assert_eq!(cli_mdns[0].port, 34727);
        assert!(cli_mdns[1].is_pairing);
        assert_eq!(cli_mdns[1].port, 37821);
    }

    #[test]
    fn test_merge_wifi_scan_results_ranks_and_deduplicates() {
        let adb = vec![ParsedAdbDevice {
            serial: "192.168.1.101:45455".into(),
            model: "Demo Tablet Pro".into(),
            device_code: "demo_tab".into(),
        }];
        let mut names = HashMap::new();
        names.insert("192.168.1.101:45455".into(), "Demo Tablet Pro".into());
        let mdns = vec![
            MdnsAdbService {
                instance: "adb-tablet".into(),
                ip: Ipv4Addr::new(192, 168, 1, 101),
                port: 45455,
                is_pairing: false,
            },
            MdnsAdbService {
                instance: "adb-phone".into(),
                ip: Ipv4Addr::new(192, 168, 1, 102),
                port: 34727,
                is_pairing: false,
            },
        ];
        let tcp_5555 = vec![(Ipv4Addr::new(192, 168, 1, 200), 5555)];
        let merged = merge_wifi_scan_results(
            &adb,
            &names,
            &HashMap::new(),
            &mdns,
            &tcp_5555,
            &[],
            Some("adb:192.168.1.101:45455"),
            Some("adb:192.168.1.101:45455"),
        );
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].kind, WifiPhoneKind::ConnectedWifi);
        assert!(merged[0].direct_wifi);
        assert_eq!(merged[0].name, "Demo Tablet Pro");
        assert_eq!(merged[1].kind, WifiPhoneKind::DiscoveredMdnsConnect);
        assert_eq!(merged[1].endpoint, "192.168.1.102:34727");
        assert_eq!(merged[2].kind, WifiPhoneKind::DiscoveredTcp5555);
        assert_eq!(merged[2].endpoint, "192.168.1.200:5555");
    }

    #[test]
    fn test_app_reconnect_does_not_steal_active_adb_device() {
        let mut st = HubState::new();
        st.adb_devices.push(ParsedAdbDevice {
            serial: "192.168.1.102:43295".into(),
            model: "Demo Phone".into(),
            device_code: "demo_phone".into(),
        });
        let _ = st.build_device_list();
        assert_eq!(st.active_id.as_deref(), Some("adb:192.168.1.102:43295"));
        st.user_selected_id = Some("adb:192.168.1.102:43295".into());
        st.recent_app_seen
            .insert("phone-abc".into(), Instant::now());

        let (tx, _rx) = mpsc::channel();
        st.app_devices.push(AppPhoneEntry {
            id: "phone-abc".into(),
            name: "Demo Phone".into(),
            is_lan: true,
            session_id: 1,
            tx,
            last_sent_paused: Some(true),
            last_sent_max_dim: None,
        });
        let full_id = "app:phone-abc";
        let user_pinned_other = st
            .user_selected_id
            .as_deref()
            .is_some_and(|uid| uid != full_id && st.active_id.as_deref() == Some(uid));
        assert!(user_pinned_other);
        let list = st.build_device_list();
        assert!(
            list.iter()
                .any(|d| d.id == "adb:192.168.1.102:43295" && d.active)
        );
    }

    #[test]
    fn test_unexpected_app_disconnect_keeps_active_during_grace_window() {
        let mut st = HubState::new();
        st.adb_devices.push(ParsedAdbDevice {
            serial: "192.168.1.102:43295".into(),
            model: "Demo Phone".into(),
            device_code: "demo_phone".into(),
        });
        let (tx, _rx) = mpsc::channel();
        st.app_devices.push(AppPhoneEntry {
            id: "phone-abc".into(),
            name: "Demo Phone 15".into(),
            is_lan: true,
            session_id: 1,
            tx,
            last_sent_paused: Some(false),
            last_sent_max_dim: Some(1920),
        });
        st.active_id = Some("app:phone-abc".into());
        let list = st.build_device_list();
        assert!(list.iter().any(|d| d.id == "app:phone-abc" && d.active));

        st.app_devices.clear();
        st.pending_app_reconnect = Some(PendingAppReconnect {
            raw_id: "phone-abc".into(),
            full_id: "app:phone-abc".into(),
            name: "Demo Phone 15".into(),
            is_lan: true,
            disconnected_at: Instant::now(),
        });
        let list_during_grace = st.build_device_list();
        assert_eq!(st.active_id.as_deref(), Some("app:phone-abc"));
        assert!(
            list_during_grace
                .iter()
                .any(|d| d.id == "app:phone-abc" && d.active)
        );
        assert!(
            !list_during_grace
                .iter()
                .any(|d| d.id == "adb:192.168.1.102:43295" && d.active)
        );

        st.pending_app_reconnect.as_mut().unwrap().disconnected_at =
            Instant::now() - APP_RECONNECT_GRACE - Duration::from_secs(1);
        let list_after_grace = st.build_device_list();
        assert!(st.pending_app_reconnect.is_none());
        assert_eq!(st.active_id.as_deref(), Some("adb:192.168.1.102:43295"));
        assert!(
            list_after_grace
                .iter()
                .any(|d| d.id == "adb:192.168.1.102:43295" && d.active)
        );
    }

    #[test]
    #[ignore]
    fn test_live_wifi_phone_scan_and_encrypted_direct_frame() {
        let t0 = Instant::now();
        let snap = scan_wifi_phones_blocking();
        eprintln!(
            "SCAN_MS={} adb_ready={} phones={:?}",
            t0.elapsed().as_millis(),
            snap.adb_ready,
            snap.phones
        );
        let Some(wifi_dev) = snap
            .phones
            .iter()
            .find(|p| p.kind == WifiPhoneKind::ConnectedWifi)
        else {
            panic!("No connected Wi-Fi phone available for live test");
        };
        let adb = ensure_adb_exe().expect("adb");
        let jar = write_embedded_jar_to_temp().expect("jar");
        let (key, key_hex) = generate_session_key().expect("csprng");
        let (ip, _) = parse_ipv4_endpoint(&wifi_dev.endpoint).expect("ip:port");

        let mut push_cmd = Command::new(&adb);
        push_cmd
            .args(["-s", &wifi_dev.endpoint, "push"])
            .arg(&jar)
            .arg(REMOTE_ADB_JAR_PATH);
        assert!(
            run_cmd_with_timeout(&mut push_cmd, Duration::from_secs(8))
                .is_some_and(|o| o.status.success())
        );

        let shell_cmd = format!(
            "CLASSPATH={REMOTE_ADB_JAR_PATH} app_process / com.rustkvm.adb.AdbServer 1280 {key_hex} wifi"
        );
        let mut child = Command::new(&adb)
            .args(["-s", &wifi_dev.endpoint, "shell", &shell_cmd])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("spawn AdbServer");
        let mut r = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        r.read_line(&mut line).expect("read ready");
        let wifi_port = parse_ready_wifi_port(&line).expect("WIFI_PORT in ready line");
        let s = TcpStream::connect_timeout(
            &SocketAddr::V4(SocketAddrV4::new(ip, wifi_port)),
            Duration::from_secs(2),
        )
        .expect("direct wifi tcp connect");
        let (mut enc_rx, mut enc_tx, shutdown_h) =
            handshake_and_wrap_encrypted(s, &key).expect("mutual HMAC + AES-GCM handshake");

        // Send encrypted Keyframe control command over Wi-Fi Direct
        let cmd = encode_phone_cmd(&PhoneCmd::Keyframe).unwrap();
        enc_tx.write_all(&cmd).expect("write encrypted cmd");
        enc_tx.flush().expect("flush encrypted cmd");

        // Read & decrypt first H.264 video frame over AES-256-GCM Wi-Fi Direct TCP
        // (retry across 300ms SO_RCVTIMEO while MediaCodec initializes first IDR frame)
        let mut tag = [0u8; 1];
        let rx_deadline = Instant::now() + Duration::from_secs(4);
        loop {
            match enc_rx.read_exact(&mut tag) {
                Ok(()) => break,
                Err(ref e)
                    if (e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::WouldBlock)
                        && Instant::now() < rx_deadline =>
                {
                    continue;
                }
                Err(e) => panic!("read decrypted tag: {e:?}"),
            }
        }
        assert_eq!(tag[0], 0x01, "expected video frame tag");
        let mut hdr = [0u8; 13];
        enc_rx.read_exact(&mut hdr).expect("read decrypted hdr");
        let w = u16::from_le_bytes([hdr[1], hdr[2]]);
        let h = u16::from_le_bytes([hdr[3], hdr[4]]);
        let len = u32::from_le_bytes([hdr[9], hdr[10], hdr[11], hdr[12]]) as usize;
        let mut payload = vec![0u8; len];
        enc_rx.read_exact(&mut payload).expect("read decrypted h264");
        assert!(w >= 64 && h >= 64 && len > 100);
        eprintln!("LIVE_ENCRYPTED_WIFI_DIRECT_OK {}x{} len={}", w, h, len);

        let _ = shutdown_h.shutdown(Shutdown::Both);
        let _ = child.kill();
        let _ = child.wait();
    }
}
