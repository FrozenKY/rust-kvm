//! Wake-on-LAN (WoL) / Wake-on-WLAN (WoWLAN) + Windows 11 Modern Standby (S0ix) Wake Engine.
//!
//! - Parses flexible MAC address formats (`AA-BB-CC-DD-EE-FF`, `AA:BB:CC:DD:EE:FF`, `AABBCCDDEEFF`,
//!   plus comma/semicolon/whitespace-separated multi-MAC lists for Wi-Fi + Ethernet laptops).
//! - Builds standard 102-byte IEEE Wake-on-LAN Magic Packets (`[0xFF; 6]` + `MAC * 16`).
//! - Builds 40-byte HMAC-SHA256 authenticated Modern Standby (S0ix) Wake Packets (`RKWK` + nonce + MAC)
//!   delivered via BOTH TCP and UDP to `base_port + 2` (24812) straight into Laptop Session-0
//!   `RustKVMService`, which wakes Intel/Killer Wi-Fi via NDIS Wake-on-Pattern-Match and exits
//!   Modern Standby DRIPS via `PowerSetRequest(PowerRequestDisplayRequired | SystemRequired)`.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::auth;
use crate::win32;

pub const S0IX_WAKE_MAGIC: [u8; 4] = *b"RKWK";
pub const S0IX_WAKE_PKT_LEN: usize = 40;
pub const S0IX_WAKE_ACK: &[u8; 4] = b"WOK\n";

/// Dedicated Session-0 Modern Standby wake port (`base_port + 2`, default `24812`).
pub fn s0ix_wake_port(base_port: u16) -> u16 {
    base_port.saturating_add(2)
}

/// Build a 40-byte HMAC-SHA256 authenticated RustKVM Modern Standby (S0ix) wake packet:
/// `[b'R', b'K', b'W', b'K'] || nonce[4] || HMAC-SHA256(secret, "RKWK" || nonce)[32]`.
pub fn build_s0ix_wake_packet(secret: &str) -> [u8; S0IX_WAKE_PKT_LEN] {
    let nonce_val = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| (d.as_nanos() as u32) ^ (std::process::id().wrapping_mul(2654435761)))
        .unwrap_or(0x524B_574B);
    let nonce = nonce_val.to_le_bytes();
    let mut header = [0u8; 8];
    header[0..4].copy_from_slice(&S0IX_WAKE_MAGIC);
    header[4..8].copy_from_slice(&nonce);
    let mac = auth::hmac_sha256(secret.as_bytes(), &header);

    let mut pkt = [0u8; S0IX_WAKE_PKT_LEN];
    pkt[0..8].copy_from_slice(&header);
    pkt[8..40].copy_from_slice(&mac);
    pkt
}

/// Verify an incoming 40-byte RustKVM Modern Standby (S0ix) wake packet in constant time.
pub fn verify_s0ix_wake_packet(data: &[u8], secret: &str) -> bool {
    if data.len() < S0IX_WAKE_PKT_LEN || data[0..4] != S0IX_WAKE_MAGIC {
        return false;
    }
    let expected = auth::hmac_sha256(secret.as_bytes(), &data[0..8]);
    auth::constant_time_eq(&data[8..40], &expected)
}

/// Check if `data` contains a valid 102-byte IEEE Wake-on-LAN Magic Packet matching any local MAC.
pub fn is_magic_packet_for_any(data: &[u8], local_macs: &[[u8; 6]]) -> bool {
    if data.len() < 102 || data[0..6] != [0xFF; 6] || local_macs.is_empty() {
        return false;
    }
    let target = &data[6..12];
    if !local_macs.iter().any(|m| m.as_slice() == target) {
        return false;
    }
    for i in 1..16 {
        let off = 6 + i * 6;
        if &data[off..off + 6] != target {
            return false;
        }
    }
    true
}

/// Standard 102-byte Wake-on-LAN Magic Packet (`6 x 0xFF` followed by `16 x 6-byte MAC`).
pub fn build_magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut pkt = [0u8; 102];
    pkt[0..6].fill(0xFF);
    for i in 0..16 {
        let off = 6 + i * 6;
        pkt[off..off + 6].copy_from_slice(&mac);
    }
    pkt
}

/// Format a 6-byte MAC address as uppercase hyphen-separated string (`02-00-5E-10-00-01`).
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02X}-{:02X}-{:02X}-{:02X}-{:02X}-{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Format multiple MAC addresses cleanly for `rust-kvm.ini` and GUI input fields.
pub fn format_mac_list(macs: &[[u8; 6]]) -> String {
    let mut unique = Vec::new();
    for &m in macs {
        if m != [0u8; 6] && !unique.contains(&m) {
            unique.push(m);
        }
    }
    unique
        .into_iter()
        .map(format_mac)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Parse a single MAC address (`AA-BB-CC-DD-EE-FF`, `AA:BB:CC:DD:EE:FF`, `AA.BB.CC.DD.EE.FF`, or 12 hex chars).
pub fn parse_single_mac(input: &str) -> Option<[u8; 6]> {
    let mut hex = [0u8; 12];
    let mut n = 0usize;
    for ch in input.chars() {
        if matches!(ch, '-' | ':' | '.' | ' ' | '\t') {
            continue;
        }
        if !ch.is_ascii_hexdigit() || n >= 12 {
            return None;
        }
        hex[n] = ch as u8;
        n += 1;
    }
    if n != 12 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (slot, pair) in mac.iter_mut().zip(hex.chunks_exact(2)) {
        let s = std::str::from_utf8(pair).ok()?;
        *slot = u8::from_str_radix(s, 16).ok()?;
    }
    if mac == [0u8; 6] || mac == [0xFF; 6] {
        return None;
    }
    Some(mac)
}

/// Parse one or more MAC addresses separated by commas, semicolons, pipes, newlines, or spaces (deduplicated).
pub fn parse_mac_list(input: &str) -> Vec<[u8; 6]> {
    let mut out = Vec::new();
    for segment in input.split(|c| matches!(c, ',' | ';' | '\n' | '\r' | '|')) {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(mac) = parse_single_mac(trimmed) {
            if !out.contains(&mac) {
                out.push(mac);
            }
            continue;
        }
        for token in trimmed.split_whitespace() {
            if let Some(mac) = parse_single_mac(token)
                && !out.contains(&mac)
            {
                out.push(mac);
            }
        }
    }
    out
}

/// Merge newly learned MAC addresses with an existing saved MAC string while preserving order & uniqueness.
pub fn merge_mac_strings(existing: &str, newly_learned: &[[u8; 6]]) -> String {
    let mut merged = parse_mac_list(existing);
    for &mac in newly_learned {
        if mac != [0u8; 6] && mac != [0xFF; 6] && !merged.contains(&mac) {
            merged.push(mac);
        }
    }
    format_mac_list(&merged)
}

#[derive(Debug, Clone)]
pub struct WakeReport {
    pub macs_sent: Vec<String>,
    pub packet_count: usize,
    pub interfaces_used: usize,
    pub unicast_ip: Option<Ipv4Addr>,
    pub s0ix_acked: bool,
}

/// Send 3 multi-path WoL/WoWLAN Magic Packet bursts for all `macs` across every active local LAN
/// interface (subnet broadcast + `255.255.255.255` + direct unicast `target_ip`), PLUS authenticated
/// Windows 11 Modern Standby (S0ix) TCP & UDP wake packets to Laptop Session-0 `RustKVMService`
/// (`base_port + 2`, default `24812`).
pub fn send_wol_burst(
    macs: &[[u8; 6]],
    target_ip: Option<Ipv4Addr>,
    base_port: Option<u16>,
    secret: Option<&str>,
) -> Result<WakeReport, String> {
    let s0ix_port = base_port.map(s0ix_wake_port);
    let s0ix_pkt = secret.map(build_s0ix_wake_packet);
    if macs.is_empty() && s0ix_pkt.is_none() {
        return Err("No valid MAC address provided".to_string());
    }

    // Concurrent TCP Modern Standby (S0ix) wake to Laptop Session-0 service (port 24812):
    // triggers Intel/Killer Wi-Fi NDIS Wake-on-Pattern-Match TCP SYN offload and receives explicit
    // "WOK\n" confirmation once Session-0 fires PowerSetRequest(DisplayRequired | SystemRequired)!
    let tcp_handle = if let (Some(ip), Some(wport), Some(pkt)) = (target_ip, s0ix_port, s0ix_pkt) {
        Some(thread::spawn(move || {
            let addr = SocketAddr::V4(SocketAddrV4::new(ip, wport));
            for attempt in 0..2 {
                if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(1600)) {
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
                    if stream.write_all(&pkt).is_ok() && stream.flush().is_ok() {
                        let mut reply = [0u8; 16];
                        if let Ok(n) = stream.read(&mut reply)
                            && n >= 3
                            && &reply[..3] == b"WOK"
                        {
                            return true;
                        }
                    }
                }
                if attempt == 0 {
                    thread::sleep(Duration::from_millis(220));
                }
            }
            false
        }))
    } else {
        None
    };

    let ifaces = win32::local_ipv4_interfaces();
    let mut sockets: Vec<(UdpSocket, Vec<SocketAddrV4>, Vec<SocketAddrV4>)> = Vec::new();

    for (local_ip, bcast_ip) in &ifaces {
        // Skip fake TUN/benchmark/CGNAT virtual proxy interfaces like 198.18.x.x (Clash/Meta)
        let oct = local_ip.octets();
        if oct[0] == 198 && (oct[1] == 18 || oct[1] == 19) {
            continue;
        }
        if let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(*local_ip, 0)) {
            let _ = sock.set_broadcast(true);
            let _ = sock.set_read_timeout(Some(Duration::from_millis(60)));
            let mut wol_dests = vec![
                SocketAddrV4::new(*bcast_ip, 9),
                SocketAddrV4::new(*bcast_ip, 7),
                SocketAddrV4::new(Ipv4Addr::BROADCAST, 9),
                SocketAddrV4::new(Ipv4Addr::BROADCAST, 7),
            ];
            let mut s0ix_dests = Vec::new();
            if let Some(wp) = s0ix_port {
                s0ix_dests.push(SocketAddrV4::new(*bcast_ip, wp));
                s0ix_dests.push(SocketAddrV4::new(Ipv4Addr::BROADCAST, wp));
            }
            if let Some(ip) = target_ip {
                wol_dests.push(SocketAddrV4::new(ip, 9));
                wol_dests.push(SocketAddrV4::new(ip, 7));
                if let Some(wp) = s0ix_port {
                    s0ix_dests.push(SocketAddrV4::new(ip, wp));
                }
            }
            sockets.push((sock, wol_dests, s0ix_dests));
        }
    }

    // Fallback generic socket if no specific LAN interface bound
    if sockets.is_empty() {
        let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
            .map_err(|e| format!("UDP bind failed: {e}"))?;
        let _ = sock.set_broadcast(true);
        let _ = sock.set_read_timeout(Some(Duration::from_millis(60)));
        let mut wol_dests = vec![
            SocketAddrV4::new(Ipv4Addr::BROADCAST, 9),
            SocketAddrV4::new(Ipv4Addr::BROADCAST, 7),
        ];
        let mut s0ix_dests = Vec::new();
        if let Some(wp) = s0ix_port {
            s0ix_dests.push(SocketAddrV4::new(Ipv4Addr::BROADCAST, wp));
        }
        if let Some(ip) = target_ip {
            wol_dests.push(SocketAddrV4::new(ip, 9));
            wol_dests.push(SocketAddrV4::new(ip, 7));
            if let Some(wp) = s0ix_port {
                s0ix_dests.push(SocketAddrV4::new(ip, wp));
            }
        }
        sockets.push((sock, wol_dests, s0ix_dests));
    }

    let packets: Vec<[u8; 102]> = macs.iter().copied().map(build_magic_packet).collect();
    let mut packet_count = 0usize;
    let mut udp_acked = false;

    // 3 bursts spaced 140ms apart to survive Wi-Fi DTIM power-save sleep cycles
    for burst in 0..3 {
        for (sock, wol_dests, s0ix_dests) in &sockets {
            for pkt in &packets {
                for dst in wol_dests {
                    if sock.send_to(pkt, dst).is_ok() {
                        packet_count += 1;
                    }
                }
            }
            if let Some(ref spkt) = s0ix_pkt {
                for dst in s0ix_dests {
                    if sock.send_to(spkt, dst).is_ok() {
                        packet_count += 1;
                    }
                }
            }
        }
        if burst < 2 {
            thread::sleep(Duration::from_millis(140));
        }
    }

    // Briefly check for UDP "WOK\n" reply from Laptop Session-0 wake listener
    let mut rbuf = [0u8; 16];
    for (sock, _, _) in &sockets {
        if let Ok((n, _)) = sock.recv_from(&mut rbuf)
            && n >= 3
            && &rbuf[..3] == b"WOK"
        {
            udp_acked = true;
            break;
        }
    }

    let tcp_acked = tcp_handle
        .and_then(|h| h.join().ok())
        .unwrap_or(false);
    let s0ix_acked = tcp_acked || udp_acked;
    if tcp_acked {
        packet_count += 1;
    }

    if packet_count == 0 {
        return Err("Failed to transmit any Wake-on-LAN packet".to_string());
    }

    Ok(WakeReport {
        macs_sent: macs.iter().copied().map(format_mac).collect(),
        packet_count,
        interfaces_used: sockets.len(),
        unicast_ip: target_ip,
        s0ix_acked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_magic_packet_structure() {
        let mac = [0x02, 0x00, 0x5E, 0x10, 0x00, 0x01];
        let pkt = build_magic_packet(mac);
        assert_eq!(pkt.len(), 102);
        assert_eq!(&pkt[0..6], &[0xFF; 6]);
        for i in 0..16 {
            assert_eq!(&pkt[6 + i * 6..12 + i * 6], &mac);
        }
    }

    #[test]
    fn test_parse_and_merge_mac_formats() {
        let expected = [0x02, 0x00, 0x5E, 0x10, 0x00, 0x01];
        assert_eq!(parse_single_mac("02-00-5E-10-00-01"), Some(expected));
        assert_eq!(parse_single_mac("02:00:5e:10:00:01"), Some(expected));
        assert_eq!(parse_single_mac("02005e100001"), Some(expected));
        assert_eq!(parse_single_mac("00-00-00-00-00-00"), None);
        assert_eq!(parse_single_mac("FF-FF-FF-FF-FF-FF"), None);
        assert_eq!(parse_single_mac("invalid"), None);
        // 12 UTF-8 bytes of non-ASCII characters must return None cleanly (never panic on char boundary)
        assert_eq!(parse_single_mac("中文测试"), None);
        assert_eq!(parse_single_mac("中文-测试"), None);

        let list = parse_mac_list("02:00:5e:10:00:01, 02-00-5e-10-00-03; 02-00-5E-10-00-01");
        assert_eq!(
            list,
            vec![
                [0x02, 0x00, 0x5E, 0x10, 0x00, 0x01],
                [0x02, 0x00, 0x5E, 0x10, 0x00, 0x03]
            ]
        );
        // Mixed comma + whitespace delimiters must parse every valid MAC
        let mixed = parse_mac_list("02-00-5E-10-00-01, 02-00-5E-10-00-02 02-00-5E-10-00-03");
        assert_eq!(
            mixed,
            vec![
                [0x02, 0x00, 0x5E, 0x10, 0x00, 0x01],
                [0x02, 0x00, 0x5E, 0x10, 0x00, 0x02],
                [0x02, 0x00, 0x5E, 0x10, 0x00, 0x03],
            ]
        );

        let merged = merge_mac_strings(
            "02-00-5E-10-00-01",
            &[
                [0x02, 0x00, 0x5E, 0x10, 0x00, 0x01],
                [0x02, 0x00, 0x5E, 0x10, 0x00, 0x03],
            ],
        );
        assert_eq!(merged, "02-00-5E-10-00-01, 02-00-5E-10-00-03");
    }

    #[test]
    fn test_s0ix_wake_packet_auth_and_magic_match() {
        let pkt = build_s0ix_wake_packet("test-pairing-secret");
        assert_eq!(pkt.len(), S0IX_WAKE_PKT_LEN);
        assert!(verify_s0ix_wake_packet(&pkt, "test-pairing-secret"));
        assert!(!verify_s0ix_wake_packet(&pkt, "wrong-secret"));
        assert!(!verify_s0ix_wake_packet(&pkt[..12], "test-pairing-secret"));

        let mac = [0x02, 0x00, 0x5E, 0x10, 0x00, 0x01];
        let mp = build_magic_packet(mac);
        assert!(is_magic_packet_for_any(&mp, &[mac]));
        assert!(!is_magic_packet_for_any(&mp, &[[0x02, 0x00, 0x5E, 0x10, 0x00, 0x02]]));
    }
}
