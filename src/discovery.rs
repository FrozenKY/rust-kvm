//! Zero-config LAN auto-discovery via bidirectional UDP (active probe + passive beacon).
//!
//! Why bidirectional?
//! On Windows Public Wi-Fi profiles, unsolicited inbound UDP broadcasts to port 24811
//! are blocked by the laptop's firewall. By having the Client actively send outbound
//! `RKVQ` probes from an ephemeral port to Server:24811, the laptop's stateful firewall
//! automatically permits the Server's unicast `RKVR` reply with zero laptop firewall config!

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::auth;
use crate::win32;

pub const DISCOVERY_PORT: u16 = 24811;
const BEACON_MAGIC: [u8; 4] = *b"RKVD"; // Server -> broadcast passive beacon
const QUERY_MAGIC: [u8; 4] = *b"RKVQ";  // Client -> Server:24811 active query
const REPLY_MAGIC: [u8; 4] = *b"RKVR";  // Server -> Client unicast reply
const PKT_LEN: usize = 14; // 4 magic + 2 tcp_port + 8 fingerprint

fn build_pkt(magic: [u8; 4], tcp_port: u16, secret: &str) -> [u8; PKT_LEN] {
    let fp = auth::discovery_fingerprint(secret);
    let mut pkt = [0u8; PKT_LEN];
    pkt[0..4].copy_from_slice(&magic);
    pkt[4..6].copy_from_slice(&tcp_port.to_le_bytes());
    pkt[6..14].copy_from_slice(&fp);
    pkt
}

/// Joinable handle for Server discovery threads so Stop/Restart releases UDP 24811 cleanly.
pub struct DiscoveryHandles {
    responder: Option<thread::JoinHandle<()>>,
    beacon: Option<thread::JoinHandle<()>>,
}

impl DiscoveryHandles {
    pub fn join(mut self) {
        if let Some(h) = self.responder.take() {
            let _ = h.join();
        }
        if let Some(h) = self.beacon.take() {
            let _ = h.join();
        }
    }
}

/// Spawn Server-side discovery:
/// 1) Listens on UDP 0.0.0.0:24811 for Client `RKVQ` active queries and replies unicast `RKVR`.
/// 2) Also periodically broadcasts passive `RKVD` beacons on every local IPv4 adapter.
pub fn spawn_server_beacon(
    tcp_port: u16,
    secret: String,
    client_connected: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
) -> DiscoveryHandles {
    // Thread A: Active query responder (pierces Client Public Firewall & stays active across network switches!)
    let responder_secret = secret.clone();
    let responder_shutdown = Arc::clone(&shutdown);
    let responder = thread::Builder::new()
        .name("lan-discovery-responder".into())
        .spawn(move || {
            let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, DISCOVERY_PORT)) else {
                return;
            };
            let _ = sock.set_read_timeout(Some(Duration::from_millis(150)));
            let expected_fp = auth::discovery_fingerprint(&responder_secret);
            let reply = build_pkt(REPLY_MAGIC, tcp_port, &responder_secret);
            let mut buf = [0u8; 64];

            while !responder_shutdown.load(Ordering::Relaxed) {
                if let Ok((n, src)) = sock.recv_from(&mut buf)
                    && n == PKT_LEN
                    && buf[0..4] == QUERY_MAGIC
                    && auth::constant_time_eq(&buf[6..14], &expected_fp)
                {
                    let _ = sock.send_to(&reply, src);
                }
            }
        })
        .ok();

    // Thread B: Passive periodic broadcast across all active local IPv4 interfaces
    let beacon = thread::Builder::new()
        .name("lan-beacon".into())
        .spawn(move || {
            let pkt = build_pkt(BEACON_MAGIC, tcp_port, &secret);
            let global_bcast = SocketAddr::from((Ipv4Addr::BROADCAST, DISCOVERY_PORT));

            while !shutdown.load(Ordering::Relaxed) {
                if !client_connected.load(Ordering::Relaxed) {
                    let ifaces = win32::local_ipv4_interfaces();
                    if ifaces.is_empty() {
                        if let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
                            let _ = sock.set_broadcast(true);
                            let _ = sock.send_to(&pkt, global_bcast);
                        }
                    } else {
                        for (ip, bcast) in ifaces {
                            if let Ok(sock) = UdpSocket::bind((ip, 0)) {
                                let _ = sock.set_broadcast(true);
                                let _ = sock.send_to(&pkt, SocketAddr::from((bcast, DISCOVERY_PORT)));
                                let _ = sock.send_to(&pkt, global_bcast);
                            }
                        }
                    }
                }
                for _ in 0..9 {
                    if shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            }
        })
        .ok();

    DiscoveryHandles { responder, beacon }
}

/// Returns true if `ip` belongs to this very machine (loopback or any local IPv4 adapter),
/// preventing a Client from ever discovering and connecting back to a stray local Server!
pub(crate) fn is_self_lan_ip(ip: Ipv4Addr, local_ips: &[Ipv4Addr]) -> bool {
    ip.is_loopback() || ip.is_unspecified() || local_ips.contains(&ip)
}

/// Actively probe for the Server across every local IPv4 interface (works even when
/// Laptop Windows Firewall blocks all inbound unsolicited UDP!), with passive fallback.
pub fn discover_server(secret: &str, timeout: Duration, shutdown: &AtomicBool) -> Option<SocketAddr> {
    let expected_fp = auth::discovery_fingerprint(secret);
    let query = build_pkt(QUERY_MAGIC, 0, secret);
    let global_bcast = SocketAddr::from((Ipv4Addr::BROADCAST, DISCOVERY_PORT));

    // Create one outbound-probing ephemeral socket per active IPv4 adapter
    let ifaces = win32::local_ipv4_interfaces();
    let local_ips: Vec<Ipv4Addr> = ifaces.iter().map(|(ip, _)| *ip).collect();
    let mut probe_socks: Vec<(UdpSocket, Ipv4Addr)> = Vec::new();
    for (ip, bcast) in &ifaces {
        if let Ok(s) = UdpSocket::bind((*ip, 0)) {
            let _ = s.set_broadcast(true);
            let _ = s.set_nonblocking(true);
            probe_socks.push((s, *bcast));
        }
    }
    if probe_socks.is_empty()
        && let Ok(s) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
    {
        let _ = s.set_broadcast(true);
        let _ = s.set_nonblocking(true);
        probe_socks.push((s, Ipv4Addr::BROADCAST));
    }

    // Optional passive listener on port 24811 (best-effort; fails silently if port busy)
    let passive_sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, DISCOVERY_PORT))
        .ok()
        .and_then(|s| {
            let _ = s.set_nonblocking(true);
            Some(s)
        });

    let start = Instant::now();
    let mut last_probe = Instant::now() - Duration::from_secs(10);
    let mut buf = [0u8; 64];

    while start.elapsed() < timeout && !shutdown.load(Ordering::Relaxed) {
        // Send active RKVQ query every 500ms on every adapter
        if last_probe.elapsed() >= Duration::from_millis(500) {
            last_probe = Instant::now();
            for (s, bcast) in &probe_socks {
                let _ = s.send_to(&query, SocketAddr::from((*bcast, DISCOVERY_PORT)));
                let _ = s.send_to(&query, global_bcast);
            }
        }

        // Check replies on active probe sockets (firewall-friendly!)
        for (s, _) in &probe_socks {
            if let Ok((n, src)) = s.recv_from(&mut buf)
                && n == PKT_LEN
                && (buf[0..4] == REPLY_MAGIC || buf[0..4] == BEACON_MAGIC)
                && auth::constant_time_eq(&buf[6..14], &expected_fp)
                && let IpAddr::V4(ip) = src.ip()
                && !is_self_lan_ip(ip, &local_ips)
            {
                let tcp_port = u16::from_le_bytes([buf[4], buf[5]]);
                return Some(SocketAddr::from((ip, tcp_port)));
            }
        }

        // Also check passive beacon socket
        if let Some(ref ps) = passive_sock
            && let Ok((n, src)) = ps.recv_from(&mut buf)
            && n == PKT_LEN
            && (buf[0..4] == BEACON_MAGIC || buf[0..4] == REPLY_MAGIC)
            && auth::constant_time_eq(&buf[6..14], &expected_fp)
            && let IpAddr::V4(ip) = src.ip()
            && !is_self_lan_ip(ip, &local_ips)
        {
            let tcp_port = u16::from_le_bytes([buf[4], buf[5]]);
            return Some(SocketAddr::from((ip, tcp_port)));
        }

        thread::sleep(Duration::from_millis(40));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_self_lan_ip_rejects_loopback_and_local_nics() {
        let locals = vec![Ipv4Addr::new(192, 168, 1, 88), Ipv4Addr::new(198, 18, 0, 1)];
        assert!(is_self_lan_ip(Ipv4Addr::LOCALHOST, &locals));
        assert!(is_self_lan_ip(Ipv4Addr::UNSPECIFIED, &locals));
        assert!(is_self_lan_ip(Ipv4Addr::new(192, 168, 1, 88), &locals));
        assert!(is_self_lan_ip(Ipv4Addr::new(198, 18, 0, 1), &locals));
        assert!(!is_self_lan_ip(Ipv4Addr::new(192, 168, 1, 188), &locals));
    }
}
