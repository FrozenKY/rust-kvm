//! Zero-dependency Pure-Rust Automatic DDNS Updater (Windows WinHTTP FFI).
//!
//! Automatically detects the host's true direct public IPv4 (bypassing local HTTP proxies
//! and rejecting LAN / CGNAT / Clash Fake-IP `198.18.0.0/15` ranges) and pushes explicit
//! `&ip=<ipv4>` updates to DuckDNS (`*.duckdns.org`) or dynv6 (`*.dynv6.net`) whenever
//! the home broadband PPPoE IP changes.

#![cfg(windows)]

use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::events::EventSink;
use crate::i18n::is_zh;

type HInternet = isize;

const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
const WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
const WINHTTP_FLAG_REFRESH: u32 = 0x0000_0100;
const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

#[link(name = "winhttp")]
unsafe extern "system" {
    fn WinHttpOpen(
        psz_agent_w: *const u16,
        dw_access_type: u32,
        psz_proxy_w: *const u16,
        psz_proxy_bypass_w: *const u16,
        dw_flags: u32,
    ) -> HInternet;
    fn WinHttpSetTimeouts(
        h_internet: HInternet,
        n_resolve_timeout: i32,
        n_connect_timeout: i32,
        n_send_timeout: i32,
        n_receive_timeout: i32,
    ) -> i32;
    fn WinHttpConnect(
        h_session: HInternet,
        pswz_server_name: *const u16,
        n_server_port: u16,
        dw_reserved: u32,
    ) -> HInternet;
    fn WinHttpOpenRequest(
        h_connect: HInternet,
        pwsz_verb: *const u16,
        pwsz_object_name: *const u16,
        pwsz_version: *const u16,
        pwsz_referrer: *const u16,
        ppwsz_accept_types: *const *const u16,
        dw_flags: u32,
    ) -> HInternet;
    fn WinHttpSendRequest(
        h_request: HInternet,
        lpsz_headers: *const u16,
        dw_headers_length: u32,
        lp_optional: *const c_void,
        dw_optional_length: u32,
        dw_total_length: u32,
        dw_context: usize,
    ) -> i32;
    fn WinHttpReceiveResponse(h_request: HInternet, lp_reserved: *mut c_void) -> i32;
    fn WinHttpQueryHeaders(
        h_request: HInternet,
        dw_info_level: u32,
        pwsz_name: *const u16,
        lp_buffer: *mut c_void,
        lpdw_buffer_length: *mut u32,
        lpdw_index: *mut u32,
    ) -> i32;
    fn WinHttpReadData(
        h_request: HInternet,
        lp_buffer: *mut c_void,
        dw_number_of_bytes_to_read: u32,
        lpdw_number_of_bytes_read: *mut u32,
    ) -> i32;
    fn WinHttpCloseHandle(h_internet: HInternet) -> i32;
}

struct WinHttpHandle(HInternet);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DdnsProvider {
    DuckDns { subdomain: String },
    DynV6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DdnsTarget {
    pub full_host: String,
    pub provider: DdnsProvider,
}

/// Normalize `wan_host` (stripping scheme/port/path) and identify supported DDNS provider.
pub fn parse_ddns_target(wan_host: &str, token: &str) -> Option<DdnsTarget> {
    if token.trim().is_empty() {
        return None;
    }
    let trimmed = wan_host.trim();
    if trimmed.is_empty() {
        return None;
    }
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
    let lower = host_no_port.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || !lower
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }

    if let Some(sub) = lower.strip_suffix(".duckdns.org")
        && !sub.is_empty()
        && !sub.starts_with('.')
        && !sub.ends_with('.')
    {
        let subdomain = sub.to_string();
        return Some(DdnsTarget {
            full_host: lower,
            provider: DdnsProvider::DuckDns { subdomain },
        });
    }
    if let Some(sub) = lower.strip_suffix(".dynv6.net")
        && !sub.is_empty()
        && !sub.starts_with('.')
        && !sub.ends_with('.')
    {
        return Some(DdnsTarget {
            full_host: lower,
            provider: DdnsProvider::DynV6,
        });
    }
    None
}

/// Returns true only for globally routable public IPv4 addresses.
/// Explicitly rejects LAN, loopback, CGNAT (`100.64.0.0/10`), and Clash Fake-IP (`198.18.0.0/15`).
pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
    {
        return false;
    }
    // 0.0.0.0/8 ("this network")
    if a == 0 {
        return false;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT / Tailscale)
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    // 198.18.0.0/15 (RFC 2544 benchmarking / Clash Mihomo Fake-IP)
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    // IETF Protocol Assignments (192.0.0.0/24) and deprecated 6to4 relay (192.88.99.0/24)
    if (a == 192 && b == 0 && c == 0) || (a == 192 && b == 88 && c == 99) {
        return false;
    }
    // Documentation ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
    if (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
    {
        return false;
    }
    // Reserved >= 240.0.0.0/4
    if a >= 240 {
        return false;
    }
    true
}

/// Extract the first globally routable IPv4 address from a plain-text or HTML probe response.
pub fn extract_public_ipv4(text: &str) -> Option<Ipv4Addr> {
    for raw in text.split(|ch: char| !(ch.is_ascii_digit() || ch == '.')) {
        let cand = raw.trim_matches('.');
        if cand.len() < 7 || cand.len() > 15 {
            continue;
        }
        if let Ok(ip) = cand.parse::<Ipv4Addr>()
            && is_public_ipv4(ip)
        {
            return Some(ip);
        }
    }
    None
}

fn winhttp_get(
    host: &str,
    port: u16,
    path: &str,
    secure: bool,
    use_system_proxy: bool,
    timeout_ms: i32,
) -> Result<(u32, String), String> {
    let agent_w = to_wide("RustKVM-DDNS/1.0");
    let host_w = to_wide(host);
    let verb_w = to_wide("GET");
    let path_w = to_wide(path);

    let access_type = if use_system_proxy {
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
    } else {
        WINHTTP_ACCESS_TYPE_NO_PROXY
    };

    unsafe {
        let session = WinHttpOpen(
            agent_w.as_ptr(),
            access_type,
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        if session == 0 {
            return Err("WinHttpOpen failed".to_string());
        }
        let _session_guard = WinHttpHandle(session);
        let _ = WinHttpSetTimeouts(session, timeout_ms, timeout_ms, timeout_ms, timeout_ms);

        let conn = WinHttpConnect(session, host_w.as_ptr(), port, 0);
        if conn == 0 {
            return Err(format!("WinHttpConnect failed for {host}:{port}"));
        }
        let _conn_guard = WinHttpHandle(conn);

        let flags = WINHTTP_FLAG_REFRESH | if secure { WINHTTP_FLAG_SECURE } else { 0 };
        let req = WinHttpOpenRequest(
            conn,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            flags,
        );
        if req == 0 {
            return Err(format!("WinHttpOpenRequest failed for {host}"));
        }
        let _req_guard = WinHttpHandle(req);

        if WinHttpSendRequest(req, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0) == 0 {
            return Err(format!("WinHttpSendRequest failed for {host}"));
        }
        if WinHttpReceiveResponse(req, std::ptr::null_mut()) == 0 {
            return Err(format!("WinHttpReceiveResponse failed for {host}"));
        }

        let mut status: u32 = 0;
        let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
        let _ = WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&mut status as *mut u32).cast::<c_void>(),
            &mut status_len,
            std::ptr::null_mut(),
        );

        let mut body = Vec::with_capacity(256);
        let mut buf = [0u8; 512];
        loop {
            let mut read: u32 = 0;
            if WinHttpReadData(
                req,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                &mut read,
            ) == 0
            {
                break;
            }
            if read == 0 {
                break;
            }
            body.extend_from_slice(&buf[..read as usize]);
            if body.len() >= 4096 {
                break;
            }
        }
        Ok((status, String::from_utf8_lossy(&body).into_owned()))
    }
}

const DIRECT_IPV4_PROBES: &[(&str, u16, &str, bool)] = &[
    ("api.ipify.org", 443, "/", true),
    ("ipv4.icanhazip.com", 443, "/", true),
    ("4.ipw.cn", 443, "/", true),
    ("myip.ipip.net", 443, "/s", true),
    ("ifconfig.me", 443, "/ip", true),
];

/// Detect the machine's true direct broadband public IPv4 over verified HTTPS (never uses system proxy).
pub fn detect_direct_public_ipv4() -> Option<Ipv4Addr> {
    for &(host, port, path, secure) in DIRECT_IPV4_PROBES {
        if let Ok((status, body)) = winhttp_get(host, port, path, secure, false, 4500)
            && (200..300).contains(&status)
            && let Some(ip) = extract_public_ipv4(&body)
        {
            return Some(ip);
        }
    }
    None
}

fn parse_dynv6_update_status(body: &str) -> Result<&'static str, &'static str> {
    let first = body
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_ascii_lowercase();
    if first == "addresses updated" || first == "updated" {
        Ok("UPDATED")
    } else if first == "addresses unchanged" || first == "unchanged" {
        Ok("NOCHANGE")
    } else {
        Err("dynv6 rejected update")
    }
}

/// Push an explicit IPv4 update to the configured DDNS provider.
/// Never embeds remote response bodies or DDNS tokens in any returned message.
pub fn push_ddns_update(
    target: &DdnsTarget,
    token: &str,
    ip: Ipv4Addr,
) -> Result<String, String> {
    let tok = token.trim();
    let (host, path) = match &target.provider {
        DdnsProvider::DuckDns { subdomain } => (
            "www.duckdns.org",
            format!("/update?domains={subdomain}&token={tok}&ip={ip}&verbose=true"),
        ),
        DdnsProvider::DynV6 => (
            "dynv6.com",
            format!("/api/update?hostname={}&token={tok}&ipv4={ip}", target.full_host),
        ),
    };

    // Try direct HTTPS first; fall back to system proxy if direct route is unreachable.
    // Because `&ip=<ipv4>` is passed explicitly, proxy fallback still sets the exact direct IP!
    let resp = winhttp_get(host, 443, &path, true, false, 6000)
        .or_else(|_| winhttp_get(host, 443, &path, true, true, 6000))?;

    let (status, body) = resp;
    if !(200..300).contains(&status) {
        return Err(format!("{host} HTTP {status}"));
    }

    match &target.provider {
        DdnsProvider::DuckDns { .. } => {
            let mut lines = body.lines().map(str::trim).filter(|l| !l.is_empty());
            let first = lines.next().unwrap_or("");
            if first == "OK" {
                let last = lines.last().unwrap_or("");
                if last.eq_ignore_ascii_case("UPDATED") {
                    Ok("UPDATED".to_string())
                } else if last.eq_ignore_ascii_case("NOCHANGE") {
                    Ok("NOCHANGE".to_string())
                } else {
                    Ok("OK".to_string())
                }
            } else {
                Err("DuckDNS rejected update".to_string())
            }
        }
        DdnsProvider::DynV6 => parse_dynv6_update_status(&body)
            .map(str::to_string)
            .map_err(str::to_string),
    }
}

fn sleep_interruptible(total: Duration, shutdown: &AtomicBool) {
    let deadline = Instant::now() + total;
    while Instant::now() < deadline && !shutdown.load(Ordering::Relaxed) {
        let rem = deadline.saturating_duration_since(Instant::now());
        thread::sleep(rem.min(Duration::from_millis(500)));
    }
}

/// Spawn the background DDNS updater thread if `wan_host` + `ddns_token` match a supported provider.
pub fn spawn_ddns_updater(
    wan_host: String,
    ddns_token: String,
    shutdown: Arc<AtomicBool>,
    sink: EventSink,
) -> Option<thread::JoinHandle<()>> {
    let target = parse_ddns_target(&wan_host, &ddns_token)?;
    let token = ddns_token.trim().to_string();

    thread::Builder::new()
        .name("ddns-updater".into())
        .spawn(move || {
            sink.log(if is_zh() {
                format!(
                    "[DDNS] 已启用自动动态域名同步：{}（每 3 分钟检测直连公网 IP）",
                    target.full_host
                )
            } else {
                format!(
                    "[DDNS] Auto DDNS enabled for {} (checking direct WAN IP every 3m)",
                    target.full_host
                )
            });

            // Short startup delay so the main portal binds with zero latency impact
            sleep_interruptible(Duration::from_secs(1), &shutdown);

            let mut last_ip: Option<Ipv4Addr> = None;
            let mut last_push: Option<Instant> = None;
            let check_interval = Duration::from_secs(180);
            let retry_interval = Duration::from_secs(60);
            let heartbeat_interval = Duration::from_secs(6 * 3600);

            while !shutdown.load(Ordering::Relaxed) {
                let mut wait = check_interval;
                match detect_direct_public_ipv4() {
                    Some(ip) => {
                        let need_push = last_ip != Some(ip)
                            || last_push
                                .map(|t| t.elapsed() >= heartbeat_interval)
                                .unwrap_or(true);
                        if need_push {
                            let changed = last_ip.is_some() && last_ip != Some(ip);
                            match push_ddns_update(&target, &token, ip) {
                                Ok(detail) => {
                                    let is_first = last_ip.is_none();
                                    last_ip = Some(ip);
                                    last_push = Some(Instant::now());
                                    if is_first || changed || detail.eq_ignore_ascii_case("UPDATED") {
                                        sink.log(if is_zh() {
                                            format!(
                                                "[DDNS] ✓ {} → {} ({detail})",
                                                target.full_host, ip
                                            )
                                        } else {
                                            format!(
                                                "[DDNS] ✓ {} -> {} ({detail})",
                                                target.full_host, ip
                                            )
                                        });
                                    }
                                }
                                Err(e) => {
                                    wait = retry_interval;
                                    sink.log(if is_zh() {
                                        format!("[DDNS] ⚠ {} 更新失败（1 分钟后重试）：{e}", target.full_host)
                                    } else {
                                        format!("[DDNS] ⚠ {} update failed (retry in 60s): {e}", target.full_host)
                                    });
                                }
                            }
                        }
                    }
                    None => {
                        wait = retry_interval;
                        sink.log(if is_zh() {
                            "[DDNS] ⚠ 暂未探测到直连公网 IPv4（1 分钟后重试）".to_string()
                        } else {
                            "[DDNS] ⚠ Could not detect direct public IPv4 (retry in 60s)".to_string()
                        });
                    }
                }
                sleep_interruptible(wait, &shutdown);
            }
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ddns_target_duckdns_and_dynv6() {
        assert_eq!(
            parse_ddns_target("https://DEMO-HOST.duckdns.org:24812/", "tok-123"),
            Some(DdnsTarget {
                full_host: "demo-host.duckdns.org".to_string(),
                provider: DdnsProvider::DuckDns {
                    subdomain: "demo-host".to_string(),
                },
            })
        );
        assert_eq!(
            parse_ddns_target("home.dynv6.net:24812", "tok-123"),
            Some(DdnsTarget {
                full_host: "home.dynv6.net".to_string(),
                provider: DdnsProvider::DynV6,
            })
        );
        // Empty token or raw IP returns None
        assert_eq!(parse_ddns_target("demo-host.duckdns.org", ""), None);
        assert_eq!(parse_ddns_target("203.0.113.42", "tok-123"), None);
        assert_eq!(parse_ddns_target(".duckdns.org", "tok-123"), None);
    }

    #[test]
    fn test_extract_public_ipv4_rejects_private_and_clash_fake_ip() {
        assert_eq!(
            extract_public_ipv4("Current IP Address: 93.184.216.34\r\n"),
            Some(Ipv4Addr::new(93, 184, 216, 34))
        );
        // Must reject LAN, loopback, CGNAT, IETF special-purpose, RFC 5737 TEST-NET, and Clash Fake-IP
        assert_eq!(extract_public_ipv4("203.0.113.42"), None);
        assert_eq!(extract_public_ipv4("192.0.0.8"), None);
        assert_eq!(extract_public_ipv4("192.88.99.1"), None);
        assert_eq!(extract_public_ipv4("192.168.1.100"), None);
        assert_eq!(extract_public_ipv4("127.0.0.1"), None);
        assert_eq!(extract_public_ipv4("100.64.12.34"), None);
        assert_eq!(extract_public_ipv4("198.18.0.1"), None);
        assert_eq!(extract_public_ipv4("198.19.255.254"), None);
        // Picks first real public IP even if preceded by private/Fake-IP noise
        assert_eq!(
            extract_public_ipv4("proxy=198.18.0.1 local=192.168.1.100 wan=93.184.216.34"),
            Some(Ipv4Addr::new(93, 184, 216, 34))
        );
        // All direct IPv4 probes must strictly enforce HTTPS on port 443
        assert!(DIRECT_IPV4_PROBES.iter().all(|&(_, port, _, secure)| port == 443 && secure));
        // dynv6 response parser rejects negated/malformed bodies and never echoes raw body text
        assert_eq!(parse_dynv6_update_status("addresses updated\n"), Ok("UPDATED"));
        assert_eq!(parse_dynv6_update_status("addresses unchanged"), Ok("NOCHANGE"));
        assert!(parse_dynv6_update_status("error: not updated (token=secret)").is_err());
    }
}
