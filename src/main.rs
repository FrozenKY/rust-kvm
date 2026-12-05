//! RustKVM: Zero-dependency, ultra-low-latency Windows Software KVM in Rust.
//! Launches a native Windows Settings GUI (English default, live EN/ZH switchable)
//! and supports full headless CLI operation.

#![windows_subsystem = "windows"]

mod asr;
mod audio;
mod auth;
mod client;
mod config;
mod crypto;
mod d2d;
mod ddns;
mod desktop_hub;
mod discovery;
mod dxgi;
mod events;
mod gui;
mod hw_dec;
mod hw_enc;
mod i18n;
mod mf;
mod mobile;
mod nvenc;
mod nvml;
mod phone;
mod phone_viewer;
mod privacy;
mod protocol;
mod screen;
mod server;
mod service;
mod snip;
mod titlebar;
mod tls;
mod transfer;
mod viewer;
mod webview2;
mod win32;
mod wol;

use std::env;
use std::process;

use crate::i18n::Lang;
use crate::protocol::ScreenEdge;

const DEFAULT_PORT: u16 = 24810;
const DEFAULT_SECRET: &str = "change-me-before-use";

fn print_usage() {
    println!(
        r#"RustKVM v{} - Ultra-Low-Latency LAN/WAN Software KVM (Native GUI + CLI)

Usage:
  Double-click rust-kvm.exe to launch the Settings GUI (English / Chinese switchable).

  CLI mode:
  1) Host (Desktop sharing mouse & keyboard):
     .\rust-kvm.exe server [options]
       --edge <left|right|top|bottom>  Screen edge to enter client (default: right)
       --primary                       Trigger only on primary display edge
       --port <port>                   TCP + UDP listen port (default: 24810)
       --mobile-port <port>            Enable & bind Mobile HTTPS/WSS portal port
       --no-mobile                     Disable Mobile HTTPS/WSS portal
       --wan-host <host>               Optional public DDNS / IPv4 host for TLS SAN & DDNS
       --secret <key>                  Shared pairing secret (default: saved rust-kvm.ini secret)
       --barrier <px>                  Edge push threshold (default: 3)
       --tcp-only                      Disable UDP fast mouse path
       --no-clipboard                  Disable clipboard text sync
       --lang <en|zh>                  Log language (default: en)

  2) Client (Laptop receiving input):
     .\rust-kvm.exe client [options]
       --server <host-ip>              Host IP (omit for LAN auto-discovery)
       --port <port>                   Host port (default: 24810)
       --secret <key>                  Shared pairing secret (default: saved rust-kvm.ini secret)
       --speed <multiplier>            Pointer speed multiplier (default: 1.0)
       --barrier <px>                  Return edge push threshold (default: 4)
       --relative                      Relative mouse deltas (3D games)
       --no-clipboard                  Disable clipboard text sync
       --lang <en|zh>                  Log language (default: en)

  3) Mobile Portal (Standalone HTTPS/WSS remote control server):
     .\rust-kvm.exe mobile [options]
       --port <port>                   TLS portal port (default: 24812)
       --secret <key>                  Required strong pairing secret (placeholder rejected)
       --wan-host <host>               Optional public DDNS / IPv4 host
       --lang <en|zh>                  Log language (default: en)

  4) Wake Laptop (Wake-on-LAN / WoWLAN):
     .\rust-kvm.exe wake [MAC] [--ip <laptop-ip>] [--port <port>]
       Omit MAC/IP to use the auto-learned values saved in rust-kvm.ini.

  5) Screenshot Snip Overlay:
     .\rust-kvm.exe snip

Hotkeys (Host):
  ScrollLock or Ctrl+Alt+F12   Toggle control between Host and Client
  Ctrl+Alt+Q                   Emergency return to Host
"#,
        env!("CARGO_PKG_VERSION")
    );
}

fn next_val(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn main() {
    win32::disable_win11_timer_and_power_throttling();
    let args: Vec<String> = env::args().skip(1).collect();

    // Windows LocalSystem Service modes (no console attachment)
    if let Some(first) = args.first().map(|s| s.as_str()) {
        match first {
            "--service-host" => {
                if service::run_service_host().is_err() {
                    process::exit(1);
                }
                return;
            }
            "--system-client" => {
                if service::run_system_client_agent().is_err() {
                    process::exit(1);
                }
                return;
            }
            "--system-desktop" => {
                if service::run_system_desktop_agent().is_err() {
                    process::exit(1);
                }
                return;
            }
            "--install-service" => {
                if let Err(e) = service::install_and_start_service() {
                    win32::message_box(0, "RustKVM Service", &e, win32::MB_OK | win32::MB_ICONERROR);
                    process::exit(1);
                }
                return;
            }
            "--uninstall-service" => {
                if let Err(e) = service::uninstall_service() {
                    win32::message_box(0, "RustKVM Service", &e, win32::MB_OK | win32::MB_ICONERROR);
                    process::exit(1);
                }
                return;
            }
            _ => {}
        }
    }

    if args.is_empty() || matches!(args[0].as_str(), "--gui" | "gui" | "--startup") {
        let from_startup = args.first().map(|s| s == "--startup").unwrap_or(false);
        if let Err(e) = gui::run_gui(from_startup) {
            win32::message_box(0, "RustKVM Error", &e, win32::MB_OK | win32::MB_ICONERROR);
            process::exit(1);
        }
        return;
    }

    let _ = win32::attach_parent_console();
    win32::enable_utf8_console();

    if matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return;
    }

    let mode = args[0].to_ascii_lowercase();
    let rest = &args[1..];

    let res = match mode.as_str() {
        "server" | "host" | "s" => parse_and_run_server(rest),
        "client" | "laptop" | "c" => parse_and_run_client(rest),
        "mobile" | "wan" | "m" => parse_and_run_mobile(rest),
        "wake" | "wol" | "w" => parse_and_run_wake(rest),
        "snip" | "screenshot" => {
            snip::run_overlay_blocking(events::EventSink::cli());
            Ok(())
        }
        other => Err(format!("unknown command '{other}' (use server / client / mobile / wake / snip / --gui)")),
    };

    if let Err(e) = res {
        eprintln!("[Error] {e}");
        process::exit(1);
    }
}

fn parse_and_run_server(args: &[String]) -> Result<(), String> {
    let saved = config::AppSettings::load();
    let initial_secret = if saved.secret.trim().is_empty() {
        DEFAULT_SECRET.to_string()
    } else {
        saved.secret.clone()
    };
    let mut cfg = server::ServerConfig {
        port: DEFAULT_PORT,
        secret: initial_secret,
        edge: ScreenEdge::Right,
        edge_barrier: 3,
        primary_only: false,
        tcp_only: false,
        clipboard_sync: true,
        mobile_enabled: saved.mobile_enabled,
        mobile_port: saved.mobile_port,
        wan_host: saved.wan_host,
        ddns_token: saved.ddns_token,
        mobile_cert_password: saved.mobile_cert_password,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--edge" | "-e" => {
                let v = next_val(args, &mut i, "--edge")?;
                cfg.edge = ScreenEdge::parse(&v)?;
            }
            "--primary" => cfg.primary_only = true,
            "--port" | "-p" => {
                let v = next_val(args, &mut i, "--port")?;
                cfg.port = v.parse().map_err(|_| format!("invalid port: {v}"))?;
            }
            "--mobile-port" => {
                let v = next_val(args, &mut i, "--mobile-port")?;
                cfg.mobile_port = v.parse().map_err(|_| format!("invalid mobile port: {v}"))?;
                cfg.mobile_enabled = true;
            }
            "--no-mobile" => cfg.mobile_enabled = false,
            "--wan-host" => {
                cfg.wan_host = next_val(args, &mut i, "--wan-host")?;
            }
            "--secret" | "-k" => {
                cfg.secret = next_val(args, &mut i, "--secret")?;
            }
            "--barrier" | "-b" => {
                let v = next_val(args, &mut i, "--barrier")?;
                cfg.edge_barrier = v.parse().map_err(|_| format!("invalid barrier: {v}"))?;
            }
            "--lang" => {
                let v = next_val(args, &mut i, "--lang")?;
                i18n::set_lang(Lang::parse(&v));
            }
            "--tcp-only" => cfg.tcp_only = true,
            "--no-clipboard" => cfg.clipboard_sync = false,
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            unknown => return Err(format!("unknown option: {unknown}")),
        }
        i += 1;
    }

    server::run(cfg).map_err(|e| e.to_string())
}

fn parse_and_run_mobile(args: &[String]) -> Result<(), String> {
    let saved = config::AppSettings::load();
    let mut cfg = mobile::MobileConfig {
        port: saved.mobile_port,
        secret: saved.secret,
        wan_host: saved.wan_host,
        ddns_token: saved.ddns_token,
        cert_password: saved.mobile_cert_password,
        allow_laptop_bridge: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" | "-p" => {
                let v = next_val(args, &mut i, "--port")?;
                cfg.port = v.parse().map_err(|_| format!("invalid port: {v}"))?;
            }
            "--secret" | "-k" => {
                cfg.secret = next_val(args, &mut i, "--secret")?;
            }
            "--wan-host" => {
                cfg.wan_host = next_val(args, &mut i, "--wan-host")?;
            }
            "--lang" => {
                let v = next_val(args, &mut i, "--lang")?;
                i18n::set_lang(Lang::parse(&v));
            }
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            unknown => return Err(format!("unknown option: {unknown}")),
        }
        i += 1;
    }

    mobile::run_standalone(cfg).map_err(|e| e.to_string())
}

fn parse_and_run_client(args: &[String]) -> Result<(), String> {
    let mut saved = config::AppSettings::load();
    let default_device_id = saved.ensure_device_id();
    let default_device_name = saved.resolved_device_name();
    let initial_secret = if saved.secret.trim().is_empty() {
        DEFAULT_SECRET.to_string()
    } else {
        saved.secret.clone()
    };
    let mut cfg = client::ClientConfig {
        server_ip: None,
        port: DEFAULT_PORT,
        secret: initial_secret,
        speed: 1.0,
        edge_barrier: 4,
        relative_mode: false,
        clipboard_sync: true,
        device_id: default_device_id,
        device_name: default_device_name,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--server" | "--host" | "-s" => {
                cfg.server_ip = Some(next_val(args, &mut i, "--server")?);
            }
            "--device-id" => {
                cfg.device_id = next_val(args, &mut i, "--device-id")?;
            }
            "--device-name" => {
                cfg.device_name = next_val(args, &mut i, "--device-name")?;
            }
            "--port" | "-p" => {
                let v = next_val(args, &mut i, "--port")?;
                cfg.port = v.parse().map_err(|_| format!("invalid port: {v}"))?;
            }
            "--secret" | "-k" => {
                cfg.secret = next_val(args, &mut i, "--secret")?;
            }
            "--speed" => {
                let v = next_val(args, &mut i, "--speed")?;
                cfg.speed = v.parse().map_err(|_| format!("invalid speed: {v}"))?;
            }
            "--barrier" | "-b" => {
                let v = next_val(args, &mut i, "--barrier")?;
                cfg.edge_barrier = v.parse().map_err(|_| format!("invalid barrier: {v}"))?;
            }
            "--lang" => {
                let v = next_val(args, &mut i, "--lang")?;
                i18n::set_lang(Lang::parse(&v));
            }
            "--relative" => cfg.relative_mode = true,
            "--no-clipboard" => cfg.clipboard_sync = false,
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            unknown => return Err(format!("unknown option: {unknown}")),
        }
        i += 1;
    }

    client::run(cfg).map_err(|e| e.to_string())
}

fn parse_and_run_wake(args: &[String]) -> Result<(), String> {
    let saved = config::AppSettings::load();
    let mut mac_arg: Option<String> = None;
    let mut ip_arg: Option<String> = None;
    let mut port: u16 = saved.port;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mac" | "-m" => {
                mac_arg = Some(next_val(args, &mut i, "--mac")?);
            }
            "--ip" => {
                ip_arg = Some(next_val(args, &mut i, "--ip")?);
            }
            "--port" | "-p" => {
                let v = next_val(args, &mut i, "--port")?;
                port = v.parse().map_err(|_| format!("invalid port: {v}"))?;
            }
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            other if !other.starts_with('-') && mac_arg.is_none() => {
                mac_arg = Some(other.to_string());
            }
            unknown => return Err(format!("unknown option: {unknown}")),
        }
        i += 1;
    }

    let raw_mac = mac_arg.unwrap_or(saved.wake_mac);
    let macs = wol::parse_mac_list(&raw_mac);
    if macs.is_empty() {
        return Err("No valid MAC address found (pass a MAC like 02-00-5E-10-00-01 or connect once in GUI to auto-learn).".to_string());
    }
    let target_ip = match ip_arg {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(
                    trimmed
                        .parse::<std::net::Ipv4Addr>()
                        .map_err(|_| format!("invalid IPv4 address for --ip: {trimmed}"))?,
                )
            }
        }
        None => saved.wake_ip.trim().parse::<std::net::Ipv4Addr>().ok(),
    };
    let rep = wol::send_wol_burst(&macs, target_ip, Some(port), Some(&saved.secret))?;
    println!(
        "[Wake] Sent {} wake packet(s) across {} LAN interface(s) to MAC [{}]{}{}",
        rep.packet_count,
        rep.interfaces_used,
        rep.macs_sent.join(", "),
        rep.unicast_ip
            .map(|ip| format!(" (+ unicast {ip})"))
            .unwrap_or_default(),
        if rep.s0ix_acked {
            " [S0ix wake ACKED!]"
        } else {
            ""
        }
    );
    Ok(())
}
