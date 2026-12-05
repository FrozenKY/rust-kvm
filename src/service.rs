//! Built-in Windows `LocalSystem` Service (`RustKVMService`) + Session-1 SYSTEM Client Agent.
//!
//! Why this exists:
//! Standard & even Administrator Windows processes cannot inject mouse/keyboard input into the
//! UAC Secure Desktop ("Do you want to allow this app to make changes?") or Windows Lock Screen,
//! and standard processes are blocked by UIPI on elevated dialogs (Rename PC, Admin Terminal,
//! Task Manager, System Properties).
//!
//! When installed as `RustKVMService` (`LocalSystem`), the service launches `rust-kvm.exe --system-client`
//! directly inside the active user's console session as `NT AUTHORITY\SYSTEM`, allowing seamless
//! `OpenInputDesktop` + `SetThreadDesktop` switching across BOTH `Default` and `Winlogon` desktops!

#![cfg(windows)]

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::auth;
use crate::client::{self, ClientConfig};
use crate::config::{AppMode, AppSettings};
use crate::events::{EventSink, UiEvent};
use crate::hw_enc::{EncodedVideoPacket, HwCaptureStep, HwH264Streamer, enumerate_dxgi_outputs};
use crate::i18n;
use crate::protocol::MouseButton;
use crate::win32::{self, VirtualScreen};
use crate::wol;

pub const SERVICE_NAME: &str = "RustKVMService";
const SERVICE_DISPLAY: &str = "RustKVM Input Service";

const SYS_ROLE_INPUT: u8 = 1;
const SYS_ROLE_CAPTURE: u8 = 2;

const SYS_CMD_MOUSE_REL: u8 = 1;
const SYS_CMD_MOUSE_ABS: u8 = 2;
const SYS_CMD_MOUSE_BTN: u8 = 3;
const SYS_CMD_MOUSE_WHEEL: u8 = 4;
const SYS_CMD_KEY: u8 = 5;
const SYS_CMD_TEXT: u8 = 6;
const SYS_CMD_COMBO: u8 = 7;
const SYS_CMD_SAS: u8 = 8;
const SYS_CMD_WAKE: u8 = 9;
const SYS_CMD_PING: u8 = 10;
pub const SYS_CMD_QUERY_DESKTOP: u8 = 11;
pub const SYS_CMD_SET_REVERSE_GUARD: u8 = 12;

pub const SYS_STATUS_FAIL: u8 = 0;
pub const SYS_STATUS_OK: u8 = 1;
/// Returned immediately when the active reverse-control guard trips on Secure Desktop
/// (ScrollLock / Ctrl+Alt+Q / Ctrl+Alt+Esc), blocking all subsequent injections in-process.
pub const SYS_STATUS_REVOKED: u8 = 2;

pub const SYS_DESKTOP_DEFAULT: u8 = 0;
pub const SYS_DESKTOP_SECURE: u8 = 1;
pub const SYS_DESKTOP_UNKNOWN: u8 = 2;

const SYS_CAP_CTL_SWITCH: u8 = 1;
const SYS_CAP_CTL_KEYFRAME: u8 = 2;

const MIN_LOOPBACK_SECRET_LEN: usize = 6;
const MAX_LOOPBACK_CONNS: usize = 16;
const MAX_SYS_MONITOR_SLOTS: usize = 8;
const MAX_SYS_MONITOR_INDEX: u32 = 15;

/// Fallible loopback port derivation for `--system-desktop` (`base_port + 3`).
/// Returns `None` if `base_port > 65531` (which would collide or overflow `base_port + 4`).
#[allow(dead_code)]
pub fn try_system_desktop_port(base_port: u16) -> Option<u16> {
    let _ = base_port.checked_add(4)?;
    base_port.checked_add(3)
}

/// Fallible loopback port derivation for `--system-client` IPC (`base_port + 4`).
/// Returns `None` if `base_port > 65531`.
#[allow(dead_code)]
pub fn try_system_client_ipc_port(base_port: u16) -> Option<u16> {
    base_port.checked_add(4)
}

/// Loopback-only port (`127.0.0.1`) used by the Session-1 `NT AUTHORITY\SYSTEM` Desktop helper
/// (`base_port + 3`, default `24813`, never conflicting with KVM `24810` or Mobile WAN `24812`).
pub fn system_desktop_port(base_port: u16) -> u16 {
    try_system_desktop_port(base_port).unwrap_or(24813)
}

/// Loopback-only port (`127.0.0.1`) used by the Session-1 `NT AUTHORITY\SYSTEM` Client IPC
/// proxy (`base_port + 4`, default `24814`).
/// SECURITY: strictly forbids any local `SendInput` interface to eliminate Local Privilege Escalation.
#[allow(dead_code)]
pub fn system_client_ipc_port(base_port: u16) -> u16 {
    try_system_client_ipc_port(base_port).unwrap_or(24814)
}

/// Classification of the active Windows input desktop returned by `SYS_CMD_QUERY_DESKTOP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[allow(dead_code)]
pub enum DesktopKind {
    Default = SYS_DESKTOP_DEFAULT,
    SecureDesktop = SYS_DESKTOP_SECURE,
    Unknown = SYS_DESKTOP_UNKNOWN,
}

#[allow(dead_code)]
impl DesktopKind {
    pub fn from_u8(v: u8) -> Self {
        match v {
            SYS_DESKTOP_DEFAULT => Self::Default,
            SYS_DESKTOP_SECURE => Self::SecureDesktop,
            _ => Self::Unknown,
        }
    }

    /// Fail-Closed helper: anything other than `Default` is treated as a Secure Desktop.
    pub fn is_secure_fail_closed(self) -> bool {
        self != Self::Default
    }
}

/// Detailed result of a `--system-desktop` command, preserving immediate revocation signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum SysCmdResult {
    Ok,
    Failed,
    Revoked,
}

// SCM & Service constants
const SC_MANAGER_CONNECT: u32 = 0x0001;
const SC_MANAGER_ALL_ACCESS: u32 = 0x000F_003F;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SERVICE_ALL_ACCESS: u32 = 0x000F_01FF;
const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
const SERVICE_AUTO_START: u32 = 0x0000_0002;
const SERVICE_ERROR_NORMAL: u32 = 0x0000_0001;

const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;
const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;
const SERVICE_CONTROL_POWEREVENT: u32 = 0x0000_000D;

const SERVICE_STOPPED: u32 = 0x0000_0001;
const SERVICE_START_PENDING: u32 = 0x0000_0002;
const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
const SERVICE_RUNNING: u32 = 0x0000_0004;
const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
const SERVICE_ACCEPT_POWEREVENT: u32 = 0x0000_0040;
const NO_ERROR: u32 = 0;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;

// Token / Process constants
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const SECURITY_IMPERSONATION: u32 = 2;
const TOKEN_PRIMARY: u32 = 1;
const TOKEN_SESSION_ID: u32 = 12;
const TOKEN_UI_ACCESS: u32 = 26;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
const WAIT_OBJECT_0: u32 = 0;

type ServiceMainFn = unsafe extern "system" fn(argc: u32, argv: *mut *mut u16);
type ServiceCtrlHandlerExFn = unsafe extern "system" fn(
    ctrl_code: u32,
    event_type: u32,
    event_data: *mut c_void,
    context: *mut c_void,
) -> u32;

#[repr(C)]
#[derive(Clone, Copy)]
struct SERVICE_STATUS {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
}

#[repr(C)]
struct SERVICE_TABLE_ENTRYW {
    lp_service_name: *const u16,
    lp_service_proc: Option<ServiceMainFn>,
}

#[repr(C)]
struct STARTUPINFOW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: isize,
    h_std_output: isize,
    h_std_error: isize,
}

#[repr(C)]
struct PROCESS_INFORMATION {
    h_process: isize,
    h_thread: isize,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<SERVICE_STATUS>() == 28);
    assert!(size_of::<SERVICE_TABLE_ENTRYW>() == 16);
    assert!(size_of::<STARTUPINFOW>() == 104);
    assert!(size_of::<PROCESS_INFORMATION>() == 24);
};

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(machine: *const u16, database: *const u16, desired_access: u32) -> isize;
    fn CreateServiceW(
        scm: isize,
        service_name: *const u16,
        display_name: *const u16,
        desired_access: u32,
        service_type: u32,
        start_type: u32,
        error_control: u32,
        binary_path: *const u16,
        load_order_group: *const u16,
        tag_id: *mut u32,
        dependencies: *const u16,
        service_start_name: *const u16,
        password: *const u16,
    ) -> isize;
    fn OpenServiceW(scm: isize, service_name: *const u16, desired_access: u32) -> isize;
    fn StartServiceW(service: isize, num_args: u32, args: *const *const u16) -> i32;
    fn ControlService(service: isize, control: u32, status: *mut SERVICE_STATUS) -> i32;
    fn DeleteService(service: isize) -> i32;
    fn QueryServiceStatus(service: isize, status: *mut SERVICE_STATUS) -> i32;
    fn CloseServiceHandle(handle: isize) -> i32;
    fn StartServiceCtrlDispatcherW(table: *const SERVICE_TABLE_ENTRYW) -> i32;
    fn RegisterServiceCtrlHandlerExW(
        name: *const u16,
        handler: ServiceCtrlHandlerExFn,
        context: *mut c_void,
    ) -> isize;
    fn SetServiceStatus(status_handle: isize, status: *const SERVICE_STATUS) -> i32;

    fn OpenProcessToken(process_handle: isize, desired_access: u32, token_handle: *mut isize)
    -> i32;
    fn DuplicateTokenEx(
        existing_token: isize,
        desired_access: u32,
        token_attributes: *const c_void,
        impersonation_level: u32,
        token_type: u32,
        new_token: *mut isize,
    ) -> i32;
    fn SetTokenInformation(
        token_handle: isize,
        token_info_class: u32,
        token_info: *const c_void,
        token_info_length: u32,
    ) -> i32;
    fn CreateProcessAsUserW(
        token: isize,
        app_name: *const u16,
        cmd_line: *mut u16,
        proc_attrs: *const c_void,
        thread_attrs: *const c_void,
        inherit_handles: i32,
        creation_flags: u32,
        environment: *const c_void,
        current_dir: *const u16,
        startup_info: *const STARTUPINFOW,
        proc_info: *mut PROCESS_INFORMATION,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> isize;
    fn WTSGetActiveConsoleSessionId() -> u32;
    fn WaitForSingleObject(handle: isize, millis: u32) -> u32;
    fn TerminateProcess(handle: isize, exit_code: u32) -> i32;
    fn CloseHandle(handle: isize) -> i32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    NotInstalled,
    Stopped,
    Running,
}

pub fn query_service_state() -> ServiceState {
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm == 0 {
            return ServiceState::NotInstalled;
        }
        let wname = win32::to_wide(SERVICE_NAME);
        let svc = OpenServiceW(scm, wname.as_ptr(), SERVICE_QUERY_STATUS);
        if svc == 0 {
            let _ = CloseServiceHandle(scm);
            return ServiceState::NotInstalled;
        }
        let mut st: SERVICE_STATUS = zeroed();
        let ok = QueryServiceStatus(svc, &mut st);
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        if ok != 0 && (st.dw_current_state == SERVICE_RUNNING || st.dw_current_state == SERVICE_START_PENDING) {
            ServiceState::Running
        } else {
            ServiceState::Stopped
        }
    }
}

/// Install (or update) and start `RustKVMService` as `LocalSystem` (must be called elevated).
pub fn install_and_start_service() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let bin_path = format!("\"{}\" --service-host", exe.to_string_lossy());
    let wname = win32::to_wide(SERVICE_NAME);
    let wdisp = win32::to_wide(SERVICE_DISPLAY);
    let wbin = win32::to_wide(&bin_path);

    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS);
        if scm == 0 {
            return Err("OpenSCManager failed (requires Administrator privileges)".into());
        }

        // Remove any previous instance first so binPath updates cleanly
        let existing = OpenServiceW(scm, wname.as_ptr(), SERVICE_ALL_ACCESS);
        if existing != 0 {
            let mut st: SERVICE_STATUS = zeroed();
            let _ = ControlService(existing, SERVICE_CONTROL_STOP, &mut st);
            for _ in 0..20 {
                if QueryServiceStatus(existing, &mut st) == 0 || st.dw_current_state == SERVICE_STOPPED {
                    break;
                }
                thread::sleep(Duration::from_millis(150));
            }
            let _ = DeleteService(existing);
            let _ = CloseServiceHandle(existing);
            thread::sleep(Duration::from_millis(300));
        }

        let svc = CreateServiceW(
            scm,
            wname.as_ptr(),
            wdisp.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            wbin.as_ptr(),
            null(),
            null_mut(),
            null(),
            null(), // LocalSystem
            null(),
        );
        if svc == 0 {
            let _ = CloseServiceHandle(scm);
            return Err("CreateServiceW failed".into());
        }

        let started = StartServiceW(svc, 0, null()) != 0;
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        if !started {
            return Err("Service installed, but StartServiceW failed".into());
        }
        Ok(())
    }
}

/// Stop and remove `RustKVMService` (must be called elevated).
pub fn uninstall_service() -> Result<(), String> {
    let wname = win32::to_wide(SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS);
        if scm == 0 {
            return Err("OpenSCManager failed (requires Administrator privileges)".into());
        }
        let svc = OpenServiceW(scm, wname.as_ptr(), SERVICE_ALL_ACCESS);
        if svc == 0 {
            let _ = CloseServiceHandle(scm);
            return Ok(());
        }
        let mut st: SERVICE_STATUS = zeroed();
        let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
        for _ in 0..25 {
            if QueryServiceStatus(svc, &mut st) == 0 || st.dw_current_state == SERVICE_STOPPED {
                break;
            }
            thread::sleep(Duration::from_millis(150));
        }
        let _ = DeleteService(svc);
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        Ok(())
    }
}

// ======================= Session-0 Service Host =======================

static SVC_STOP: AtomicBool = AtomicBool::new(false);
static SVC_STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);

fn report_status(state: u32, wait_hint: u32) {
    let h = SVC_STATUS_HANDLE.load(Ordering::Acquire);
    if h == 0 {
        return;
    }
    let st = SERVICE_STATUS {
        dw_service_type: SERVICE_WIN32_OWN_PROCESS,
        dw_current_state: state,
        dw_controls_accepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_POWEREVENT
        } else {
            0
        },
        dw_win32_exit_code: 0,
        dw_service_specific_exit_code: 0,
        dw_check_point: 0,
        dw_wait_hint: wait_hint,
    };
    unsafe {
        let _ = SetServiceStatus(h, &st);
    }
}

unsafe extern "system" fn service_ctrl_handler_ex(
    ctrl_code: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match ctrl_code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report_status(SERVICE_STOP_PENDING, 3000);
            SVC_STOP.store(true, Ordering::SeqCst);
            NO_ERROR
        }
        SERVICE_CONTROL_POWEREVENT | SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn append_service_log(line: &str) {
    let lp = service_log_path();
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&lp) {
        let _ = writeln!(f, "{line}");
    }
}

/// Session-0 Windows 11 Modern Standby (S0ix) wake listener (runs inside `LocalSystem` service host,
/// which is NEVER suspended by Session-1 DAM!). Accepts authenticated `RKWK` packets (or local-MAC
/// IEEE Magic Packets) on both TCP and UDP `port + 2` (default `24812`) and invokes kernel
/// `PowerSetRequest(PowerRequestDisplayRequired | SystemRequired)` to exit Modern Standby DRIPS.
fn spawn_s0ix_wake_listeners() -> Vec<thread::JoinHandle<()>> {
    let settings = AppSettings::load();
    let wake_port = wol::s0ix_wake_port(settings.port);
    let epoch = Instant::now();
    let last_wake_ms = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::new();

    let trigger_wake = move |proto: &str, peer: String, last_ms: &AtomicU64| {
        let now_ms = epoch.elapsed().as_millis() as u64 + 2000;
        let prev = last_ms.load(Ordering::Acquire);
        if now_ms.saturating_sub(prev) >= 1200
            && last_ms
                .compare_exchange(prev, now_ms, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let ok = win32::wake_system_from_modern_standby();
            append_service_log(&format!(
                "[RustKVMService] S0ix {proto} wake from {peer} -> kernel PowerRequest(Display+System) triggered (ok={ok})."
            ));
        }
    };

    // 1) TCP listener on wake_port: registers with Windows NDIS Wake-on-Pattern-Match (WoWLAN)
    //    so incoming TCP SYNs penetrate deep Modern Standby (S0ix) DRIPS on Intel/Killer Wi-Fi!
    let tcp_last = Arc::clone(&last_wake_ms);
    let tcp_trigger = trigger_wake.clone();
    if let Ok(h) = thread::Builder::new()
        .name("svc-s0ix-tcp".into())
        .spawn(move || {
            let Ok(listener) = TcpListener::bind((Ipv4Addr::UNSPECIFIED, wake_port)) else {
                append_service_log(&format!(
                    "[RustKVMService] S0ix TCP wake listener bind failed on port {wake_port}."
                ));
                return;
            };
            let _ = listener.set_nonblocking(true);
            append_service_log(&format!(
                "[RustKVMService] S0ix TCP/UDP wake listener active on port {wake_port}."
            ));
            let local_macs = win32::local_physical_macs();
            while !SVC_STOP.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, peer)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0u8; 128];
                        if let Ok(n) = stream.read(&mut buf)
                            && n > 0
                        {
                            let secret = AppSettings::load().secret;
                            if wol::verify_s0ix_wake_packet(&buf[..n], &secret)
                                || wol::is_magic_packet_for_any(&buf[..n], &local_macs)
                            {
                                let _ = stream.write_all(wol::S0IX_WAKE_ACK);
                                let _ = stream.flush();
                                tcp_trigger("TCP", peer.to_string(), &tcp_last);
                            }
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(200));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(250));
                    }
                }
            }
        })
    {
        handles.push(h);
    }

    // 2) UDP listener on wake_port: receives both unicast AND subnet-broadcast RKWK / Magic Packets
    //    (works even if the laptop obtained a new DHCP IP while asleep!).
    let udp_last = Arc::clone(&last_wake_ms);
    let udp_trigger = trigger_wake;
    if let Ok(h) = thread::Builder::new()
        .name("svc-s0ix-udp".into())
        .spawn(move || {
            let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, wake_port)) else {
                return;
            };
            let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
            let local_macs = win32::local_physical_macs();
            let mut buf = [0u8; 256];
            while !SVC_STOP.load(Ordering::Relaxed) {
                if let Ok((n, src)) = sock.recv_from(&mut buf)
                    && n > 0
                {
                    let secret = AppSettings::load().secret;
                    if wol::verify_s0ix_wake_packet(&buf[..n], &secret)
                        || wol::is_magic_packet_for_any(&buf[..n], &local_macs)
                    {
                        let _ = sock.send_to(wol::S0IX_WAKE_ACK, src);
                        udp_trigger("UDP", src.to_string(), &udp_last);
                    }
                }
            }
        })
    {
        handles.push(h);
    }

    handles
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let wname = win32::to_wide(SERVICE_NAME);
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(wname.as_ptr(), service_ctrl_handler_ex, null_mut())
    };
    if handle == 0 {
        return;
    }
    SVC_STATUS_HANDLE.store(handle, Ordering::Release);
    SVC_STOP.store(false, Ordering::SeqCst);
    report_status(SERVICE_START_PENDING, 2000);
    win32::disable_win11_timer_and_power_throttling();
    report_status(SERVICE_RUNNING, 0);

    // Self-heal inbound Windows Firewall rule for the running EXE (TCP+UDP, all profiles) asynchronously
    let _ = thread::Builder::new()
        .name("svc-fw-init".into())
        .spawn(win32::ensure_firewall_rule_silent);

    let init_mode = AppSettings::load().mode;
    // Only bind S0ix wake listeners on Client (Laptop); on Server (Desktop), port+2 (24812) is owned by Mobile WAN Portal!
    let wake_listeners = if init_mode == AppMode::Client {
        spawn_s0ix_wake_listeners()
    } else {
        Vec::new()
    };
    // Hold AC-only SystemRequired + ExecutionRequired (display STILL turns off normally on idle!),
    // preventing Windows 11 DAM from freezing RustKVM & severing Wi-Fi while plugged into AC power.
    let mut ac_guard = win32::AcModernStandbyGuard::new("RustKVM LAN KVM AC wake readiness");

    let mut active_child: Option<(u32, AppMode, isize)> = None; // (session_id, mode, hProcess)
    let mut last_known_mode = init_mode;

    let stop_child_gracefully = |child_mode: AppMode, hproc: isize| {
        if child_mode == AppMode::Client {
            // Give `--system-client` up to 1.5s to restore hidden OS cursors & close TCP cleanly!
            win32::signal_sys_client_stop_event();
            let exited = unsafe { WaitForSingleObject(hproc, 1500) } == WAIT_OBJECT_0;
            if exited {
                return;
            }
        }
        unsafe {
            let _ = TerminateProcess(hproc, 0);
            let _ = WaitForSingleObject(hproc, 500);
        }
    };

    while !SVC_STOP.load(Ordering::Relaxed) {
        ac_guard.sync_ac_state();
        let console_session = unsafe { WTSGetActiveConsoleSessionId() };
        // Use try_load() so transient lock/write hiccups NEVER default to AppMode::Server and kill the client!
        if let Some(cfg) = AppSettings::try_load() {
            last_known_mode = cfg.mode;
        }
        let want_mode = last_known_mode;

        // Check if existing agent died, console session switched, or Desktop/Laptop role changed
        if let Some((sess_id, child_mode, hproc)) = active_child {
            let exited = unsafe { WaitForSingleObject(hproc, 0) } == WAIT_OBJECT_0;
            if exited
                || child_mode != want_mode
                || (console_session != 0xFFFF_FFFF && sess_id != console_session)
            {
                if !exited {
                    stop_child_gracefully(child_mode, hproc);
                }
                unsafe {
                    let _ = CloseHandle(hproc);
                }
                active_child = None;
            }
        }

        // Launch Session-N SYSTEM agent matching the configured role (Desktop helper vs Laptop client)
        if active_child.is_none() && console_session != 0xFFFF_FFFF {
            if want_mode == AppMode::Client {
                win32::reset_sys_client_stop_event();
            }
            let arg = match want_mode {
                AppMode::Server => "--system-desktop",
                AppMode::Client => "--system-client",
            };
            if let Some(hproc) = spawn_system_agent_in_session(console_session, arg) {
                active_child = Some((console_session, want_mode, hproc));
            }
        }

        thread::sleep(Duration::from_millis(800));
    }

    for h in wake_listeners {
        let _ = h.join();
    }
    if let Some((_, child_mode, hproc)) = active_child.take() {
        stop_child_gracefully(child_mode, hproc);
        unsafe {
            let _ = CloseHandle(hproc);
        }
    }
    report_status(SERVICE_STOPPED, 0);
}

fn spawn_system_agent_in_session(session_id: u32, mode_arg: &str) -> Option<isize> {
    let exe = std::env::current_exe().ok()?;
    let exe_dir = exe.parent()?.to_string_lossy().to_string();
    let cmd = format!("\"{}\" {}", exe.to_string_lossy(), mode_arg);
    let mut wcmd = win32::to_wide(&cmd);
    let wdir = win32::to_wide(&exe_dir);
    let mut wdesk = win32::to_wide("winsta0\\default");

    unsafe {
        let mut htok: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), MAXIMUM_ALLOWED, &mut htok) == 0 || htok == 0 {
            return None;
        }
        let mut dup: isize = 0;
        let ok_dup = DuplicateTokenEx(
            htok,
            MAXIMUM_ALLOWED,
            null(),
            SECURITY_IMPERSONATION,
            TOKEN_PRIMARY,
            &mut dup,
        );
        let _ = CloseHandle(htok);
        if ok_dup == 0 || dup == 0 {
            return None;
        }
        let ok_sess = SetTokenInformation(
            dup,
            TOKEN_SESSION_ID,
            (&session_id as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        );
        if ok_sess == 0 {
            let _ = CloseHandle(dup);
            return None;
        }
        // Grant UIAccess on our Session-1 LocalSystem token (LocalSystem holds SeTcbPrivilege)
        // so the Privacy Blank Curtain sits in ZBID_UIACCESS above Windows 11 Taskbar, Toasts,
        // Start Menu, Volume OSD, Tooltips, and Elevated Popups!
        let ui_access: u32 = 1;
        let _ = SetTokenInformation(
            dup,
            TOKEN_UI_ACCESS,
            (&ui_access as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        );

        let mut si: STARTUPINFOW = zeroed();
        si.cb = size_of::<STARTUPINFOW>() as u32;
        si.lp_desktop = wdesk.as_mut_ptr();
        let mut pi: PROCESS_INFORMATION = zeroed();

        let ok_proc = CreateProcessAsUserW(
            dup,
            null(),
            wcmd.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            null(),
            wdir.as_ptr(),
            &si,
            &mut pi,
        );
        let _ = CloseHandle(dup);
        if ok_proc == 0 {
            return None;
        }
        let _ = CloseHandle(pi.h_thread);
        Some(pi.h_process)
    }
}

/// Entry point when started by Windows SCM (`rust-kvm.exe --service-host`).
pub fn run_service_host() -> Result<(), String> {
    let wname = win32::to_wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lp_service_name: wname.as_ptr(),
            lp_service_proc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lp_service_name: null(),
            lp_service_proc: None,
        },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        Err("StartServiceCtrlDispatcherW failed".into())
    } else {
        Ok(())
    }
}

// ======================= Session-1 SYSTEM Client Agent =======================

fn service_log_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("rust-kvm-service.log")))
        .unwrap_or_else(|| PathBuf::from("rust-kvm-service.log"))
}

/// Runs inside Session 1 as `NT AUTHORITY\SYSTEM` — can inject mouse/keyboard into
/// normal windows, elevated Admin dialogs (Rename PC / Admin Terminal), UAC prompts, and Lock Screen!
pub fn run_system_client_agent() -> Result<(), String> {
    win32::enable_per_monitor_dpi();
    let _ = win32::sync_thread_to_input_desktop();

    let log_path = service_log_path();
    let _ = fs::write(&log_path, "[RustKVMService] SYSTEM input agent started.\r\n");

    // Listen for cross-session S0ix wake signals from Session-0 RustKVMService:
    // the moment Session-0 exits Modern Standby and unfreezes DAM, pulse Session-1 SendInput!
    // Also hold AC-only ExecutionRequired inside Session-1 so Windows 11 DAM never freezes our
    // active TCP connection while plugged in (display still turns off normally; released on battery!).
    let _ = thread::Builder::new()
        .name("cli-s0ix-wake-rx".into())
        .spawn(|| {
            let mut ac_guard =
                win32::AcModernStandbyGuard::new("RustKVM Session-1 AC display-off keepalive");
            let ev = win32::open_s0ix_wake_event();
            loop {
                ac_guard.sync_ac_state();
                if win32::wait_s0ix_wake_event(ev, 1000) {
                    win32::wake_display_now();
                    win32::set_power_state_awake();
                }
            }
        });

    let stop_ev = win32::open_sys_client_stop_event();
    let shutdown_requested = Arc::new(AtomicBool::new(false));

    loop {
        if shutdown_requested.load(Ordering::Relaxed) {
            break;
        }
        let mut settings = AppSettings::try_load().unwrap_or_else(AppSettings::load);
        if settings.mode != AppMode::Client {
            win32::recover_system_cursors_if_dirty();
            break;
        }
        let had_device_id = !settings.device_id.trim().is_empty();
        let device_id = settings.ensure_device_id();
        if !had_device_id {
            let _ = settings.save();
        }
        let device_name = settings.resolved_device_name();
        i18n::set_lang(settings.lang);
        let watched_fp = settings.client_runtime_fingerprint();

        let cfg = ClientConfig {
            server_ip: if settings.server_ip.trim().is_empty() {
                None
            } else {
                Some(settings.server_ip.clone())
            },
            port: settings.port,
            secret: settings.secret.clone(),
            speed: settings.speed,
            edge_barrier: settings.barrier,
            relative_mode: settings.relative_mode,
            clipboard_sync: settings.clipboard_sync,
            device_id,
            device_name,
        };

        let reload_stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<UiEvent>();
        let sink = EventSink::gui(tx, 0, 0);

        // Log writer thread
        let lp = log_path.clone();
        let log_thread = thread::spawn(move || {
            while let Ok(ev) = rx.recv() {
                if let UiEvent::Log(line) = ev
                    && let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&lp)
                {
                    let _ = writeln!(f, "{line}");
                }
            }
        });

        // Watch graceful-stop event (150ms responsiveness) AND real runtime config changes
        // (ignoring UI-only edits such as language switches so active sessions never drop!).
        let watch_stop = Arc::clone(&reload_stop);
        let shut_flag = Arc::clone(&shutdown_requested);
        let watcher = thread::spawn(move || {
            let mut ticks = 0u32;
            while !watch_stop.load(Ordering::Relaxed) {
                if stop_ev != 0 && win32::wait_s0ix_wake_event(stop_ev, 150) {
                    shut_flag.store(true, Ordering::SeqCst);
                    watch_stop.store(true, Ordering::SeqCst);
                    break;
                } else if stop_ev == 0 {
                    thread::sleep(Duration::from_millis(150));
                }
                ticks = ticks.wrapping_add(1);
                if ticks % 12 == 0
                    && let Some(latest) = AppSettings::try_load()
                    && latest.client_runtime_fingerprint() != watched_fp
                {
                    if latest.mode != AppMode::Client {
                        shut_flag.store(true, Ordering::SeqCst);
                    }
                    watch_stop.store(true, Ordering::SeqCst);
                    break;
                }
            }
        });

        let _ = client::run_with_control(cfg, Arc::clone(&reload_stop), sink);
        reload_stop.store(true, Ordering::SeqCst);
        let _ = watcher.join();
        let _ = log_thread.join();
        win32::recover_system_cursors_if_dirty();
        if shutdown_requested.load(Ordering::Relaxed) {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
    if stop_ev != 0 {
        unsafe {
            let _ = CloseHandle(stop_ev);
        }
    }
    Ok(())
}

// ======================= Loopback Auth Rate Limiter (24813 / 24814) =======================

/// Brute-force protector for local loopback SYSTEM IPC ports (`127.0.0.1:24813` & `24814`).
/// Enforces:
/// - Minimum pairing secret length (`>= 6` bytes) to prevent empty/trivial local bypass;
/// - Progressive backoff (`200ms -> 400ms -> 800ms -> 1600ms -> 2000ms`) per failure;
/// - 60-second lockout after 5 consecutive failed authentications.
pub struct LoopbackAuthRateLimiter {
    max_failures: u32,
    lockout: Duration,
    base_backoff: Duration,
    max_backoff: Duration,
    state: Mutex<(u32, Instant, Option<Instant>)>,
}

impl LoopbackAuthRateLimiter {
    pub fn new() -> Self {
        Self::with_config(
            5,
            Duration::from_secs(60),
            Duration::from_millis(200),
            Duration::from_secs(2),
        )
    }

    pub fn with_config(
        max_failures: u32,
        lockout: Duration,
        base_backoff: Duration,
        max_backoff: Duration,
    ) -> Self {
        let past = Instant::now()
            .checked_sub(Duration::from_secs(120))
            .unwrap_or_else(Instant::now);
        Self {
            max_failures: max_failures.max(1),
            lockout,
            base_backoff,
            max_backoff,
            state: Mutex::new((0, past, None)),
        }
    }

    /// Returns `Some(remaining)` if loopback authentication is currently locked out.
    pub fn check_blocked(&self) -> Option<Duration> {
        let now = Instant::now();
        let Ok(mut st) = self.state.lock() else {
            return Some(self.lockout);
        };
        if let Some(until) = st.2 {
            if until > now {
                return Some(until.duration_since(now));
            }
            st.0 = 0;
            st.2 = None;
        }
        None
    }

    /// Record a failed authentication attempt and return `(locked_out, backoff_delay)`.
    pub fn record_failure(&self) -> (bool, Duration) {
        let now = Instant::now();
        let Ok(mut st) = self.state.lock() else {
            return (true, self.max_backoff);
        };
        if now.saturating_duration_since(st.1) > self.lockout {
            st.0 = 0;
        }
        st.0 = st.0.saturating_add(1);
        st.1 = now;
        let shift = st.0.saturating_sub(1).min(8);
        let delay = self
            .base_backoff
            .saturating_mul(1u32 << shift)
            .min(self.max_backoff);
        if st.0 >= self.max_failures {
            st.2 = Some(now + self.lockout);
            (true, delay)
        } else {
            (false, delay)
        }
    }

    pub fn record_success(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.0 = 0;
            st.2 = None;
        }
    }

    pub fn secret_allowed(secret: &str) -> bool {
        secret.len() >= MIN_LOOPBACK_SECRET_LEN
    }
}

static SYS_DESKTOP_RATE_LIMITER: OnceLock<Arc<LoopbackAuthRateLimiter>> = OnceLock::new();

fn global_sys_desktop_limiter() -> Arc<LoopbackAuthRateLimiter> {
    Arc::clone(SYS_DESKTOP_RATE_LIMITER.get_or_init(|| Arc::new(LoopbackAuthRateLimiter::new())))
}

// ======================= Secure-Desktop Reverse Physical Reclaim Guard =======================

/// Bounded concurrent loopback connection admission guard (`<= MAX_LOOPBACK_CONNS`).
struct LoopbackConnSlot {
    counter: Arc<AtomicUsize>,
    exit_cv: Option<Arc<(Mutex<()>, Condvar)>>,
}

impl LoopbackConnSlot {
    fn try_acquire(
        counter: &Arc<AtomicUsize>,
        max_conns: usize,
        exit_cv: Option<Arc<(Mutex<()>, Condvar)>>,
    ) -> Option<Self> {
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if cur < max_conns { Some(cur + 1) } else { None }
            })
            .ok()?;
        Some(Self {
            counter: Arc::clone(counter),
            exit_cv,
        })
    }
}

impl Drop for LoopbackConnSlot {
    fn drop(&mut self) {
        let prev = self.counter.fetch_sub(1, Ordering::AcqRel);
        if prev <= 1
            && let Some(ref pair) = self.exit_cv
            && let Ok(_g) = pair.0.lock()
        {
            pair.1.notify_all();
        }
    }
}

/// Shared worker completion barrier avoiding `JoinHandle` move-out gaps on concurrent drain/attach.
struct SysExitSignal {
    done: Mutex<bool>,
    cv: Condvar,
}

impl SysExitSignal {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            done: Mutex::new(false),
            cv: Condvar::new(),
        })
    }

    fn signal(&self) {
        if let Ok(mut g) = self.done.lock() {
            *g = true;
            self.cv.notify_all();
        }
    }

    fn wait(&self) {
        if let Ok(mut g) = self.done.lock() {
            while !*g {
                g = match self.cv.wait(g) {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
            }
        }
    }

    fn is_done(&self) -> bool {
        self.done.lock().map(|g| *g).unwrap_or(true)
    }
}

struct SysExitSignalGuard(Arc<SysExitSignal>);

impl Drop for SysExitSignalGuard {
    fn drop(&mut self) {
        self.0.signal();
    }
}

/// Fragment-safe header reader for framed TCP streams with short idle read timeouts:
/// - Reads ONLY the first byte under `idle_timeout`. If timeout occurs with zero bytes consumed,
///   returns `Ok(false)` (idle, stream stays perfectly aligned).
/// - Once the first byte is read, switches to `body_timeout` and calls `read_exact` on the
///   remaining header bytes; any timeout or error returns `Err` so a partially-consumed header
///   never desynchronizes subsequent frames!
fn read_header_idle_safe(
    stream: &mut TcpStream,
    hdr: &mut [u8],
    idle_timeout: Duration,
    body_timeout: Duration,
) -> io::Result<bool> {
    if hdr.is_empty() {
        return Ok(true);
    }
    let _ = stream.set_read_timeout(Some(idle_timeout));
    loop {
        match stream.read(&mut hdr[..1]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed stream",
                ));
            }
            Ok(1) => break,
            Ok(_) => continue,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                return Ok(false);
            }
            Err(e) => return Err(e),
        }
    }
    if hdr.len() > 1 {
        let _ = stream.set_read_timeout(Some(body_timeout));
        let res = stream.read_exact(&mut hdr[1..]);
        let _ = stream.set_read_timeout(Some(idle_timeout));
        res?;
    }
    Ok(true)
}

const WM_APP_REVERSE_GUARD_TRIPPED: u32 = 0x8000 + 71;

const GUARD_MOD_LCTRL: u8 = 1 << 0;
const GUARD_MOD_RCTRL: u8 = 1 << 1;
const GUARD_MOD_LALT: u8 = 1 << 2;
const GUARD_MOD_RALT: u8 = 1 << 3;

static GUARD_HOOK_HANDLE: AtomicIsize = AtomicIsize::new(0);
static GUARD_THREAD_ID: AtomicU32 = AtomicU32::new(0);
static GUARD_ACTIVE_LEASE: AtomicU64 = AtomicU64::new(0);
static GUARD_REVOKED_LEASE: AtomicU64 = AtomicU64::new(0);
static GUARD_TRIPPED: AtomicBool = AtomicBool::new(false);
static GUARD_PHYS_MODS: AtomicU8 = AtomicU8::new(0);

/// Pure key-event evaluator for the Secure-Desktop physical reclaim guard.
/// - Always ignores injected / `RUST_KVM_EXTRA_INFO` events so remote reverse input can never spoof or trip.
/// - Tracks left and right Ctrl / Alt in distinct bits so releasing one side does not clear the other.
/// - Trips on physical `ScrollLock`, `Ctrl+Alt+Q`, or `Ctrl+Alt+Esc`.
fn eval_reverse_guard_key_event(
    vk: u16,
    flags: u32,
    extra_info: usize,
    phys_mods: &AtomicU8,
) -> bool {
    if (flags & win32::LLKHF_INJECTED) != 0 || extra_info == win32::RUST_KVM_EXTRA_INFO {
        return false;
    }
    let is_up = (flags & win32::LLKHF_UP) != 0;
    let mod_mask = match vk {
        win32::VK_LCONTROL => GUARD_MOD_LCTRL,
        win32::VK_RCONTROL => GUARD_MOD_RCTRL,
        win32::VK_CONTROL => GUARD_MOD_LCTRL | GUARD_MOD_RCTRL,
        win32::VK_LMENU => GUARD_MOD_LALT,
        win32::VK_RMENU => GUARD_MOD_RALT,
        win32::VK_MENU => GUARD_MOD_LALT | GUARD_MOD_RALT,
        _ => 0,
    };
    if mod_mask != 0 {
        if is_up {
            phys_mods.fetch_and(!mod_mask, Ordering::AcqRel);
        } else {
            phys_mods.fetch_or(mod_mask, Ordering::AcqRel);
        }
        return false;
    }
    if is_up {
        return false;
    }
    if vk == win32::VK_SCROLL {
        return true;
    }
    let m = phys_mods.load(Ordering::Acquire);
    let ctrl = (m & (GUARD_MOD_LCTRL | GUARD_MOD_RCTRL)) != 0;
    let alt = (m & (GUARD_MOD_LALT | GUARD_MOD_RALT)) != 0;
    ctrl && alt && (vk == win32::VK_Q || vk == win32::VK_ESCAPE)
}

unsafe extern "system" fn reverse_guard_kbd_proc(
    n_code: i32,
    wparam: usize,
    lparam: isize,
) -> isize {
    if n_code >= 0 && lparam != 0 {
        let kb = unsafe { *(lparam as *const win32::KBDLLHOOKSTRUCT) };
        if eval_reverse_guard_key_event(
            kb.vk_code as u16,
            kb.flags,
            kb.dw_extra_info,
            &GUARD_PHYS_MODS,
        ) {
            let lease = GUARD_ACTIVE_LEASE.load(Ordering::Acquire);
            if lease != 0 {
                GUARD_REVOKED_LEASE.store(lease, Ordering::SeqCst);
                GUARD_TRIPPED.store(true, Ordering::SeqCst);
                let tid = GUARD_THREAD_ID.load(Ordering::Acquire);
                if tid != 0 {
                    unsafe {
                        let _ = win32::PostThreadMessageW(tid, WM_APP_REVERSE_GUARD_TRIPPED, 0, 0);
                    }
                }
                return 1;
            }
        }
    }
    let hhk = GUARD_HOOK_HANDLE.load(Ordering::Acquire);
    unsafe { win32::CallNextHookEx(hhk, n_code, wparam, lparam) }
}

struct ReverseGuardHookThread {
    stop: Arc<AtomicBool>,
    tid: Arc<AtomicU32>,
    hook_ready: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ReverseGuardHookThread {
    /// Spawn a brand-new, clean short-lived thread for each Secure-Desktop session so
    /// `SetThreadDesktop(Winlogon)` + `SetWindowsHookExW` NEVER hits `ERROR_BUSY (170)`
    /// across repeated UAC / Lock-Screen transitions.
    /// Waits for explicit readiness confirmation before reporting success.
    fn spawn(hook_ready: Arc<AtomicBool>) -> Option<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let tid = Arc::new(AtomicU32::new(0));
        let (ready_tx, ready_rx) = mpsc::sync_channel::<bool>(1);
        let stop_c = Arc::clone(&stop);
        let tid_c = Arc::clone(&tid);
        let ready_flag = Arc::clone(&hook_ready);
        ready_flag.store(false, Ordering::Release);

        let handle = thread::Builder::new()
            .name("sys-rev-guard-hook".into())
            .spawn(move || {
                let my_tid = unsafe { win32::GetCurrentThreadId() };
                tid_c.store(my_tid, Ordering::Release);
                GUARD_THREAD_ID.store(my_tid, Ordering::Release);

                if !win32::sync_thread_to_input_desktop() {
                    GUARD_THREAD_ID.store(0, Ordering::Release);
                    let _ = ready_tx.send(false);
                    return;
                }

                GUARD_PHYS_MODS.store(0, Ordering::Release);
                let hook = unsafe {
                    win32::SetWindowsHookExW(
                        win32::WH_KEYBOARD_LL,
                        reverse_guard_kbd_proc,
                        win32::current_module_handle(),
                        0,
                    )
                };
                if hook == 0 {
                    GUARD_THREAD_ID.store(0, Ordering::Release);
                    let _ = ready_tx.send(false);
                    return;
                }
                GUARD_HOOK_HANDLE.store(hook, Ordering::Release);
                ready_flag.store(true, Ordering::Release);
                let _ = ready_tx.send(true);

                let mut tripped_locally = false;
                while !stop_c.load(Ordering::Acquire) {
                    let mut msg: win32::MSG = unsafe { zeroed() };
                    while win32::peek_message_remove(&mut msg) {
                        if msg.message == win32::WM_QUIT {
                            stop_c.store(true, Ordering::SeqCst);
                            break;
                        }
                        if msg.message == WM_APP_REVERSE_GUARD_TRIPPED {
                            tripped_locally = true;
                            stop_c.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                    if stop_c.load(Ordering::Acquire) || GUARD_TRIPPED.load(Ordering::Acquire) {
                        if GUARD_TRIPPED.load(Ordering::Acquire) {
                            tripped_locally = true;
                        }
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }

                ready_flag.store(false, Ordering::Release);
                unsafe {
                    let _ = win32::UnhookWindowsHookEx(hook);
                }
                GUARD_HOOK_HANDLE.store(0, Ordering::Release);
                GUARD_THREAD_ID.store(0, Ordering::Release);

                if tripped_locally {
                    win32::release_all_common_modifiers_and_buttons_local(true);
                }
            })
            .ok()?;

        let inst = Self {
            stop,
            tid,
            hook_ready,
            handle: Some(handle),
        };
        match ready_rx.recv_timeout(Duration::from_millis(500)) {
            Ok(true) => Some(inst),
            _ => {
                inst.stop_and_join();
                None
            }
        }
    }

    fn is_finished(&self) -> bool {
        self.handle.as_ref().map(|h| h.is_finished()).unwrap_or(true)
    }

    fn stop_and_join(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.hook_ready.store(false, Ordering::Release);
        let tid = self.tid.load(Ordering::Acquire);
        if tid != 0 {
            unsafe {
                let _ = win32::PostThreadMessageW(tid, win32::WM_QUIT, 0, 0);
            }
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct ReverseGuardWorker {
    stop: Arc<AtomicBool>,
    hook_ready: Arc<AtomicBool>,
    handle: thread::JoinHandle<()>,
}

struct ReverseGuardState {
    active_lease: u64,
    worker: Option<ReverseGuardWorker>,
}

struct ReverseDesktopGuard {
    state: Mutex<ReverseGuardState>,
}

static GLOBAL_REVERSE_GUARD: OnceLock<ReverseDesktopGuard> = OnceLock::new();

fn global_reverse_guard() -> &'static ReverseDesktopGuard {
    GLOBAL_REVERSE_GUARD.get_or_init(ReverseDesktopGuard::new)
}

impl ReverseDesktopGuard {
    fn new() -> Self {
        Self {
            state: Mutex::new(ReverseGuardState {
                active_lease: 0,
                worker: None,
            }),
        }
    }

    fn is_revoked(&self) -> bool {
        let active = GUARD_ACTIVE_LEASE.load(Ordering::Acquire);
        active != 0
            && GUARD_TRIPPED.load(Ordering::Acquire)
            && GUARD_REVOKED_LEASE.load(Ordering::Acquire) == active
    }

    fn is_lease_revoked(&self, lease_id: u64) -> bool {
        lease_id != 0
            && GUARD_TRIPPED.load(Ordering::Acquire)
            && GUARD_REVOKED_LEASE.load(Ordering::Acquire) == lease_id
    }

    /// Query health & revocation status of the guard for `lease_id`:
    /// - Returns `SYS_STATUS_REVOKED` if physical reclaim tripped for `lease_id`.
    /// - Returns `SYS_STATUS_FAIL` if `lease_id == 0`, lease mismatch, supervisor died, OR
    ///   currently on Secure Desktop while the physical reclaim hook is NOT ready (Fail-Closed!).
    /// - Returns `SYS_STATUS_OK` when healthy and armed.
    fn query_status(&self, lease_id: u64) -> u8 {
        if lease_id == 0 {
            return SYS_STATUS_FAIL;
        }
        if self.is_lease_revoked(lease_id) {
            return SYS_STATUS_REVOKED;
        }
        let Ok(st) = self.state.lock() else {
            return SYS_STATUS_FAIL;
        };
        if st.active_lease != lease_id {
            return SYS_STATUS_FAIL;
        }
        let Some(ref w) = st.worker else {
            return SYS_STATUS_FAIL;
        };
        if w.handle.is_finished() {
            return SYS_STATUS_FAIL;
        }
        let hook_ready = w.hook_ready.load(Ordering::Acquire);
        drop(st);

        if win32::is_secure_desktop_fail_closed(false) && !hook_ready {
            return SYS_STATUS_FAIL;
        }
        if self.is_lease_revoked(lease_id) {
            return SYS_STATUS_REVOKED;
        }
        SYS_STATUS_OK
    }

    fn enable(&self, lease_id: u64) -> bool {
        if lease_id == 0 {
            return false;
        }
        let mut stale_worker: Option<ReverseGuardWorker> = None;
        let hook_ready_check: Arc<AtomicBool>;
        {
            let Ok(mut st) = self.state.lock() else {
                return false;
            };
            if st
                .worker
                .as_ref()
                .is_some_and(|w| w.handle.is_finished())
            {
                stale_worker = st.worker.take();
            }

            if let Some(ready) = st.worker.as_ref().map(|w| Arc::clone(&w.hook_ready)) {
                if st.active_lease != lease_id {
                    st.active_lease = lease_id;
                    GUARD_ACTIVE_LEASE.store(lease_id, Ordering::SeqCst);
                    GUARD_REVOKED_LEASE.store(0, Ordering::SeqCst);
                    GUARD_TRIPPED.store(false, Ordering::SeqCst);
                    GUARD_PHYS_MODS.store(0, Ordering::Release);
                }
                hook_ready_check = ready;
            } else {
                let stop = Arc::new(AtomicBool::new(false));
                let hook_ready = Arc::new(AtomicBool::new(false));
                let stop_c = Arc::clone(&stop);
                let ready_c = Arc::clone(&hook_ready);

                let Ok(handle) = thread::Builder::new()
                    .name("sys-rev-guard-mon".into())
                    .spawn(move || {
                        // Supervisor thread NEVER calls SetThreadDesktop or installs hooks itself;
                        // it spawns a fresh clean hook thread per Secure-Desktop entry and joins/destroys
                        // it immediately upon leaving Secure Desktop or tripping the circuit breaker.
                        let mut active_hook: Option<ReverseGuardHookThread> = None;
                        let mut last_spawn_try = Instant::now()
                            .checked_sub(Duration::from_secs(1))
                            .unwrap_or_else(Instant::now);

                        while !stop_c.load(Ordering::Acquire) {
                            if let Some(ref h) = active_hook
                                && h.is_finished()
                            {
                                if let Some(done) = active_hook.take() {
                                    done.stop_and_join();
                                }
                            }

                            let on_secure = win32::is_secure_desktop_fail_closed(false);
                            let tripped = GUARD_TRIPPED.load(Ordering::Acquire);

                            if on_secure && !tripped {
                                if active_hook.is_none()
                                    && last_spawn_try.elapsed() >= Duration::from_millis(120)
                                {
                                    last_spawn_try = Instant::now();
                                    active_hook =
                                        ReverseGuardHookThread::spawn(Arc::clone(&ready_c));
                                }
                            } else if let Some(h) = active_hook.take() {
                                h.stop_and_join();
                            }

                            thread::sleep(Duration::from_millis(30));
                        }

                        if let Some(h) = active_hook.take() {
                            h.stop_and_join();
                        }
                        ready_c.store(false, Ordering::Release);
                    })
                else {
                    return false;
                };

                st.active_lease = lease_id;
                GUARD_ACTIVE_LEASE.store(lease_id, Ordering::SeqCst);
                GUARD_REVOKED_LEASE.store(0, Ordering::SeqCst);
                GUARD_TRIPPED.store(false, Ordering::SeqCst);
                GUARD_PHYS_MODS.store(0, Ordering::Release);
                hook_ready_check = Arc::clone(&hook_ready);
                st.worker = Some(ReverseGuardWorker {
                    stop,
                    hook_ready,
                    handle,
                });
            }
        }
        if let Some(old) = stale_worker {
            old.stop.store(true, Ordering::SeqCst);
            let _ = old.handle.join();
        }
        // If already on Secure Desktop at enable time, wait briefly for hook readiness (Fail-Closed).
        if win32::is_secure_desktop_fail_closed(false) {
            let deadline = Instant::now() + Duration::from_millis(450);
            while Instant::now() < deadline {
                if hook_ready_check.load(Ordering::Acquire) {
                    return true;
                }
                thread::sleep(Duration::from_millis(15));
            }
            self.disable(lease_id);
            return false;
        }
        true
    }

    fn disable(&self, lease_id: u64) {
        if lease_id == 0 {
            return;
        }
        let worker = {
            let Ok(mut st) = self.state.lock() else {
                return;
            };
            if st.active_lease != lease_id {
                return;
            }
            st.active_lease = 0;
            GUARD_ACTIVE_LEASE.store(0, Ordering::SeqCst);
            GUARD_REVOKED_LEASE.store(0, Ordering::SeqCst);
            GUARD_TRIPPED.store(false, Ordering::SeqCst);
            GUARD_PHYS_MODS.store(0, Ordering::Release);
            st.worker.take()
        };
        if let Some(w) = worker {
            w.stop.store(true, Ordering::SeqCst);
            w.hook_ready.store(false, Ordering::Release);
            let _ = w.handle.join();
        }
    }

    #[cfg(test)]
    fn trip_for_test(&self, lease_id: u64) {
        if lease_id != 0
            && self
                .state
                .lock()
                .map(|s| s.active_lease == lease_id)
                .unwrap_or(false)
        {
            GUARD_REVOKED_LEASE.store(lease_id, Ordering::SeqCst);
            GUARD_TRIPPED.store(true, Ordering::SeqCst);
        }
    }
}

// ======================= Session-1 SYSTEM Desktop Helper (Lockscreen / UAC / Admin) =======================

fn compute_sys_desktop_mac(secret: &str, nonce: &[u8; 16], role: u8) -> [u8; 32] {
    let mut msg = Vec::with_capacity(17 + 16 + 1);
    msg.extend_from_slice(b"RKVM-SYS-DESK-v1:");
    msg.extend_from_slice(nonce);
    msg.push(role);
    auth::hmac_sha256(secret.as_bytes(), &msg)
}

fn handshake_sys_desktop_client(stream: &mut TcpStream, secret: &str, role: u8) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(2500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
    let mut nonce = [0u8; 16];
    stream.read_exact(&mut nonce)?;
    let mac = compute_sys_desktop_mac(secret, &nonce, role);
    let mut resp = [0u8; 33];
    resp[0] = role;
    resp[1..33].copy_from_slice(&mac);
    stream.write_all(&resp)?;
    stream.flush()?;
    let mut ack = [0u8; 1];
    stream.read_exact(&mut ack)?;
    if ack[0] != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "system-desktop auth rejected",
        ));
    }
    Ok(())
}

fn handle_sys_desktop_conn(stream: TcpStream, secret_override: Option<String>) {
    handle_sys_desktop_conn_with_ctx(
        stream,
        secret_override,
        global_sys_desktop_limiter(),
        sys_monitor_hub(),
    );
}

fn handle_sys_desktop_conn_with_ctx(
    mut stream: TcpStream,
    secret_override: Option<String>,
    limiter: Arc<LoopbackAuthRateLimiter>,
    monitor_hub: &SysMonitorHub,
) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1200)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1200)));

    if limiter.check_blocked().is_some() {
        // Locked out due to repeated local auth failures — reject immediately without revealing oracle.
        return;
    }

    let mut nonce = [0u8; 16];
    if !win32::fill_csprng_bytes(&mut nonce) {
        return;
    }
    if stream.write_all(&nonce).is_err() || stream.flush().is_err() {
        return;
    }

    let mut req = [0u8; 33];
    if stream.read_exact(&mut req).is_err() {
        return;
    }
    let role = req[0];
    let secret = secret_override.unwrap_or_else(|| AppSettings::load().secret);
    let secret_valid = LoopbackAuthRateLimiter::secret_allowed(&secret);
    let expected = compute_sys_desktop_mac(&secret, &nonce, role);
    if !secret_valid || !auth::constant_time_eq(&req[1..33], &expected) {
        let (_locked, delay) = limiter.record_failure();
        if !delay.is_zero() {
            thread::sleep(delay);
        }
        let _ = stream.write_all(&[0u8]);
        let _ = stream.flush();
        return;
    }
    limiter.record_success();
    if stream.write_all(&[1u8]).is_err() || stream.flush().is_err() {
        return;
    }

    match role {
        SYS_ROLE_INPUT => run_sys_desktop_input_loop(stream),
        SYS_ROLE_CAPTURE => run_sys_desktop_capture_loop_with_hub(stream, monitor_hub),
        _ => {}
    }
}

/// Per-connection RAII tracker of every key scancode and mouse button pressed via this SYSTEM IPC
/// connection; guarantees full idempotent release on EOF, timeout, error, or guard revocation.
struct ConnPressedTracker {
    keys: HashSet<(u16, u16, bool)>,
    buttons: HashSet<u8>,
}

impl ConnPressedTracker {
    fn new() -> Self {
        Self {
            keys: HashSet::new(),
            buttons: HashSet::new(),
        }
    }

    fn record_key(&mut self, vk: u16, scan: u16, ext: bool, down: bool) {
        if down {
            self.keys.insert((vk, scan, ext));
        } else {
            self.keys.remove(&(vk, scan, ext));
        }
    }

    fn record_button(&mut self, code: u8, down: bool) {
        if down {
            self.buttons.insert(code);
        } else {
            self.buttons.remove(&code);
        }
    }

    fn release_all(&mut self) {
        if self.keys.is_empty() && self.buttons.is_empty() {
            return;
        }
        let _ = win32::sync_thread_to_input_desktop();
        for (vk, scan, ext) in self.keys.drain() {
            let _ = win32::send_key_local(vk, scan, false, ext);
        }
        for code in self.buttons.drain() {
            if let Some(btn) = decode_sys_mouse_btn(code) {
                let _ = win32::send_mouse_button_local(btn, false);
            }
        }
    }
}

impl Drop for ConnPressedTracker {
    fn drop(&mut self) {
        self.release_all();
    }
}

fn run_sys_desktop_input_loop(mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut tracker = ConnPressedTracker::new();
    let mut hdr = [0u8; 5];
    while stream.read_exact(&mut hdr).is_ok() {
        let kind = hdr[0];
        let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if len > 65536 {
            break;
        }
        let mut payload = vec![0u8; len];
        if len > 0 && stream.read_exact(&mut payload).is_err() {
            break;
        }
        let status = dispatch_sys_desktop_cmd(kind, &payload, &mut tracker);
        if status == SYS_STATUS_REVOKED {
            tracker.release_all();
        }
        if stream.write_all(&[status]).is_err() || stream.flush().is_err() {
            break;
        }
    }
}

fn decode_sys_mouse_btn(code: u8) -> Option<MouseButton> {
    match code {
        0 => Some(MouseButton::Left),
        1 => Some(MouseButton::Right),
        2 => Some(MouseButton::Middle),
        3 => Some(MouseButton::X1),
        4 => Some(MouseButton::X2),
        _ => None,
    }
}

fn is_injection_cmd(kind: u8) -> bool {
    matches!(
        kind,
        SYS_CMD_MOUSE_REL
            | SYS_CMD_MOUSE_ABS
            | SYS_CMD_MOUSE_BTN
            | SYS_CMD_MOUSE_WHEEL
            | SYS_CMD_KEY
            | SYS_CMD_TEXT
            | SYS_CMD_COMBO
            | SYS_CMD_SAS
    )
}

fn dispatch_sys_desktop_cmd(kind: u8, payload: &[u8], tracker: &mut ConnPressedTracker) -> u8 {
    let guard = global_reverse_guard();
    if kind == SYS_CMD_PING {
        return SYS_STATUS_OK;
    }
    if kind == SYS_CMD_QUERY_DESKTOP {
        return match win32::query_current_input_desktop_name() {
            Some(name) if name.eq_ignore_ascii_case("Default") => SYS_DESKTOP_DEFAULT,
            Some(_) => SYS_DESKTOP_SECURE,
            None => SYS_DESKTOP_UNKNOWN,
        };
    }
    if kind == SYS_CMD_SET_REVERSE_GUARD {
        if payload.len() < 9 {
            return SYS_STATUS_FAIL;
        }
        let mode = payload[0];
        let lease_id = u64::from_le_bytes([
            payload[1], payload[2], payload[3], payload[4], payload[5], payload[6], payload[7],
            payload[8],
        ]);
        return match mode {
            0 => {
                if lease_id == 0 {
                    return SYS_STATUS_FAIL;
                }
                guard.disable(lease_id);
                SYS_STATUS_OK
            }
            1 => {
                if guard.enable(lease_id) {
                    SYS_STATUS_OK
                } else {
                    SYS_STATUS_FAIL
                }
            }
            2 => guard.query_status(lease_id),
            _ => SYS_STATUS_FAIL,
        };
    }

    // Zero-latency in-process circuit breaker: once physical reclaim trips on Secure Desktop,
    // immediately block every subsequent injection command and signal SYS_STATUS_REVOKED (2)!
    if is_injection_cmd(kind) && guard.is_revoked() {
        return SYS_STATUS_REVOKED;
    }

    // Fail-Closed desktop sync: refuse injection if the thread could not attach to active desktop.
    if is_injection_cmd(kind) && !win32::sync_thread_to_input_desktop() {
        return SYS_STATUS_FAIL;
    }
    let ok = match kind {
        SYS_CMD_MOUSE_REL if payload.len() >= 8 => {
            let dx = i32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let dy = i32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
            win32::send_mouse_rel_local(dx, dy)
        }
        SYS_CMD_MOUSE_ABS if payload.len() >= 20 => {
            let nx = u16::from_le_bytes([payload[0], payload[1]]);
            let ny = u16::from_le_bytes([payload[2], payload[3]]);
            let rect = VirtualScreen {
                left: i32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]),
                top: i32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]),
                width: i32::from_le_bytes([payload[12], payload[13], payload[14], payload[15]]),
                height: i32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]),
            };
            win32::send_mouse_abs_on_rect(nx, ny, rect, true)
        }
        SYS_CMD_MOUSE_BTN if payload.len() >= 2 => {
            let code = payload[0];
            let Some(btn) = decode_sys_mouse_btn(code) else {
                return SYS_STATUS_FAIL;
            };
            let down = payload[1] != 0;
            let sent = win32::send_mouse_button_local(btn, down);
            if sent || !down {
                tracker.record_button(code, down);
            }
            sent
        }
        SYS_CMD_MOUSE_WHEEL if payload.len() >= 3 => {
            let delta = i16::from_le_bytes([payload[0], payload[1]]);
            let horiz = payload[2] != 0;
            win32::send_mouse_wheel_local(delta, horiz)
        }
        SYS_CMD_KEY if payload.len() >= 6 => {
            let vk = u16::from_le_bytes([payload[0], payload[1]]);
            let scan = u16::from_le_bytes([payload[2], payload[3]]);
            let down = payload[4] != 0;
            let ext = payload[5] != 0;
            let sent = win32::send_key_local(vk, scan, down, ext);
            if sent || !down {
                tracker.record_key(vk, scan, ext, down);
            }
            sent
        }
        SYS_CMD_TEXT => {
            if let Ok(s) = std::str::from_utf8(payload) {
                win32::wake_display_now();
                win32::sync_thread_to_input_desktop() && win32::send_unicode_text(s, true)
            } else {
                false
            }
        }
        SYS_CMD_COMBO if payload.len() >= 2 => {
            let count = (payload.len() / 2).min(8);
            let mut keys = Vec::with_capacity(count);
            for i in 0..count {
                keys.push(u16::from_le_bytes([payload[i * 2], payload[i * 2 + 1]]));
            }
            let mut ok = true;
            for &vk in &keys {
                ok &= win32::send_key_local(vk, 0, true, false);
            }
            thread::sleep(Duration::from_millis(25));
            for &vk in keys.iter().rev() {
                ok &= win32::send_key_local(vk, 0, false, false);
            }
            ok
        }
        SYS_CMD_SAS => {
            win32::wake_display_now();
            if !win32::sync_thread_to_input_desktop() {
                false
            } else if win32::trigger_secure_attention_sequence() {
                true
            } else {
                let ok = win32::send_key_local(0x20, 0, true, false);
                let _ = win32::send_key_local(0x20, 0, false, false);
                ok
            }
        }
        SYS_CMD_WAKE => {
            win32::wake_display_now();
            true
        }
        _ => false,
    };
    if ok { SYS_STATUS_OK } else { SYS_STATUS_FAIL }
}

// ======================= SysMonitorHub (Shared Secure-Desktop H.264 Capture) =======================

struct SysCapSub {
    id: u64,
    quality: u8,
    tx: mpsc::SyncSender<Arc<EncodedVideoPacket>>,
    awaiting_idr: Arc<AtomicBool>,
}

struct SysMonitorSlot {
    mon_idx: u32,
    stop: AtomicBool,
    force_kf: AtomicBool,
    quality_dirty: AtomicBool,
    subscribers: Mutex<Vec<SysCapSub>>,
}

impl SysMonitorSlot {
    fn new(mon_idx: u32) -> Self {
        Self {
            mon_idx,
            stop: AtomicBool::new(false),
            force_kf: AtomicBool::new(true),
            quality_dirty: AtomicBool::new(true),
            subscribers: Mutex::new(Vec::new()),
        }
    }

    fn effective_quality(&self) -> Option<u8> {
        let subs = self.subscribers.lock().ok()?;
        if subs.is_empty() {
            return None;
        }
        if subs.len() == 1 {
            return Some(subs[0].quality);
        }
        // Conservative rank across concurrent secure-desktop capture streams
        let rank = |q: u8| match q {
            crate::protocol::SCREEN_QUALITY_WAN_720P => 0u8,
            crate::protocol::SCREEN_QUALITY_WAN_1080P => 1,
            crate::protocol::SCREEN_QUALITY_WAN_1440P => 2,
            crate::protocol::SCREEN_QUALITY_1K => 3,
            crate::protocol::SCREEN_QUALITY_2K => 4,
            _ => 5,
        };
        subs.iter()
            .map(|s| s.quality)
            .min_by_key(|&q| rank(q))
    }

    fn reset_all_awaiting_idr(&self) {
        if let Ok(subs) = self.subscribers.lock() {
            for s in subs.iter() {
                s.awaiting_idr.store(true, Ordering::Release);
            }
        }
        self.force_kf.store(true, Ordering::Release);
    }

    fn dispatch(&self, pkt: EncodedVideoPacket) {
        let shared = Arc::new(pkt);
        let Ok(subs) = self.subscribers.lock() else {
            return;
        };
        let mut need_kf = false;
        for s in subs.iter() {
            if !shared.keyframe && s.awaiting_idr.load(Ordering::Acquire) {
                continue;
            }
            if shared.keyframe {
                s.awaiting_idr.store(false, Ordering::Release);
            }
            if matches!(
                s.tx.try_send(Arc::clone(&shared)),
                Err(mpsc::TrySendError::Full(_))
            ) {
                s.awaiting_idr.store(true, Ordering::Release);
                need_kf = true;
            }
        }
        drop(subs);
        if need_kf {
            self.force_kf.store(true, Ordering::Release);
        }
    }
}

type SysMonitorWorkerStarter = Arc<
    dyn Fn(
            Arc<SysMonitorSlot>,
            Option<Arc<SysExitSignal>>,
            Arc<SysExitSignal>,
        ) -> Result<(), String>
        + Send
        + Sync,
>;

fn default_sys_monitor_worker_starter() -> SysMonitorWorkerStarter {
    Arc::new(
        |slot: Arc<SysMonitorSlot>,
         prev: Option<Arc<SysExitSignal>>,
         my_exit: Arc<SysExitSignal>| {
            let mon_idx = slot.mon_idx;
            thread::Builder::new()
                .name(format!("sys-cap-mon{mon_idx}"))
                .spawn(move || {
                    let _guard = SysExitSignalGuard(my_exit);
                    if let Some(p) = prev {
                        p.wait();
                    }
                    if !slot.stop.load(Ordering::Acquire) {
                        run_sys_monitor_worker(slot);
                    }
                })
                .map(|_| ())
                .map_err(|e| format!("failed to spawn sys-cap-mon{mon_idx}: {e}"))
        },
    )
}

fn run_sys_monitor_worker(slot: Arc<SysMonitorSlot>) {
    let mon_idx = slot.mon_idx;
    let mut active_hw: Option<HwH264Streamer> = None;
    let mut active_q: Option<u8> = None;
    let mut invalid_output_strikes: u32 = 0;
    let mut last_try = Instant::now()
        .checked_sub(Duration::from_secs(2))
        .unwrap_or_else(Instant::now);

    while !slot.stop.load(Ordering::Acquire) {
        if active_q.is_none() || slot.quality_dirty.swap(false, Ordering::AcqRel) {
            let Some(desired_q) = slot.effective_quality() else {
                break;
            };
            if active_q != Some(desired_q) {
                drop(active_hw.take());
                active_q = Some(desired_q);
                invalid_output_strikes = 0;
                slot.reset_all_awaiting_idr();
                last_try = Instant::now()
                    .checked_sub(Duration::from_secs(2))
                    .unwrap_or_else(Instant::now);
            }
        }

        let Some(q) = active_q else {
            break;
        };

        if active_hw.is_none() {
            let backoff = if invalid_output_strikes >= 3 {
                Duration::from_secs(2)
            } else {
                Duration::from_millis(350)
            };
            if last_try.elapsed() >= backoff {
                last_try = Instant::now();
                if !win32::sync_thread_to_input_desktop() {
                    thread::sleep(Duration::from_millis(80));
                    continue;
                }
                let outputs = enumerate_dxgi_outputs();
                if !outputs.is_empty() && !outputs.iter().any(|o| o.index == mon_idx) {
                    invalid_output_strikes = invalid_output_strikes.saturating_add(1);
                    thread::sleep(Duration::from_millis(120));
                    continue;
                }
                if invalid_output_strikes < 3 {
                    win32::wake_display_now();
                }
                let slot_cb = Arc::clone(&slot);
                let on_pkt = Arc::new(move |pkt: EncodedVideoPacket, _enc_us: u64| {
                    slot_cb.dispatch(pkt);
                });
                active_hw = HwH264Streamer::new_for_output(mon_idx, 30, q, on_pkt);
                if active_hw.is_some() {
                    invalid_output_strikes = 0;
                    slot.reset_all_awaiting_idr();
                } else {
                    invalid_output_strikes = invalid_output_strikes.saturating_add(1);
                }
            } else {
                thread::sleep(Duration::from_millis(30));
                continue;
            }
        }

        if let Some(ref mut hw) = active_hw {
            if !win32::sync_thread_to_input_desktop() {
                drop(active_hw.take());
                slot.reset_all_awaiting_idr();
                thread::sleep(Duration::from_millis(80));
                continue;
            }
            let req_kf = slot.force_kf.swap(false, Ordering::AcqRel);
            match hw.capture_and_submit(if req_kf { 30 } else { 16 }, req_kf) {
                HwCaptureStep::AccessLost => {
                    drop(active_hw.take());
                    slot.reset_all_awaiting_idr();
                    thread::sleep(Duration::from_millis(80));
                }
                HwCaptureStep::Timeout | HwCaptureStep::NoPixelChange => {
                    if req_kf {
                        slot.force_kf.store(true, Ordering::Release);
                    }
                    thread::sleep(Duration::from_millis(12));
                }
                _ => {
                    thread::sleep(Duration::from_millis(24));
                }
            }
        }
    }

    drop(active_hw);
}

struct SysMonitorEntry {
    slot: Arc<SysMonitorSlot>,
    exit_signal: Arc<SysExitSignal>,
}

struct SysMonitorHubState {
    next_id: u64,
    monitors: HashMap<u32, SysMonitorEntry>,
    sub_to_mon: HashMap<u64, u32>,
    exiting: HashMap<u32, Arc<SysExitSignal>>,
}

struct SysMonitorHubInner {
    state: Mutex<SysMonitorHubState>,
    starter: SysMonitorWorkerStarter,
}

/// Process-wide Secure-Desktop capture hub inside `--system-desktop` (`SYS_ROLE_CAPTURE`).
/// Prevents duplicate `IDXGIOutput::DuplicateOutput` when multiple consumers connect concurrently
/// and supports live monitor/quality switching per connection.
pub struct SysMonitorHub {
    inner: Arc<SysMonitorHubInner>,
}

static GLOBAL_SYS_MONITOR_HUB: OnceLock<SysMonitorHub> = OnceLock::new();

fn sys_monitor_hub() -> &'static SysMonitorHub {
    GLOBAL_SYS_MONITOR_HUB.get_or_init(SysMonitorHub::new)
}

impl SysMonitorHub {
    fn new() -> Self {
        Self::with_starter(default_sys_monitor_worker_starter())
    }

    fn with_starter(starter: SysMonitorWorkerStarter) -> Self {
        Self {
            inner: Arc::new(SysMonitorHubInner {
                state: Mutex::new(SysMonitorHubState {
                    next_id: 1,
                    monitors: HashMap::new(),
                    sub_to_mon: HashMap::new(),
                    exiting: HashMap::new(),
                }),
                starter,
            }),
        }
    }

    fn subscribe(&self, mon_idx: u32, quality: u8) -> Result<SysCapSubscription, String> {
        let (sub_id, rx) = sys_hub_attach(&self.inner, None, mon_idx, quality)?;
        Ok(SysCapSubscription {
            inner: Arc::clone(&self.inner),
            sub_id,
            mon_idx,
            rx,
        })
    }

    fn switch_subscription(
        &self,
        sub: &mut SysCapSubscription,
        new_mon: u32,
        new_quality: u8,
    ) -> Result<(), String> {
        if new_mon > MAX_SYS_MONITOR_INDEX {
            return Err(format!("monitor index {new_mon} out of range"));
        }
        if sub.mon_idx == new_mon {
            if let Ok(state) = self.inner.state.lock()
                && let Some(entry) = state.monitors.get(&new_mon)
            {
                let mut changed = false;
                if let Ok(mut subs) = entry.slot.subscribers.lock()
                    && let Some(item) = subs.iter_mut().find(|s| s.id == sub.sub_id)
                {
                    if item.quality != new_quality {
                        item.quality = new_quality;
                        changed = true;
                    }
                }
                if changed {
                    entry.slot.quality_dirty.store(true, Ordering::Release);
                    entry.slot.force_kf.store(true, Ordering::Release);
                }
            }
            return Ok(());
        }
        let old_id = sub.sub_id;
        sys_hub_detach(&self.inner, old_id);
        match sys_hub_attach(&self.inner, Some(old_id), new_mon, new_quality) {
            Ok((_, rx)) => {
                sub.mon_idx = new_mon;
                sub.rx = rx;
                Ok(())
            }
            Err(e) => {
                sub.sub_id = 0;
                Err(e)
            }
        }
    }

    #[cfg(test)]
    fn active_monitor_count(&self) -> usize {
        self.inner
            .state
            .lock()
            .map(|s| s.monitors.len())
            .unwrap_or(0)
    }

    #[cfg(test)]
    fn drain_stopped(&self) {
        let sigs: Vec<Arc<SysExitSignal>> = {
            let Ok(mut s) = self.inner.state.lock() else {
                return;
            };
            s.exiting.retain(|_, sig| !sig.is_done());
            s.exiting.values().cloned().collect()
        };
        for sig in sigs {
            sig.wait();
        }
        if let Ok(mut s) = self.inner.state.lock() {
            s.exiting.retain(|_, sig| !sig.is_done());
        }
    }
}

struct SysCapSubscription {
    inner: Arc<SysMonitorHubInner>,
    sub_id: u64,
    mon_idx: u32,
    rx: mpsc::Receiver<Arc<EncodedVideoPacket>>,
}

impl SysCapSubscription {
    fn request_keyframe(&self) {
        if self.sub_id == 0 {
            return;
        }
        if let Ok(state) = self.inner.state.lock()
            && let Some(entry) = state.monitors.get(&self.mon_idx)
        {
            entry.slot.force_kf.store(true, Ordering::Release);
        }
    }
}

impl Drop for SysCapSubscription {
    fn drop(&mut self) {
        if self.sub_id != 0 {
            sys_hub_detach(&self.inner, self.sub_id);
        }
    }
}

fn sys_hub_attach(
    inner: &Arc<SysMonitorHubInner>,
    reuse_id: Option<u64>,
    mon_idx: u32,
    quality: u8,
) -> Result<(u64, mpsc::Receiver<Arc<EncodedVideoPacket>>), String> {
    if mon_idx > MAX_SYS_MONITOR_INDEX {
        return Err(format!("monitor index {mon_idx} exceeds limit"));
    }
    let (tx, rx) = mpsc::sync_channel::<Arc<EncodedVideoPacket>>(6);
    let mut state = inner.state.lock().expect("sys_monitor_hub lock poisoned");
    state.exiting.retain(|_, sig| !sig.is_done());

    if !state.monitors.contains_key(&mon_idx) && state.monitors.len() >= MAX_SYS_MONITOR_SLOTS {
        return Err("max active system monitor slots reached".into());
    }

    let sub_id = reuse_id.unwrap_or_else(|| {
        let id = state.next_id;
        state.next_id = state.next_id.saturating_add(1).max(1);
        id
    });

    let (slot, spawn_ctx) = if let Some(entry) = state.monitors.get(&mon_idx) {
        (Arc::clone(&entry.slot), None)
    } else {
        let slot = Arc::new(SysMonitorSlot::new(mon_idx));
        // Clone (never remove) existing exit barrier so failed spawn retains previous waiter intact.
        let prev = state.exiting.get(&mon_idx).cloned();
        let my_exit = SysExitSignal::new();
        (slot, Some((prev, my_exit)))
    };

    if let Ok(mut subs) = slot.subscribers.lock() {
        subs.push(SysCapSub {
            id: sub_id,
            quality,
            tx,
            awaiting_idr: Arc::new(AtomicBool::new(true)),
        });
    }
    slot.quality_dirty.store(true, Ordering::Release);
    slot.force_kf.store(true, Ordering::Release);

    if let Some((prev, my_exit)) = spawn_ctx {
        if let Err(e) = (inner.starter)(Arc::clone(&slot), prev, Arc::clone(&my_exit)) {
            if let Ok(mut subs) = slot.subscribers.lock() {
                subs.retain(|s| s.id != sub_id);
            }
            slot.stop.store(true, Ordering::Release);
            return Err(e);
        }
        state.monitors.insert(
            mon_idx,
            SysMonitorEntry {
                slot: Arc::clone(&slot),
                exit_signal: my_exit,
            },
        );
    }
    state.sub_to_mon.insert(sub_id, mon_idx);

    Ok((sub_id, rx))
}

fn sys_hub_detach(inner: &Arc<SysMonitorHubInner>, sub_id: u64) {
    if sub_id == 0 {
        return;
    }
    let Ok(mut state) = inner.state.lock() else {
        return;
    };
    let Some(mon_idx) = state.sub_to_mon.remove(&sub_id) else {
        return;
    };
    let remove_mon = if let Some(entry) = state.monitors.get(&mon_idx) {
        let empty = if let Ok(mut subs) = entry.slot.subscribers.lock() {
            subs.retain(|s| s.id != sub_id);
            subs.is_empty()
        } else {
            false
        };
        if empty {
            entry.slot.stop.store(true, Ordering::Release);
            true
        } else {
            entry.slot.quality_dirty.store(true, Ordering::Release);
            entry.slot.force_kf.store(true, Ordering::Release);
            false
        }
    } else {
        false
    };

    if remove_mon && let Some(entry) = state.monitors.remove(&mon_idx) {
        state.exiting.insert(mon_idx, entry.exit_signal);
    }
    state.exiting.retain(|_, sig| !sig.is_done());
}

fn run_sys_desktop_capture_loop_with_hub(mut stream: TcpStream, hub: &SysMonitorHub) {
    let mut init = [0u8; 5];
    if stream.read_exact(&mut init).is_err() {
        return;
    }
    let mon_idx = u32::from_le_bytes([init[0], init[1], init[2], init[3]]);
    let quality = init[4];

    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
    let _ = stream.set_nonblocking(true);

    let Ok(mut sub) = hub.subscribe(mon_idx, quality) else {
        return;
    };

    loop {
        // Non-blocking poll for peer disconnect or dynamic monitor/keyframe control commands
        let mut cmd = [0u8; 1];
        match stream.read(&mut cmd) {
            Ok(0) => break,
            Ok(1) => match cmd[0] {
                SYS_CAP_CTL_SWITCH => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut args = [0u8; 5];
                    let ok = stream.read_exact(&mut args).is_ok();
                    let _ = stream.set_nonblocking(true);
                    if !ok {
                        break;
                    }
                    let new_mon = u32::from_le_bytes([args[0], args[1], args[2], args[3]]);
                    let new_q = args[4];
                    if hub.switch_subscription(&mut sub, new_mon, new_q).is_err() {
                        break;
                    }
                }
                SYS_CAP_CTL_KEYFRAME => {
                    sub.request_keyframe();
                }
                _ => {}
            },
            Ok(_) => {}
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }

        match sub.rx.recv_timeout(Duration::from_millis(20)) {
            Ok(pkt) => {
                let mut hdr = [0u8; 9];
                hdr[0..2].copy_from_slice(&pkt.width.to_le_bytes());
                hdr[2..4].copy_from_slice(&pkt.height.to_le_bytes());
                hdr[4] = u8::from(pkt.keyframe);
                hdr[5..9].copy_from_slice(&(pkt.data.len() as u32).to_le_bytes());
                let _ = stream.set_nonblocking(false);
                let ok = stream.write_all(&hdr).is_ok()
                    && stream.write_all(&pkt.data).is_ok()
                    && stream.flush().is_ok();
                let _ = stream.set_nonblocking(true);
                if !ok {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

/// Runs inside Session 1 as `NT AUTHORITY\SYSTEM` on Desktop Host PCs:
/// provides authenticated loopback-only SYSTEM input injection (Lockscreen PIN/Password, UAC,
/// Ctrl+Alt+Del `SendSAS`, Admin windows), Secure-Desktop physical reverse-reclaim guard,
/// and shared `SysMonitorHub` Secure-Desktop H.264 video capture fallback.
pub fn run_system_desktop_agent() -> Result<(), String> {
    win32::enable_per_monitor_dpi();
    let _ = win32::sync_thread_to_input_desktop();
    win32::recover_system_cursors_if_dirty();

    let settings = AppSettings::load();
    let port = try_system_desktop_port(settings.port).ok_or_else(|| {
        format!(
            "base port {} exceeds max 65531 for loopback helper derivation",
            settings.port
        )
    })?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .map_err(|e| format!("system-desktop bind 127.0.0.1:{port} failed: {e}"))?;
    append_service_log(&format!(
        "[RustKVMService] SYSTEM Desktop input/lockscreen helper listening on 127.0.0.1:{port}."
    ));

    let active_conns = Arc::new(AtomicUsize::new(0));
    let limiter = global_sys_desktop_limiter();
    for incoming in listener.incoming() {
        let Ok(stream) = incoming else {
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        if limiter.check_blocked().is_some() {
            drop(stream);
            continue;
        }
        let Some(slot) = LoopbackConnSlot::try_acquire(&active_conns, MAX_LOOPBACK_CONNS, None)
        else {
            drop(stream);
            continue;
        };
        let _ = thread::Builder::new()
            .name("sys-desk-conn".into())
            .spawn(move || {
                let _slot_guard = slot;
                handle_sys_desktop_conn(stream, None);
            });
    }
    Ok(())
}

/// Persistent auto-reconnecting loopback client used by Desktop `mobile.rs` & `server.rs`
/// to delegate input injection, Secure-Desktop detection, and reverse-guard management
/// to the Session-1 `NT AUTHORITY\SYSTEM` helper whenever `RustKVMService` is installed.
pub struct SystemDesktopClient {
    port: u16,
    secret: String,
    conn: Mutex<Option<TcpStream>>,
    last_try: Mutex<Option<Instant>>,
    revoked: AtomicBool,
}

impl SystemDesktopClient {
    pub fn new(port: u16, secret: String) -> Self {
        Self {
            port,
            secret,
            conn: Mutex::new(None),
            last_try: Mutex::new(None),
            revoked: AtomicBool::new(false),
        }
    }

    fn is_idempotent_cmd(kind: u8, payload: &[u8]) -> bool {
        matches!(kind, SYS_CMD_PING | SYS_CMD_QUERY_DESKTOP | SYS_CMD_WAKE)
            || (kind == SYS_CMD_SET_REVERSE_GUARD
                && matches!(payload.first().copied(), Some(0) | Some(2)))
    }

    fn send_cmd_raw(&self, kind: u8, payload: &[u8]) -> Option<u8> {
        let idempotent = Self::is_idempotent_cmd(kind, payload);
        let Ok(mut guard) = self.conn.lock() else {
            return None;
        };
        for attempt in 0..2 {
            let reused = guard.is_some();
            if guard.is_none() {
                if attempt == 0
                    && let Ok(mut lt) = self.last_try.lock()
                {
                    if lt
                        .map(|t| t.elapsed() < Duration::from_millis(1500))
                        .unwrap_or(false)
                    {
                        return None;
                    }
                    *lt = Some(Instant::now());
                }
                let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
                let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(120))
                else {
                    return None;
                };
                match handshake_sys_desktop_client(&mut s, &self.secret, SYS_ROLE_INPUT) {
                    Ok(()) => {}
                    Err(_) => {
                        // Never blindly retry failed auth attempts (would double-count rate limiter)
                        return None;
                    }
                }
                let _ = s.set_read_timeout(Some(Duration::from_millis(800)));
                let _ = s.set_write_timeout(Some(Duration::from_millis(800)));
                *guard = Some(s);
            }
            if let Some(ref mut s) = *guard {
                let mut hdr = [0u8; 5];
                hdr[0] = kind;
                hdr[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
                // Only retry on write-before-send failure of a reused idle socket, or on idempotent queries.
                if s.write_all(&hdr).is_err() {
                    *guard = None;
                    if reused || idempotent {
                        continue;
                    }
                    return None;
                }
                if !payload.is_empty() && s.write_all(payload).is_err() {
                    *guard = None;
                    if idempotent {
                        continue;
                    }
                    return None;
                }
                if s.flush().is_err() {
                    *guard = None;
                    if idempotent {
                        continue;
                    }
                    return None;
                }
                let mut ack = [0u8; 1];
                if s.read_exact(&mut ack).is_ok() {
                    return Some(ack[0]);
                }
                // Request was already transmitted: NEVER replay non-idempotent input commands!
                *guard = None;
                if !idempotent {
                    return None;
                }
            }
        }
        None
    }

    fn send_cmd_status(&self, kind: u8, payload: &[u8]) -> SysCmdResult {
        match self.send_cmd_raw(kind, payload) {
            Some(SYS_STATUS_OK) => SysCmdResult::Ok,
            Some(SYS_STATUS_REVOKED) => {
                self.revoked.store(true, Ordering::Release);
                SysCmdResult::Revoked
            }
            _ => SysCmdResult::Failed,
        }
    }

    fn send_cmd(&self, kind: u8, payload: &[u8]) -> bool {
        self.send_cmd_status(kind, payload) == SysCmdResult::Ok
    }

    /// Returns `true` (and clears the latched flag) if any recent injection command was blocked
    /// by the Secure-Desktop physical reclaim guard (`SYS_STATUS_REVOKED`).
    #[allow(dead_code)]
    pub fn take_revoked(&self) -> bool {
        self.revoked.swap(false, Ordering::AcqRel)
    }

    /// Query the active input desktop from `--system-desktop` (`SYS_CMD_QUERY_DESKTOP = 11`).
    /// Returns `DesktopKind::Unknown` if the service is unreachable (Fail-Closed).
    #[allow(dead_code)]
    pub fn query_desktop(&self) -> DesktopKind {
        match self.send_cmd_raw(SYS_CMD_QUERY_DESKTOP, &[]) {
            Some(v) => DesktopKind::from_u8(v),
            None => DesktopKind::Unknown,
        }
    }

    /// Fail-Closed Secure-Desktop check: queries `--system-desktop` first, and falls back to
    /// local `win32::is_secure_desktop_fail_closed(true)` when the service is not installed.
    #[allow(dead_code)]
    pub fn is_secure_desktop_fail_closed(&self) -> bool {
        match self.query_desktop() {
            DesktopKind::Default => false,
            DesktopKind::SecureDesktop => true,
            DesktopKind::Unknown => win32::is_secure_desktop_fail_closed(true),
        }
    }

    /// Enable or disable the Secure-Desktop physical reclaim guard (`SYS_CMD_SET_REVERSE_GUARD = 12`).
    #[allow(dead_code)]
    pub fn set_reverse_guard(&self, enable: bool, lease_id: u64) -> SysCmdResult {
        let mut b = [0u8; 9];
        b[0] = u8::from(enable);
        b[1..9].copy_from_slice(&lease_id.to_le_bytes());
        if !enable {
            self.revoked.store(false, Ordering::Release);
        }
        self.send_cmd_status(SYS_CMD_SET_REVERSE_GUARD, &b)
    }

    /// Poll whether the Secure-Desktop physical reclaim guard has tripped for `lease_id`.
    #[allow(dead_code)]
    pub fn query_reverse_guard_status(&self, lease_id: u64) -> SysCmdResult {
        let mut b = [0u8; 9];
        b[0] = 2; // query mode
        b[1..9].copy_from_slice(&lease_id.to_le_bytes());
        self.send_cmd_status(SYS_CMD_SET_REVERSE_GUARD, &b)
    }

    pub fn mouse_rel(&self, dx: i32, dy: i32) -> bool {
        let mut b = [0u8; 8];
        b[0..4].copy_from_slice(&dx.to_le_bytes());
        b[4..8].copy_from_slice(&dy.to_le_bytes());
        self.send_cmd(SYS_CMD_MOUSE_REL, &b)
    }

    pub fn mouse_abs(&self, nx: u16, ny: u16, rect: VirtualScreen) -> bool {
        let mut b = [0u8; 20];
        b[0..2].copy_from_slice(&nx.to_le_bytes());
        b[2..4].copy_from_slice(&ny.to_le_bytes());
        b[4..8].copy_from_slice(&rect.left.to_le_bytes());
        b[8..12].copy_from_slice(&rect.top.to_le_bytes());
        b[12..16].copy_from_slice(&rect.width.to_le_bytes());
        b[16..20].copy_from_slice(&rect.height.to_le_bytes());
        self.send_cmd(SYS_CMD_MOUSE_ABS, &b)
    }

    pub fn mouse_btn(&self, btn: u8, down: bool) -> bool {
        self.send_cmd(SYS_CMD_MOUSE_BTN, &[btn, u8::from(down)])
    }

    pub fn mouse_wheel(&self, delta: i16, horiz: bool) -> bool {
        let mut b = [0u8; 3];
        b[0..2].copy_from_slice(&delta.to_le_bytes());
        b[2] = u8::from(horiz);
        self.send_cmd(SYS_CMD_MOUSE_WHEEL, &b)
    }

    pub fn key(&self, vk: u16, scan: u16, down: bool, ext: bool) -> bool {
        let mut b = [0u8; 6];
        b[0..2].copy_from_slice(&vk.to_le_bytes());
        b[2..4].copy_from_slice(&scan.to_le_bytes());
        b[4] = u8::from(down);
        b[5] = u8::from(ext);
        self.send_cmd(SYS_CMD_KEY, &b)
    }

    pub fn text(&self, s: &str) -> bool {
        self.send_cmd(SYS_CMD_TEXT, s.as_bytes())
    }

    pub fn combo(&self, keys: &[u16]) -> bool {
        let mut b = Vec::with_capacity(keys.len() * 2);
        for &vk in keys {
            b.extend_from_slice(&vk.to_le_bytes());
        }
        self.send_cmd(SYS_CMD_COMBO, &b)
    }

    pub fn sas(&self) -> bool {
        self.send_cmd(SYS_CMD_SAS, &[])
    }

    pub fn wake(&self) -> bool {
        self.send_cmd(SYS_CMD_WAKE, &[])
    }

    #[cfg(test)]
    fn ping(&self) -> bool {
        self.send_cmd(SYS_CMD_PING, &[])
    }
}

/// On-demand Secure-Desktop (Lockscreen / UAC) H.264 stream from Session-1 `NT AUTHORITY\SYSTEM`.
pub struct SystemCaptureStream {
    stream: TcpStream,
}

impl SystemCaptureStream {
    pub fn connect(port: u16, secret: &str, mon_idx: u32, quality: u8) -> Option<Self> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(150)).ok()?;
        handshake_sys_desktop_client(&mut stream, secret, SYS_ROLE_CAPTURE).ok()?;
        let mut init = [0u8; 5];
        init[0..4].copy_from_slice(&mon_idx.to_le_bytes());
        init[4] = quality;
        stream.write_all(&init).ok()?;
        stream.flush().ok()?;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(40)));
        Some(Self { stream })
    }

    /// Dynamically switch the subscribed monitor index and/or quality tier on an existing stream.
    #[allow(dead_code)]
    pub fn switch_monitor(&mut self, mon_idx: u32, quality: u8) -> io::Result<()> {
        let mut cmd = [0u8; 6];
        cmd[0] = SYS_CAP_CTL_SWITCH;
        cmd[1..5].copy_from_slice(&mon_idx.to_le_bytes());
        cmd[5] = quality;
        self.stream.write_all(&cmd)?;
        self.stream.flush()
    }

    /// Request an immediate H.264 IDR keyframe from `SysMonitorHub`.
    #[allow(dead_code)]
    pub fn request_keyframe(&mut self) -> io::Result<()> {
        self.stream.write_all(&[SYS_CAP_CTL_KEYFRAME])?;
        self.stream.flush()
    }

    pub fn read_frame(&mut self) -> io::Result<Option<(u16, u16, bool, Vec<u8>)>> {
        let mut hdr = [0u8; 9];
        if !read_header_idle_safe(
            &mut self.stream,
            &mut hdr,
            Duration::from_millis(40),
            Duration::from_secs(2),
        )? {
            return Ok(None);
        }
        let w = u16::from_le_bytes([hdr[0], hdr[1]]);
        let h = u16::from_le_bytes([hdr[2], hdr[3]]);
        let kf = (hdr[4] & 1) != 0;
        let len = u32::from_le_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
        if len == 0 || len > 8 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid system capture frame size",
            ));
        }
        let _ = self.stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut data = vec![0u8; len];
        let r = self.stream.read_exact(&mut data);
        let _ = self
            .stream
            .set_read_timeout(Some(Duration::from_millis(40)));
        r?;
        Ok(Some((w, h, kf, data)))
    }
}

// ======================= Session-1 SYSTEM Client Loopback IPC Proxy (127.0.0.1:24814) =======================
//
// Bridges the Laptop user-session GUI (`--gui`) and Session-1 SYSTEM client agent (`--system-client`)
// for Reverse Control signaling, state sync, and zero-transcode H.264/audio stream delivery.
//
// SECURITY BOUNDARY (ANTI-LPE):
// Port 24814 NEVER invokes local `SendInput` or any win32 input injection API.
// `SYS_CLI_CMD_REMOTE_INPUT` is strictly gated on `reverse_active == true` and forwarded solely
// over the encrypted network tunnel to the remote Desktop Host!

#[allow(dead_code)]
mod sys_client_ipc {
    use super::*;

const SYS_CLI_ROLE_CONTROL: u8 = 1;
const SYS_CLI_ROLE_STREAM: u8 = 2;

const SYS_CLI_CMD_PING: u8 = 1;
const SYS_CLI_CMD_REVERSE_REQUEST: u8 = 2;
const SYS_CLI_CMD_REVERSE_CANCEL: u8 = 3;
const SYS_CLI_CMD_REVERSE_RELEASE: u8 = 4;
const SYS_CLI_CMD_REVERSE_SCREEN_CTL: u8 = 5;
const SYS_CLI_CMD_REVERSE_ACTION: u8 = 6;
const SYS_CLI_CMD_QUERY_STATE: u8 = 7;
const SYS_CLI_CMD_REMOTE_INPUT: u8 = 8;

const SYS_CLI_EVT_STATE_JSON: u8 = 1;
const SYS_CLI_EVT_VIDEO_H264: u8 = 2;
const SYS_CLI_EVT_SCREEN_TILES: u8 = 3;
const SYS_CLI_EVT_AUDIO_PCM: u8 = 4;
const SYS_CLI_EVT_CURSOR_SHAPE: u8 = 5;
const SYS_CLI_EVT_HOST_META: u8 = 6;
const SYS_CLI_EVT_HEARTBEAT: u8 = 7;

const MAX_SYS_CLI_CTRL_PAYLOAD: usize = 64 * 1024;
const MAX_SYS_CLI_EVT_PAYLOAD: usize = 16 * 1024 * 1024;

/// Control commands sent by Laptop user-session GUI to `--system-client` via `127.0.0.1:24814`.
/// Intentionally contains ZERO local injection commands.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum SystemClientIpcCommand {
    ReverseRequest {
        mode: u8,
        want_audio: bool,
    },
    ReverseCancel {
        request_id: u32,
    },
    ReverseRelease {
        lease_id: u64,
    },
    ReverseScreenCtl {
        lease_id: u64,
        flags: u8,
        max_fps: u8,
        monitor_idx: u8,
    },
    ReverseAction {
        lease_id: u64,
        action: u8,
    },
    /// Encoded input destined ONLY for the remote Desktop tunnel while reverse control is Active.
    ForwardRemoteInput {
        payload: Vec<u8>,
    },
}

/// Real-time status & media events streamed from `--system-client` to Laptop user-session GUI.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum SystemClientIpcEvent {
    StateJson(String),
    VideoH264 {
        seq: u32,
        width: u16,
        height: u16,
        codec: u8,
        keyframe: bool,
        data: Vec<u8>,
    },
    ScreenTiles {
        seq: u32,
        width: u16,
        height: u16,
        keyframe: bool,
        data: Vec<u8>,
    },
    AudioPcm {
        seq: u32,
        sample_rate: u32,
        channels: u8,
        pcm: Vec<u8>,
    },
    CursorShape(u8),
    HostMeta {
        lease_id: u64,
        active_mon: u8,
        mon_cnt: u8,
        flags: u8,
        monitors_raw: Vec<u8>,
    },
}

impl SystemClientIpcEvent {
    fn encode(&self) -> (u8, Vec<u8>) {
        match self {
            Self::StateJson(s) => (SYS_CLI_EVT_STATE_JSON, s.as_bytes().to_vec()),
            Self::VideoH264 {
                seq,
                width,
                height,
                codec,
                keyframe,
                data,
            } => {
                let mut out = Vec::with_capacity(10 + data.len());
                out.extend_from_slice(&seq.to_le_bytes());
                out.extend_from_slice(&width.to_le_bytes());
                out.extend_from_slice(&height.to_le_bytes());
                out.push(*codec);
                out.push(u8::from(*keyframe));
                out.extend_from_slice(data);
                (SYS_CLI_EVT_VIDEO_H264, out)
            }
            Self::ScreenTiles {
                seq,
                width,
                height,
                keyframe,
                data,
            } => {
                let mut out = Vec::with_capacity(9 + data.len());
                out.extend_from_slice(&seq.to_le_bytes());
                out.extend_from_slice(&width.to_le_bytes());
                out.extend_from_slice(&height.to_le_bytes());
                out.push(u8::from(*keyframe));
                out.extend_from_slice(data);
                (SYS_CLI_EVT_SCREEN_TILES, out)
            }
            Self::AudioPcm {
                seq,
                sample_rate,
                channels,
                pcm,
            } => {
                let mut out = Vec::with_capacity(9 + pcm.len());
                out.extend_from_slice(&seq.to_le_bytes());
                out.extend_from_slice(&sample_rate.to_le_bytes());
                out.push(*channels);
                out.extend_from_slice(pcm);
                (SYS_CLI_EVT_AUDIO_PCM, out)
            }
            Self::CursorShape(shape) => (SYS_CLI_EVT_CURSOR_SHAPE, vec![*shape]),
            Self::HostMeta {
                lease_id,
                active_mon,
                mon_cnt,
                flags,
                monitors_raw,
            } => {
                let mut out = Vec::with_capacity(11 + monitors_raw.len());
                out.extend_from_slice(&lease_id.to_le_bytes());
                out.push(*active_mon);
                out.push(*mon_cnt);
                out.push(*flags);
                out.extend_from_slice(monitors_raw);
                (SYS_CLI_EVT_HOST_META, out)
            }
        }
    }

    fn decode(kind: u8, payload: Vec<u8>) -> io::Result<Option<Self>> {
        match kind {
            SYS_CLI_EVT_HEARTBEAT => Ok(None),
            SYS_CLI_EVT_STATE_JSON => {
                let s = String::from_utf8(payload).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid utf-8 state json")
                })?;
                Ok(Some(Self::StateJson(s)))
            }
            SYS_CLI_EVT_VIDEO_H264 if payload.len() >= 10 => {
                let seq = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let width = u16::from_le_bytes([payload[4], payload[5]]);
                let height = u16::from_le_bytes([payload[6], payload[7]]);
                let codec = payload[8];
                let keyframe = payload[9] != 0;
                Ok(Some(Self::VideoH264 {
                    seq,
                    width,
                    height,
                    codec,
                    keyframe,
                    data: payload[10..].to_vec(),
                }))
            }
            SYS_CLI_EVT_SCREEN_TILES if payload.len() >= 9 => {
                let seq = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let width = u16::from_le_bytes([payload[4], payload[5]]);
                let height = u16::from_le_bytes([payload[6], payload[7]]);
                let keyframe = payload[8] != 0;
                Ok(Some(Self::ScreenTiles {
                    seq,
                    width,
                    height,
                    keyframe,
                    data: payload[9..].to_vec(),
                }))
            }
            SYS_CLI_EVT_AUDIO_PCM if payload.len() >= 9 => {
                let seq = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let sample_rate =
                    u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
                let channels = payload[8];
                Ok(Some(Self::AudioPcm {
                    seq,
                    sample_rate,
                    channels,
                    pcm: payload[9..].to_vec(),
                }))
            }
            SYS_CLI_EVT_CURSOR_SHAPE if payload.len() >= 1 => {
                Ok(Some(Self::CursorShape(payload[0])))
            }
            SYS_CLI_EVT_HOST_META if payload.len() >= 11 => {
                let lease_id = u64::from_le_bytes([
                    payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    payload[6], payload[7],
                ]);
                Ok(Some(Self::HostMeta {
                    lease_id,
                    active_mon: payload[8],
                    mon_cnt: payload[9],
                    flags: payload[10],
                    monitors_raw: payload[11..].to_vec(),
                }))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid system-client ipc event",
            )),
        }
    }
}

fn compute_sys_client_mac(
    secret: &str,
    dir: &[u8],
    server_nonce: &[u8; 16],
    client_nonce: &[u8; 16],
    role: u8,
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(18 + dir.len() + 32 + 1);
    msg.extend_from_slice(b"RKVM-SYS-CLI-v1:");
    msg.extend_from_slice(dir);
    msg.extend_from_slice(server_nonce);
    msg.extend_from_slice(client_nonce);
    msg.push(role);
    auth::hmac_sha256(secret.as_bytes(), &msg)
}

fn handshake_sys_client_ipc_client(
    stream: &mut TcpStream,
    secret: &str,
    role: u8,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(2500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));

    let mut srv_nonce = [0u8; 16];
    stream.read_exact(&mut srv_nonce)?;
    let mut cli_nonce = [0u8; 16];
    if !win32::fill_csprng_bytes(&mut cli_nonce) {
        return Err(io::Error::other("system-client ipc csprng failed"));
    }
    let cli_mac = compute_sys_client_mac(secret, b"C:", &srv_nonce, &cli_nonce, role);

    let mut req = [0u8; 1 + 16 + 32];
    req[0] = role;
    req[1..17].copy_from_slice(&cli_nonce);
    req[17..49].copy_from_slice(&cli_mac);
    stream.write_all(&req)?;
    stream.flush()?;

    let mut status = [0u8; 1];
    stream.read_exact(&mut status)?;
    if status[0] != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "system-client ipc auth rejected",
        ));
    }
    let mut srv_mac = [0u8; 32];
    stream.read_exact(&mut srv_mac)?;
    let expected_srv_mac = compute_sys_client_mac(secret, b"S:", &srv_nonce, &cli_nonce, role);
    if !auth::constant_time_eq(&srv_mac, &expected_srv_mac) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "system-client ipc server mac mismatch",
        ));
    }
    Ok(())
}

struct SysCliStreamSub {
    id: u64,
    tx: mpsc::SyncSender<Arc<(u8, Vec<u8>)>>,
    latest_state: Arc<Mutex<Option<(u64, String)>>>,
    state_dirty: Arc<AtomicBool>,
    video_awaiting_idr: Arc<AtomicBool>,
}

struct SystemClientIpcShared {
    stop: AtomicBool,
    reverse_active: AtomicBool,
    secret_provider: Arc<dyn Fn() -> String + Send + Sync>,
    on_cmd: Arc<dyn Fn(SystemClientIpcCommand) -> bool + Send + Sync>,
    limiter: Arc<LoopbackAuthRateLimiter>,
    state_json: Mutex<(u64, String)>,
    next_stream_id: AtomicU64,
    stream_subs: Mutex<Vec<SysCliStreamSub>>,
    active_conns: Arc<AtomicUsize>,
    conn_exit_cv: Arc<(Mutex<()>, Condvar)>,
}

/// Loopback-only (`127.0.0.1:24814`) HMAC-authenticated IPC server hosted inside `--system-client`.
#[allow(dead_code)]
pub struct SystemClientIpc {
    port: u16,
    shared: Arc<SystemClientIpcShared>,
    accept_handle: Option<thread::JoinHandle<()>>,
}

#[allow(dead_code)]
impl SystemClientIpc {
    /// Start listening on `127.0.0.1:port` (pass `0` for an OS-assigned test port).
    pub fn start<S, F>(port: u16, secret_provider: S, on_cmd: F) -> io::Result<Self>
    where
        S: Fn() -> String + Send + Sync + 'static,
        F: Fn(SystemClientIpcCommand) -> bool + Send + Sync + 'static,
    {
        Self::start_with_limiter(
            port,
            secret_provider,
            on_cmd,
            Arc::new(LoopbackAuthRateLimiter::new()),
        )
    }

    pub fn start_with_limiter<S, F>(
        port: u16,
        secret_provider: S,
        on_cmd: F,
        limiter: Arc<LoopbackAuthRateLimiter>,
    ) -> io::Result<Self>
    where
        S: Fn() -> String + Send + Sync + 'static,
        F: Fn(SystemClientIpcCommand) -> bool + Send + Sync + 'static,
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        let bound_port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;

        let shared = Arc::new(SystemClientIpcShared {
            stop: AtomicBool::new(false),
            reverse_active: AtomicBool::new(false),
            secret_provider: Arc::new(secret_provider),
            on_cmd: Arc::new(on_cmd),
            limiter,
            state_json: Mutex::new((1, "{\"state\":\"idle\"}".to_string())),
            next_stream_id: AtomicU64::new(1),
            stream_subs: Mutex::new(Vec::new()),
            active_conns: Arc::new(AtomicUsize::new(0)),
            conn_exit_cv: Arc::new((Mutex::new(()), Condvar::new())),
        });

        let shared_c = Arc::clone(&shared);
        let accept_handle = thread::Builder::new()
            .name("sys-cli-ipc-accept".into())
            .spawn(move || {
                while !shared_c.stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _peer)) => {
                            if shared_c.limiter.check_blocked().is_some() {
                                drop(stream);
                                continue;
                            }
                            let Some(slot) = LoopbackConnSlot::try_acquire(
                                &shared_c.active_conns,
                                MAX_LOOPBACK_CONNS,
                                Some(Arc::clone(&shared_c.conn_exit_cv)),
                            ) else {
                                drop(stream);
                                continue;
                            };
                            let s = Arc::clone(&shared_c);
                            let _ = thread::Builder::new()
                                .name("sys-cli-ipc-conn".into())
                                .spawn(move || {
                                    let _slot_guard = slot;
                                    handle_sys_client_ipc_conn(stream, s);
                                });
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(15));
                        }
                        Err(_) => {
                            thread::sleep(Duration::from_millis(40));
                        }
                    }
                }
            })
            .map_err(|e| io::Error::other(format!("failed to spawn sys-cli-ipc-accept: {e}")))?;

        Ok(Self {
            port: bound_port,
            shared,
            accept_handle: Some(accept_handle),
        })
    }

    pub fn local_port(&self) -> u16 {
        self.port
    }

    /// Gate `SYS_CLI_CMD_REMOTE_INPUT`: only accepted while reverse control is Active.
    pub fn set_reverse_active(&self, active: bool) {
        self.shared.reverse_active.store(active, Ordering::Release);
    }

    /// Update the latest reverse-control state JSON snapshot and write it into every subscriber's
    /// dedicated latest-state overwrite slot (never dropped when media queues are saturated!).
    pub fn set_state_json(&self, json: String) {
        // Lock ordering: `stream_subs` -> `state_json` (matches subscriber registration order).
        let Ok(subs) = self.shared.stream_subs.lock() else {
            return;
        };
        let ver = if let Ok(mut g) = self.shared.state_json.lock() {
            g.0 = g.0.saturating_add(1);
            g.1 = json.clone();
            g.0
        } else {
            return;
        };
        for sub in subs.iter() {
            if let Ok(mut slot) = sub.latest_state.lock() {
                *slot = Some((ver, json.clone()));
            }
            sub.state_dirty.store(true, Ordering::Release);
        }
    }

    /// Broadcast a status or zero-transcode media event to all authenticated stream subscribers.
    /// Video frames honor per-subscriber IDR recovery on queue saturation.
    pub fn publish_event(&self, evt: SystemClientIpcEvent) {
        if let SystemClientIpcEvent::StateJson(json) = evt {
            self.set_state_json(json);
            return;
        }
        let video_kf: Option<bool> = match &evt {
            SystemClientIpcEvent::VideoH264 { keyframe, .. }
            | SystemClientIpcEvent::ScreenTiles { keyframe, .. } => Some(*keyframe),
            _ => None,
        };
        let encoded = Arc::new(evt.encode());
        if let Ok(mut subs) = self.shared.stream_subs.lock() {
            subs.retain(|s| {
                if let Some(is_kf) = video_kf {
                    if !is_kf && s.video_awaiting_idr.load(Ordering::Acquire) {
                        return true;
                    }
                }
                match s.tx.try_send(Arc::clone(&encoded)) {
                    Ok(()) => {
                        if video_kf == Some(true) {
                            s.video_awaiting_idr.store(false, Ordering::Release);
                        }
                        true
                    }
                    Err(mpsc::TrySendError::Full(_)) => {
                        if video_kf.is_some() {
                            s.video_awaiting_idr.store(true, Ordering::Release);
                        }
                        true
                    }
                    Err(mpsc::TrySendError::Disconnected(_)) => false,
                }
            });
        }
    }

    pub fn shutdown(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Ok(mut subs) = self.shared.stream_subs.lock() {
            subs.clear();
        }
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
        // Wait briefly for in-flight connection workers to observe `stop` and exit cleanly.
        let deadline = Instant::now() + Duration::from_secs(2);
        let (lock, cv) = &*self.shared.conn_exit_cv;
        if let Ok(mut g) = lock.lock() {
            while self.shared.active_conns.load(Ordering::Acquire) > 0 {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let rem = deadline.saturating_duration_since(now);
                match cv.wait_timeout(g, rem) {
                    Ok((guard, _)) => g = guard,
                    Err(poisoned) => g = poisoned.into_inner().0,
                }
            }
        }
    }
}

impl Drop for SystemClientIpc {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn handle_sys_client_ipc_conn(mut stream: TcpStream, shared: Arc<SystemClientIpcShared>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));

    if shared.stop.load(Ordering::Acquire) || shared.limiter.check_blocked().is_some() {
        return;
    }

    let mut srv_nonce = [0u8; 16];
    if !win32::fill_csprng_bytes(&mut srv_nonce) {
        return;
    }
    if stream.write_all(&srv_nonce).is_err() || stream.flush().is_err() {
        return;
    }

    let mut req = [0u8; 1 + 16 + 32];
    if stream.read_exact(&mut req).is_err() {
        return;
    }
    let role = req[0];
    let mut cli_nonce = [0u8; 16];
    cli_nonce.copy_from_slice(&req[1..17]);
    let secret = (shared.secret_provider)();
    let secret_valid = LoopbackAuthRateLimiter::secret_allowed(&secret);
    let expected_cli_mac = compute_sys_client_mac(&secret, b"C:", &srv_nonce, &cli_nonce, role);
    if !secret_valid || !auth::constant_time_eq(&req[17..49], &expected_cli_mac) {
        let (_locked, delay) = shared.limiter.record_failure();
        if !delay.is_zero() {
            thread::sleep(delay);
        }
        let _ = stream.write_all(&[0u8]);
        let _ = stream.flush();
        return;
    }
    shared.limiter.record_success();

    let srv_mac = compute_sys_client_mac(&secret, b"S:", &srv_nonce, &cli_nonce, role);
    let mut resp = [0u8; 33];
    resp[0] = 1;
    resp[1..33].copy_from_slice(&srv_mac);
    if stream.write_all(&resp).is_err() || stream.flush().is_err() {
        return;
    }

    match role {
        SYS_CLI_ROLE_CONTROL => run_sys_client_ipc_control_loop(stream, shared),
        SYS_CLI_ROLE_STREAM => run_sys_client_ipc_stream_loop(stream, shared),
        _ => {}
    }
}

fn write_sys_cli_ctrl_resp(stream: &mut TcpStream, ok: bool, body: &[u8]) -> io::Result<()> {
    let mut hdr = [0u8; 5];
    hdr[0] = u8::from(ok);
    hdr[1..5].copy_from_slice(&(body.len() as u32).to_le_bytes());
    stream.write_all(&hdr)?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn run_sys_client_ipc_control_loop(mut stream: TcpStream, shared: Arc<SystemClientIpcShared>) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut hdr = [0u8; 5];
    while !shared.stop.load(Ordering::Acquire) {
        match read_header_idle_safe(
            &mut stream,
            &mut hdr,
            Duration::from_millis(250),
            Duration::from_secs(2),
        ) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(_) => break,
        }
        let kind = hdr[0];
        let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if len > MAX_SYS_CLI_CTRL_PAYLOAD {
            break;
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            if stream.read_exact(&mut payload).is_err() {
                break;
            }
        }

        let (ok, resp_body): (bool, Vec<u8>) = match kind {
            SYS_CLI_CMD_PING => (true, Vec::new()),
            SYS_CLI_CMD_QUERY_STATE => {
                let json = shared
                    .state_json
                    .lock()
                    .map(|g| g.1.clone())
                    .unwrap_or_default();
                (true, json.into_bytes())
            }
            SYS_CLI_CMD_REVERSE_REQUEST if payload.len() >= 2 => (
                (shared.on_cmd)(SystemClientIpcCommand::ReverseRequest {
                    mode: payload[0],
                    want_audio: payload[1] != 0,
                }),
                Vec::new(),
            ),
            SYS_CLI_CMD_REVERSE_CANCEL if payload.len() >= 4 => {
                let request_id =
                    u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                (
                    (shared.on_cmd)(SystemClientIpcCommand::ReverseCancel { request_id }),
                    Vec::new(),
                )
            }
            SYS_CLI_CMD_REVERSE_RELEASE if payload.len() >= 8 => {
                let lease_id = u64::from_le_bytes([
                    payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    payload[6], payload[7],
                ]);
                (
                    (shared.on_cmd)(SystemClientIpcCommand::ReverseRelease { lease_id }),
                    Vec::new(),
                )
            }
            SYS_CLI_CMD_REVERSE_SCREEN_CTL if payload.len() >= 11 => {
                let lease_id = u64::from_le_bytes([
                    payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    payload[6], payload[7],
                ]);
                (
                    (shared.on_cmd)(SystemClientIpcCommand::ReverseScreenCtl {
                        lease_id,
                        flags: payload[8],
                        max_fps: payload[9],
                        monitor_idx: payload[10],
                    }),
                    Vec::new(),
                )
            }
            SYS_CLI_CMD_REVERSE_ACTION if payload.len() >= 9 => {
                let lease_id = u64::from_le_bytes([
                    payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    payload[6], payload[7],
                ]);
                (
                    (shared.on_cmd)(SystemClientIpcCommand::ReverseAction {
                        lease_id,
                        action: payload[8],
                    }),
                    Vec::new(),
                )
            }
            SYS_CLI_CMD_REMOTE_INPUT if !payload.is_empty() => {
                // ANTI-LPE GATE: strictly reject unless reverse control is Active; never inject locally!
                if !shared.reverse_active.load(Ordering::Acquire) {
                    (false, Vec::new())
                } else {
                    (
                        (shared.on_cmd)(SystemClientIpcCommand::ForwardRemoteInput { payload }),
                        Vec::new(),
                    )
                }
            }
            _ => (false, Vec::new()),
        };

        if write_sys_cli_ctrl_resp(&mut stream, ok, &resp_body).is_err() {
            break;
        }
    }
}

fn write_sys_cli_stream_frame(stream: &mut TcpStream, kind: u8, payload: &[u8]) -> io::Result<()> {
    let mut hdr = [0u8; 5];
    hdr[0] = kind;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    stream.write_all(&hdr)?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    stream.flush()
}

fn run_sys_client_ipc_stream_loop(mut stream: TcpStream, shared: Arc<SystemClientIpcShared>) {
    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
    let (tx, rx) = mpsc::sync_channel::<Arc<(u8, Vec<u8>)>>(32);
    let sub_id = shared.next_stream_id.fetch_add(1, Ordering::AcqRel);
    let latest_state: Arc<Mutex<Option<(u64, String)>>> = Arc::new(Mutex::new(None));
    let state_dirty = Arc::new(AtomicBool::new(false));
    let video_awaiting_idr = Arc::new(AtomicBool::new(false));

    // Register subscriber FIRST while holding `stream_subs`, then read versioned initial state
    // under the exact same lock order (`stream_subs` -> `state_json`) so ZERO transitions can be
    // missed between snapshot read and registration!
    {
        let Ok(mut subs) = shared.stream_subs.lock() else {
            return;
        };
        if shared.stop.load(Ordering::Acquire) {
            return;
        }
        if let Ok(st) = shared.state_json.lock()
            && let Ok(mut slot) = latest_state.lock()
        {
            *slot = Some((st.0, st.1.clone()));
            state_dirty.store(true, Ordering::Release);
        }
        subs.push(SysCliStreamSub {
            id: sub_id,
            tx,
            latest_state: Arc::clone(&latest_state),
            state_dirty: Arc::clone(&state_dirty),
            video_awaiting_idr: Arc::clone(&video_awaiting_idr),
        });
    }

    let mut last_sent_ver: u64 = 0;
    let mut last_hb = Instant::now();
    while !shared.stop.load(Ordering::Acquire) {
        // Priority 1: deliver latest state overwrite slot immediately (immune to media congestion).
        if state_dirty.swap(false, Ordering::AcqRel)
            && let Some((ver, json)) = latest_state.lock().ok().and_then(|mut s| s.take())
            && ver > last_sent_ver
        {
            if write_sys_cli_stream_frame(&mut stream, SYS_CLI_EVT_STATE_JSON, json.as_bytes())
                .is_err()
            {
                break;
            }
            last_sent_ver = ver;
            last_hb = Instant::now();
        }

        match rx.recv_timeout(Duration::from_millis(25)) {
            Ok(pkt) => {
                if write_sys_cli_stream_frame(&mut stream, pkt.0, &pkt.1).is_err() {
                    break;
                }
                last_hb = Instant::now();
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if last_hb.elapsed() >= Duration::from_secs(2) {
                    last_hb = Instant::now();
                    if write_sys_cli_stream_frame(&mut stream, SYS_CLI_EVT_HEARTBEAT, &[]).is_err()
                    {
                        break;
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    if let Ok(mut subs) = shared.stream_subs.lock() {
        subs.retain(|s| s.id != sub_id);
    }
}

/// Loopback client wrapper used by Laptop user-session GUI (`--gui`) to control `--system-client`
/// over `127.0.0.1:24814`.
#[allow(dead_code)]
pub struct SystemClientIpcClient {
    port: u16,
    secret: String,
    conn: Mutex<Option<TcpStream>>,
}

#[allow(dead_code)]
impl SystemClientIpcClient {
    pub fn new(port: u16, secret: String) -> Self {
        Self {
            port,
            secret,
            conn: Mutex::new(None),
        }
    }

    fn is_idempotent_cmd(kind: u8) -> bool {
        matches!(kind, SYS_CLI_CMD_PING | SYS_CLI_CMD_QUERY_STATE)
    }

    fn send_cmd(&self, kind: u8, payload: &[u8]) -> Option<(bool, Vec<u8>)> {
        let idempotent = Self::is_idempotent_cmd(kind);
        let Ok(mut guard) = self.conn.lock() else {
            return None;
        };
        for _attempt in 0..2 {
            let reused = guard.is_some();
            if guard.is_none() {
                let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
                let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(200))
                else {
                    return None;
                };
                if handshake_sys_client_ipc_client(&mut s, &self.secret, SYS_CLI_ROLE_CONTROL)
                    .is_err()
                {
                    return None;
                }
                let _ = s.set_read_timeout(Some(Duration::from_millis(1200)));
                let _ = s.set_write_timeout(Some(Duration::from_millis(1200)));
                *guard = Some(s);
            }
            if let Some(ref mut s) = *guard {
                let mut hdr = [0u8; 5];
                hdr[0] = kind;
                hdr[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
                if s.write_all(&hdr).is_err() {
                    *guard = None;
                    if reused || idempotent {
                        continue;
                    }
                    return None;
                }
                if !payload.is_empty() && s.write_all(payload).is_err() {
                    *guard = None;
                    if idempotent {
                        continue;
                    }
                    return None;
                }
                if s.flush().is_err() {
                    *guard = None;
                    if idempotent {
                        continue;
                    }
                    return None;
                }
                let mut rhdr = [0u8; 5];
                if s.read_exact(&mut rhdr).is_ok() {
                    let status = rhdr[0] != 0;
                    let rlen = u32::from_le_bytes([rhdr[1], rhdr[2], rhdr[3], rhdr[4]]) as usize;
                    if rlen > 256 * 1024 {
                        *guard = None;
                        return None;
                    }
                    let mut body = vec![0u8; rlen];
                    if rlen == 0 || s.read_exact(&mut body).is_ok() {
                        return Some((status, body));
                    }
                }
                // Request was already sent: NEVER replay side-effecting control commands!
                *guard = None;
                if !idempotent {
                    return None;
                }
            }
        }
        None
    }

    pub fn ping(&self) -> bool {
        self.send_cmd(SYS_CLI_CMD_PING, &[])
            .map(|(ok, _)| ok)
            .unwrap_or(false)
    }

    pub fn request_reverse(&self, mode: u8, want_audio: bool) -> bool {
        self.send_cmd(SYS_CLI_CMD_REVERSE_REQUEST, &[mode, u8::from(want_audio)])
            .map(|(ok, _)| ok)
            .unwrap_or(false)
    }

    pub fn cancel_reverse(&self, request_id: u32) -> bool {
        self.send_cmd(SYS_CLI_CMD_REVERSE_CANCEL, &request_id.to_le_bytes())
            .map(|(ok, _)| ok)
            .unwrap_or(false)
    }

    pub fn release_reverse(&self, lease_id: u64) -> bool {
        self.send_cmd(SYS_CLI_CMD_REVERSE_RELEASE, &lease_id.to_le_bytes())
            .map(|(ok, _)| ok)
            .unwrap_or(false)
    }

    pub fn reverse_screen_ctl(
        &self,
        lease_id: u64,
        flags: u8,
        max_fps: u8,
        monitor_idx: u8,
    ) -> bool {
        let mut b = [0u8; 11];
        b[0..8].copy_from_slice(&lease_id.to_le_bytes());
        b[8] = flags;
        b[9] = max_fps;
        b[10] = monitor_idx;
        self.send_cmd(SYS_CLI_CMD_REVERSE_SCREEN_CTL, &b)
            .map(|(ok, _)| ok)
            .unwrap_or(false)
    }

    pub fn reverse_action(&self, lease_id: u64, action: u8) -> bool {
        let mut b = [0u8; 9];
        b[0..8].copy_from_slice(&lease_id.to_le_bytes());
        b[8] = action;
        self.send_cmd(SYS_CLI_CMD_REVERSE_ACTION, &b)
            .map(|(ok, _)| ok)
            .unwrap_or(false)
    }

    pub fn forward_remote_input(&self, payload: &[u8]) -> bool {
        self.send_cmd(SYS_CLI_CMD_REMOTE_INPUT, payload)
            .map(|(ok, _)| ok)
            .unwrap_or(false)
    }

    pub fn query_state_json(&self) -> Option<String> {
        let (ok, body) = self.send_cmd(SYS_CLI_CMD_QUERY_STATE, &[])?;
        if !ok {
            return None;
        }
        String::from_utf8(body).ok()
    }

    pub fn subscribe_stream(&self) -> io::Result<SystemClientStreamSubscriber> {
        SystemClientStreamSubscriber::connect(self.port, &self.secret)
    }
}

/// Authenticated event/media stream subscriber from `--system-client` (`127.0.0.1:24814`).
#[allow(dead_code)]
pub struct SystemClientStreamSubscriber {
    stream: TcpStream,
}

#[allow(dead_code)]
impl SystemClientStreamSubscriber {
    pub fn connect(port: u16, secret: &str) -> io::Result<Self> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(250))?;
        handshake_sys_client_ipc_client(&mut stream, secret, SYS_CLI_ROLE_STREAM)?;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
        Ok(Self { stream })
    }

    pub fn read_event(&mut self) -> io::Result<Option<SystemClientIpcEvent>> {
        let mut hdr = [0u8; 5];
        if !read_header_idle_safe(
            &mut self.stream,
            &mut hdr,
            Duration::from_millis(50),
            Duration::from_secs(2),
        )? {
            return Ok(None);
        }
        let kind = hdr[0];
        let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if len > MAX_SYS_CLI_EVT_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "system-client ipc event exceeds size cap",
            ));
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            let _ = self.stream.set_read_timeout(Some(Duration::from_secs(2)));
            let r = self.stream.read_exact(&mut payload);
            let _ = self
                .stream
                .set_read_timeout(Some(Duration::from_millis(50)));
            r?;
        }
        SystemClientIpcEvent::decode(kind, payload)
    }
}
}

#[allow(unused_imports)]
pub use sys_client_ipc::{
    SystemClientIpc, SystemClientIpcClient, SystemClientIpcCommand, SystemClientIpcEvent,
    SystemClientStreamSubscriber,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn test_system_desktop_loopback_auth_and_ping() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let secret = "unit-test-secret-2026".to_string();
        let limiter = Arc::new(LoopbackAuthRateLimiter::with_config(
            5,
            Duration::from_secs(60),
            Duration::from_millis(5),
            Duration::from_millis(20),
        ));

        let srv_secret = secret.clone();
        let srv_lim = Arc::clone(&limiter);
        let h = thread::spawn(move || {
            let hub = SysMonitorHub::new();
            for _ in 0..2 {
                if let Ok((s, _)) = listener.accept() {
                    handle_sys_desktop_conn_with_ctx(
                        s,
                        Some(srv_secret.clone()),
                        Arc::clone(&srv_lim),
                        &hub,
                    );
                }
            }
        });

        // 1. Wrong secret must be rejected immediately
        let bad = SystemDesktopClient::new(port, "wrong-secret".into());
        assert!(!bad.ping(), "wrong secret must fail HMAC auth");

        // 2. Correct secret authenticates and handles ping command cleanly
        let ok = SystemDesktopClient::new(port, secret);
        assert!(ok.ping(), "valid secret must authenticate and pass ping");
        drop(ok);
        let _ = h.join();
    }

    #[test]
    fn test_sys_mouse_btn_maps_all_five_buttons() {
        assert_eq!(decode_sys_mouse_btn(0), Some(MouseButton::Left));
        assert_eq!(decode_sys_mouse_btn(1), Some(MouseButton::Right));
        assert_eq!(decode_sys_mouse_btn(2), Some(MouseButton::Middle));
        assert_eq!(decode_sys_mouse_btn(3), Some(MouseButton::X1));
        assert_eq!(decode_sys_mouse_btn(4), Some(MouseButton::X2));
        assert_eq!(decode_sys_mouse_btn(5), None);
        assert_eq!(decode_sys_mouse_btn(255), None);
    }

    #[test]
    fn test_loopback_auth_rate_limiter_lockout_and_short_secret() {
        assert!(!LoopbackAuthRateLimiter::secret_allowed(""));
        assert!(!LoopbackAuthRateLimiter::secret_allowed("12345"));
        assert!(LoopbackAuthRateLimiter::secret_allowed("123456"));

        let rl = LoopbackAuthRateLimiter::with_config(
            5,
            Duration::from_secs(60),
            Duration::from_millis(200),
            Duration::from_secs(2),
        );
        assert!(rl.check_blocked().is_none());

        let expected_ms = [200u64, 400, 800, 1600, 2000];
        for (idx, &ms) in expected_ms.iter().enumerate() {
            let (locked, delay) = rl.record_failure();
            assert_eq!(delay, Duration::from_millis(ms));
            assert_eq!(locked, idx == 4);
        }
        assert!(rl.check_blocked().is_some(), "5 consecutive failures must trigger lockout");

        // Verify short secret (<6 bytes) is rejected on 24813 handshake
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let test_lim = Arc::new(LoopbackAuthRateLimiter::with_config(
            5,
            Duration::from_secs(60),
            Duration::from_millis(1),
            Duration::from_millis(5),
        ));
        let srv_lim = Arc::clone(&test_lim);
        let h = thread::spawn(move || {
            let hub = SysMonitorHub::new();
            if let Ok((s, _)) = listener.accept() {
                handle_sys_desktop_conn_with_ctx(s, Some("12345".into()), srv_lim, &hub);
            }
        });
        let short_cli = SystemDesktopClient::new(port, "12345".into());
        assert!(
            !short_cli.ping(),
            "loopback auth must reject secrets shorter than 6 bytes"
        );
        let _ = h.join();
    }

    #[test]
    fn test_sys_desktop_query_desktop_and_reverse_guard_circuit_breaker() {
        // 1. Unit-test pure key evaluator: injected / RKVM-tagged keys NEVER trip;
        //    left/right Ctrl and Alt are tracked independently!
        let mods = AtomicU8::new(0);
        assert!(!eval_reverse_guard_key_event(
            win32::VK_SCROLL,
            win32::LLKHF_INJECTED,
            0,
            &mods
        ));
        assert!(!eval_reverse_guard_key_event(
            win32::VK_SCROLL,
            0,
            win32::RUST_KVM_EXTRA_INFO,
            &mods
        ));
        // Physical ScrollLock trips immediately
        assert!(eval_reverse_guard_key_event(win32::VK_SCROLL, 0, 0, &mods));
        // Physical LCtrl + RCtrl -> releasing LCtrl keeps RCtrl active!
        assert!(!eval_reverse_guard_key_event(win32::VK_LCONTROL, 0, 0, &mods));
        assert!(!eval_reverse_guard_key_event(win32::VK_RCONTROL, 0, 0, &mods));
        assert!(!eval_reverse_guard_key_event(
            win32::VK_LCONTROL,
            win32::LLKHF_UP,
            0,
            &mods
        ));
        assert!(!eval_reverse_guard_key_event(win32::VK_LMENU, 0, 0, &mods));
        assert!(!eval_reverse_guard_key_event(win32::VK_RMENU, 0, 0, &mods));
        assert!(!eval_reverse_guard_key_event(
            win32::VK_LMENU,
            win32::LLKHF_UP,
            0,
            &mods
        ));
        assert!(eval_reverse_guard_key_event(win32::VK_Q, 0, 0, &mods));
        assert!(eval_reverse_guard_key_event(win32::VK_ESCAPE, 0, 0, &mods));
        // Releasing remaining RAlt stops Ctrl+Alt+Q from tripping
        assert!(!eval_reverse_guard_key_event(
            win32::VK_RMENU,
            win32::LLKHF_UP,
            0,
            &mods
        ));
        assert!(!eval_reverse_guard_key_event(win32::VK_Q, 0, 0, &mods));

        // 2. End-to-end loopback SYS_CMD_QUERY_DESKTOP + SYS_CMD_SET_REVERSE_GUARD + circuit breaker
        struct GuardReset(u64);
        impl Drop for GuardReset {
            fn drop(&mut self) {
                global_reverse_guard().disable(self.0);
            }
        }
        let lease_id = 0xCAFE_BABE_1234_5678u64;
        let _cleanup = GuardReset(lease_id);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let secret = "guard-test-secret-99".to_string();
        let srv_secret = secret.clone();
        let h = thread::spawn(move || {
            let lim = Arc::new(LoopbackAuthRateLimiter::with_config(
                5,
                Duration::from_secs(60),
                Duration::from_millis(1),
                Duration::from_millis(5),
            ));
            let hub = SysMonitorHub::new();
            if let Ok((s, _)) = listener.accept() {
                handle_sys_desktop_conn_with_ctx(s, Some(srv_secret), lim, &hub);
            }
        });

        let cli = SystemDesktopClient::new(port, secret);
        let desk = cli.query_desktop();
        assert!(matches!(
            desk,
            DesktopKind::Default | DesktopKind::SecureDesktop | DesktopKind::Unknown
        ));

        assert_eq!(cli.set_reverse_guard(true, lease_id), SysCmdResult::Ok);
        assert_eq!(cli.query_reverse_guard_status(lease_id), SysCmdResult::Ok);
        // Zero lease disable must be rejected and NOT disarm the active lease!
        assert_eq!(cli.set_reverse_guard(false, 0), SysCmdResult::Failed);
        assert_eq!(cli.query_reverse_guard_status(lease_id), SysCmdResult::Ok);
        // Querying a mismatched lease_id must return Failed (Fail-Closed)
        assert_eq!(
            cli.query_reverse_guard_status(lease_id ^ 1),
            SysCmdResult::Failed
        );

        // Simulate physical hotkey trip inside --system-desktop
        global_reverse_guard().trip_for_test(lease_id);
        assert_eq!(
            cli.query_reverse_guard_status(lease_id),
            SysCmdResult::Revoked
        );
        // Any subsequent injection command must be blocked immediately with SYS_STATUS_REVOKED (2)!
        assert!(!cli.mouse_btn(3, true));
        assert!(
            cli.take_revoked(),
            "blocked injection must latch revoked signal"
        );
        assert!(!cli.key(0x41, 0, true, false));
        assert!(cli.take_revoked());

        // Disable guard -> clears revoked latch and allows ping/normal ops
        assert_eq!(cli.set_reverse_guard(false, lease_id), SysCmdResult::Ok);
        assert!(cli.ping());
        drop(cli);
        let _ = h.join();
    }

    #[test]
    fn test_sys_monitor_hub_multi_subscriber_and_dynamic_switch() {
        let starts = Arc::new(AtomicUsize::new(0));
        let starts_c = Arc::clone(&starts);
        let hub = Arc::new(SysMonitorHub::with_starter(Arc::new(
            move |slot, prev, my_exit| {
                let st = Arc::clone(&starts_c);
                thread::Builder::new()
                    .spawn(move || {
                        let _guard = SysExitSignalGuard(my_exit);
                        if let Some(p) = prev {
                            p.wait();
                        }
                        st.fetch_add(1, Ordering::SeqCst);
                        while !slot.stop.load(Ordering::Acquire) {
                            let _ = slot.force_kf.swap(false, Ordering::AcqRel);
                            slot.dispatch(EncodedVideoPacket {
                                width: (1000 + slot.mon_idx * 100) as u16,
                                height: 720,
                                keyframe: true,
                                data: vec![0, 0, 0, 1, 0x65, slot.mon_idx as u8],
                            });
                            thread::sleep(Duration::from_millis(8));
                        }
                    })
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            },
        )));

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let secret = "cap-hub-secret-2026".to_string();
        let srv_secret = secret.clone();
        let srv_hub = Arc::clone(&hub);
        let h = thread::spawn(move || {
            let lim = Arc::new(LoopbackAuthRateLimiter::with_config(
                5,
                Duration::from_secs(60),
                Duration::from_millis(1),
                Duration::from_millis(5),
            ));
            let mut conns = Vec::new();
            for _ in 0..2 {
                if let Ok((s, _)) = listener.accept() {
                    let sec = srv_secret.clone();
                    let l = Arc::clone(&lim);
                    let hb = Arc::clone(&srv_hub);
                    conns.push(thread::spawn(move || {
                        handle_sys_desktop_conn_with_ctx(s, Some(sec), l, &hb);
                    }));
                }
            }
            for c in conns {
                let _ = c.join();
            }
        });

        let mut c1 = SystemCaptureStream::connect(port, &secret, 0, 3).expect("cap stream 1");
        let mut c2 = SystemCaptureStream::connect(port, &secret, 0, 3).expect("cap stream 2");

        // Both subscribers share monitor 0 via a single worker
        let mut got1 = false;
        let mut got2 = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && (!got1 || !got2) {
            if !got1 && let Ok(Some((w, _, kf, data))) = c1.read_frame() {
                assert_eq!(w, 1000);
                assert!(kf);
                assert_eq!(data[5], 0);
                got1 = true;
            }
            if !got2 && let Ok(Some((w, _, kf, data))) = c2.read_frame() {
                assert_eq!(w, 1000);
                assert!(kf);
                assert_eq!(data[5], 0);
                got2 = true;
            }
        }
        assert!(got1 && got2);
        assert_eq!(starts.load(Ordering::SeqCst), 1);

        // Dynamically switch c2 from monitor 0 -> monitor 1
        c2.switch_monitor(1, 3).expect("switch monitor");
        let mut saw_mon1 = false;
        let deadline2 = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline2 {
            if let Ok(Some((w, _, _, data))) = c2.read_frame() {
                if w == 1100 && data[5] == 1 {
                    saw_mon1 = true;
                    break;
                }
            }
        }
        assert!(saw_mon1, "expected stream 2 to switch dynamically to monitor 1");
        assert_eq!(hub.active_monitor_count(), 2);

        drop(c1);
        drop(c2);
        let _ = h.join();
        assert_eq!(hub.active_monitor_count(), 0);
        hub.drain_stopped();
    }

    #[test]
    fn test_system_client_ipc_auth_ratelimit_commands_stream_and_remote_input_gate() {
        let received: Arc<Mutex<Vec<SystemClientIpcCommand>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_c = Arc::clone(&received);
        let secret = "ipc-client-secret-2026".to_string();
        let sec_c = secret.clone();
        let limiter = Arc::new(LoopbackAuthRateLimiter::with_config(
            5,
            Duration::from_secs(60),
            Duration::from_millis(1),
            Duration::from_millis(5),
        ));

        let mut ipc = SystemClientIpc::start_with_limiter(
            0,
            move || sec_c.clone(),
            move |cmd| {
                if let Ok(mut g) = rec_c.lock() {
                    g.push(cmd);
                }
                true
            },
            Arc::clone(&limiter),
        )
        .expect("start SystemClientIpc");
        let port = ipc.local_port();
        assert_eq!(system_client_ipc_port(24810), 24814);

        // 1. Valid client authenticates and exercises all control commands
        let cli = SystemClientIpcClient::new(port, secret.clone());
        assert!(cli.ping());
        assert!(cli.request_reverse(2, true));
        assert!(cli.cancel_reverse(42));
        assert!(cli.release_reverse(0x1122_3344_5566_7788));
        assert!(cli.reverse_screen_ctl(0x1122_3344_5566_7788, 0x43, 60, 1));
        assert!(cli.reverse_action(0x1122_3344_5566_7788, 1));

        // 2. ANTI-LPE GATE: remote input MUST be rejected while reverse_active == false
        assert!(
            !cli.forward_remote_input(&[3, 10, 0, 20, 0]),
            "remote input must be rejected when reverse_active is false"
        );
        ipc.set_reverse_active(true);
        assert!(
            cli.forward_remote_input(&[3, 10, 0, 20, 0]),
            "remote input must pass when reverse_active is true"
        );

        // Verify exact recorded command sequence
        {
            let cmds = received.lock().unwrap();
            assert_eq!(cmds.len(), 6);
            assert_eq!(
                cmds[0],
                SystemClientIpcCommand::ReverseRequest {
                    mode: 2,
                    want_audio: true
                }
            );
            assert_eq!(
                cmds[1],
                SystemClientIpcCommand::ReverseCancel { request_id: 42 }
            );
            assert_eq!(
                cmds[2],
                SystemClientIpcCommand::ReverseRelease {
                    lease_id: 0x1122_3344_5566_7788
                }
            );
            assert_eq!(
                cmds[3],
                SystemClientIpcCommand::ReverseScreenCtl {
                    lease_id: 0x1122_3344_5566_7788,
                    flags: 0x43,
                    max_fps: 60,
                    monitor_idx: 1,
                }
            );
            assert_eq!(
                cmds[4],
                SystemClientIpcCommand::ReverseAction {
                    lease_id: 0x1122_3344_5566_7788,
                    action: 1
                }
            );
            assert_eq!(
                cmds[5],
                SystemClientIpcCommand::ForwardRemoteInput {
                    payload: vec![3, 10, 0, 20, 0]
                }
            );
        }

        // 3. State query + stream subscription (StateJson + VideoH264 + AudioPcm + HostMeta)
        ipc.set_state_json("{\"state\":\"active\",\"mode\":\"input_and_screen\"}".into());
        assert_eq!(
            cli.query_state_json().as_deref(),
            Some("{\"state\":\"active\",\"mode\":\"input_and_screen\"}")
        );

        let mut sub = cli.subscribe_stream().expect("subscribe stream");
        let first_evt = sub
            .read_event()
            .expect("read initial state")
            .expect("initial state event");
        assert_eq!(
            first_evt,
            SystemClientIpcEvent::StateJson(
                "{\"state\":\"active\",\"mode\":\"input_and_screen\"}".into()
            )
        );

        let video_evt = SystemClientIpcEvent::VideoH264 {
            seq: 7,
            width: 2560,
            height: 1440,
            codec: 1,
            keyframe: true,
            data: vec![0, 0, 0, 1, 0x65, 0xAA],
        };
        let audio_evt = SystemClientIpcEvent::AudioPcm {
            seq: 9,
            sample_rate: 48_000,
            channels: 2,
            pcm: vec![1, 2, 3, 4],
        };
        ipc.publish_event(video_evt.clone());
        ipc.publish_event(audio_evt.clone());

        let mut got_events = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && got_events.len() < 2 {
            if let Ok(Some(ev)) = sub.read_event() {
                got_events.push(ev);
            }
        }
        assert_eq!(got_events, vec![video_evt, audio_evt]);
        drop(sub);
        drop(cli);

        // 4. Brute-force rate limiter: 5 bad secrets lock out even valid subsequent attempts!
        for _ in 0..5 {
            let bad = SystemClientIpcClient::new(port, "wrong-ipc-secret".into());
            assert!(!bad.ping(), "wrong secret must be rejected");
        }
        let locked_cli = SystemClientIpcClient::new(port, secret);
        assert!(
            !locked_cli.ping(),
            "port 24814 must reject connections while locked out after 5 auth failures"
        );

        ipc.shutdown();
    }

    #[test]
    fn test_port_derivation_overflow_and_sys_monitor_hub_limits_rollback() {
        // Port derivation must reject overflow & never collide 24813/24814 on 65535
        assert_eq!(try_system_desktop_port(24810), Some(24813));
        assert_eq!(try_system_client_ipc_port(24810), Some(24814));
        assert_eq!(try_system_desktop_port(65531), Some(65534));
        assert_eq!(try_system_client_ipc_port(65531), Some(65535));
        assert_eq!(try_system_desktop_port(65532), None);
        assert_eq!(try_system_client_ipc_port(65532), None);
        assert_ne!(system_desktop_port(65535), system_client_ipc_port(65535));

        // SysMonitorHub rejects out-of-range monitor index & rolls back failed starter cleanly
        let fail_hub = SysMonitorHub::with_starter(Arc::new(|_slot, _prev, _exit| {
            Err("simulated worker spawn failure".into())
        }));
        assert!(fail_hub.subscribe(MAX_SYS_MONITOR_INDEX + 1, 3).is_err());
        assert!(fail_hub.subscribe(0, 3).is_err());
        assert_eq!(fail_hub.active_monitor_count(), 0);

        // Enforce MAX_SYS_MONITOR_SLOTS cap
        let ok_hub = SysMonitorHub::with_starter(Arc::new(|slot, prev, my_exit| {
            thread::Builder::new()
                .spawn(move || {
                    let _guard = SysExitSignalGuard(my_exit);
                    if let Some(p) = prev {
                        p.wait();
                    }
                    while !slot.stop.load(Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(5));
                    }
                })
                .map(|_| ())
                .map_err(|e| e.to_string())
        }));
        let mut subs = Vec::new();
        for i in 0..MAX_SYS_MONITOR_SLOTS as u32 {
            subs.push(ok_hub.subscribe(i, 3).expect("within slot cap"));
        }
        assert!(
            ok_hub.subscribe(MAX_SYS_MONITOR_SLOTS as u32, 3).is_err(),
            "exceeding MAX_SYS_MONITOR_SLOTS must be rejected"
        );
        drop(subs);
        ok_hub.drain_stopped();
        assert_eq!(ok_hub.active_monitor_count(), 0);
    }

    #[test]
    fn test_fragmented_header_read_and_ipc_latest_state_slot_survives_media_flood() {
        // 1. Fragmented 5-byte header (1 byte then delayed 4 bytes) must reassemble without desync
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let writer = thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            s.write_all(&[0xAA]).unwrap();
            s.flush().unwrap();
            thread::sleep(Duration::from_millis(35));
            s.write_all(&[0x01, 0x02, 0x03, 0x04]).unwrap();
            s.flush().unwrap();
        });
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
        let mut hdr = [0u8; 5];
        let got = read_header_idle_safe(
            &mut client,
            &mut hdr,
            Duration::from_millis(20),
            Duration::from_secs(1),
        )
        .expect("reassemble fragmented header");
        assert!(got);
        assert_eq!(hdr, [0xAA, 0x01, 0x02, 0x03, 0x04]);
        let _ = writer.join();

        // 2. 24814 latest-state overwrite slot survives 64-frame video burst on a slow reader
        let secret = "ipc-state-slot-2026".to_string();
        let sec_c = secret.clone();
        let mut ipc = SystemClientIpc::start(0, move || sec_c.clone(), |_| true)
            .expect("start SystemClientIpc");
        let cli = SystemClientIpcClient::new(ipc.local_port(), secret);
        let mut sub = cli.subscribe_stream().expect("subscribe");
        let _ = sub.read_event().expect("initial state");

        for seq in 1..=64u32 {
            ipc.publish_event(SystemClientIpcEvent::VideoH264 {
                seq,
                width: 1920,
                height: 1080,
                codec: 1,
                keyframe: seq == 1,
                data: vec![0, 0, 0, 1, 0x41, seq as u8],
            });
        }
        ipc.set_state_json("{\"state\":\"revoked_final\"}".into());

        let mut saw_final_state = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Ok(Some(SystemClientIpcEvent::StateJson(s))) = sub.read_event()
                && s == "{\"state\":\"revoked_final\"}"
            {
                saw_final_state = true;
                break;
            }
        }
        assert!(
            saw_final_state,
            "latest state JSON must NEVER be dropped when media queue is saturated"
        );
        drop(sub);
        ipc.shutdown();
    }
}
