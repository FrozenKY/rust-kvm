//! NVML dGPU clock floor for NVENC ("Optimus P8 trap" fix).
//!
//! On Optimus laptops the RTX dGPU drives no display, so while it only runs NVENC the driver keeps
//! it parked in `P8` (`210 MHz` graphics / `555 MHz` video clock). Measured on the RTX 3070 Ti
//! Laptop GPU at 2560x1440 while dragging a window:
//!   * P8 (default):           `nv=11.5ms`, end-to-end `enc=19-25ms`, `dwm_skip=50-80` / 5s, 46-70 fps
//!   * floor 1200 MHz (P3/P5): `nv=4.9ms`,  end-to-end `enc=7.8ms`,   `dwm_skip=0`,            every DWM frame
//!
//! The starved encoder throughput dropped ~40% of the 120 Hz desktop frames during drags, so the
//! Viewer showed irregular 1-3 vsync frame holds - perceived as double edges / ghost trails.
//!
//! `GpuClockBoost` raises a graphics clock floor through `nvmlDeviceSetGpuLockedClocks` only while
//! frames are actually being encoded, and resets it after `IDLE_RELEASE` without motion (and on
//! drop), so a static remote screen costs zero extra laptop power.

use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryA(name: *const u8) -> isize;
    fn GetProcAddress(module: isize, proc_name: *const u8) -> *const c_void;
}

const NVML_SUCCESS: i32 = 0;
const NVML_CLOCK_GRAPHICS: u32 = 0;
/// Graphics clock floor that lifts the video (NVENC) clock out of P8 (`1200 MHz gr -> 1050 MHz video`).
const BOOST_MIN_MHZ: u32 = 1200;
/// Release the clock floor once no frame has been encoded for this long.
const IDLE_RELEASE: Duration = Duration::from_secs(4);
const MAX_DEVICES: usize = 4;

type FnInit = unsafe extern "C" fn() -> i32;
type FnShutdown = unsafe extern "C" fn() -> i32;
type FnGetCount = unsafe extern "C" fn(*mut u32) -> i32;
type FnGetHandle = unsafe extern "C" fn(u32, *mut *mut c_void) -> i32;
type FnMaxClock = unsafe extern "C" fn(*mut c_void, u32, *mut u32) -> i32;
type FnSetLocked = unsafe extern "C" fn(*mut c_void, u32, u32) -> i32;
type FnResetLocked = unsafe extern "C" fn(*mut c_void) -> i32;

struct Nvml {
    shutdown: FnShutdown,
    set_locked: FnSetLocked,
    reset_locked: FnResetLocked,
    devices: Vec<(*mut c_void, u32, u32)>, // (handle, floor MHz, max graphics MHz)
}

unsafe impl Send for Nvml {}

impl Nvml {
    /// Load `nvml.dll`, initialise it and enumerate NVIDIA GPUs. `Err` carries a short reason tag.
    fn open() -> Result<Self, String> {
        unsafe {
            let mut dll = LoadLibraryA(b"nvml.dll\0".as_ptr());
            if dll == 0 {
                dll = LoadLibraryA(b"C:\\Program Files\\NVIDIA Corporation\\NVSMI\\nvml.dll\0".as_ptr());
            }
            if dll == 0 {
                return Err("no-nvml".into());
            }
            let sym = |name: &[u8]| GetProcAddress(dll, name.as_ptr());
            let p_init = sym(b"nvmlInit_v2\0");
            let p_shutdown = sym(b"nvmlShutdown\0");
            let p_count = sym(b"nvmlDeviceGetCount_v2\0");
            let p_handle = sym(b"nvmlDeviceGetHandleByIndex_v2\0");
            let p_max = sym(b"nvmlDeviceGetMaxClockInfo\0");
            let p_set = sym(b"nvmlDeviceSetGpuLockedClocks\0");
            let p_reset = sym(b"nvmlDeviceResetGpuLockedClocks\0");
            if [p_init, p_shutdown, p_count, p_handle, p_max, p_set, p_reset]
                .iter()
                .any(|p| p.is_null())
            {
                return Err("nvml-missing-sym".into());
            }
            let init: FnInit = std::mem::transmute(p_init);
            let shutdown: FnShutdown = std::mem::transmute(p_shutdown);
            let get_count: FnGetCount = std::mem::transmute(p_count);
            let get_handle: FnGetHandle = std::mem::transmute(p_handle);
            let max_clock: FnMaxClock = std::mem::transmute(p_max);
            let set_locked: FnSetLocked = std::mem::transmute(p_set);
            let reset_locked: FnResetLocked = std::mem::transmute(p_reset);

            let st = init();
            if st != NVML_SUCCESS {
                return Err(format!("nvml-init={st}"));
            }
            let mut count = 0u32;
            if get_count(&mut count) != NVML_SUCCESS || count == 0 {
                shutdown();
                return Err("nvml-no-gpu".into());
            }
            let mut devices = Vec::new();
            for i in 0..count.min(MAX_DEVICES as u32) {
                let mut h: *mut c_void = std::ptr::null_mut();
                if get_handle(i, &mut h) != NVML_SUCCESS || h.is_null() {
                    continue;
                }
                let mut max_mhz = 0u32;
                if max_clock(h, NVML_CLOCK_GRAPHICS, &mut max_mhz) != NVML_SUCCESS || max_mhz == 0 {
                    continue;
                }
                devices.push((h, BOOST_MIN_MHZ.min(max_mhz), max_mhz));
            }
            if devices.is_empty() {
                shutdown();
                return Err("nvml-no-handle".into());
            }
            Ok(Self {
                shutdown,
                set_locked,
                reset_locked,
                devices,
            })
        }
    }

    fn lock(&self) -> i32 {
        let mut worst = NVML_SUCCESS;
        for &(h, floor, max_mhz) in &self.devices {
            // Only the floor changes P-state behaviour; the ceiling stays at the board's own max.
            let st = unsafe { (self.set_locked)(h, floor, max_mhz) };
            if st != NVML_SUCCESS {
                worst = st;
            }
        }
        worst
    }

    fn reset(&self) -> i32 {
        let mut worst = NVML_SUCCESS;
        for &(h, _, _) in &self.devices {
            let st = unsafe { (self.reset_locked)(h) };
            if st != NVML_SUCCESS {
                worst = st;
            }
        }
        worst
    }
}

impl Drop for Nvml {
    fn drop(&mut self) {
        unsafe {
            (self.shutdown)();
        }
    }
}

/// Activity-driven dGPU clock floor. Call [`GpuClockBoost::activity`] once per encoded frame.
pub struct GpuClockBoost {
    tx: Option<SyncSender<()>>,
    #[cfg_attr(not(test), allow(dead_code))]
    locked: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    pub status: String,
}

impl GpuClockBoost {
    /// Start the boost worker. Always returns a value; `status` reports `clk=nvml` when the clock
    /// floor is controllable, or `clk=off(<reason>)` (no NVIDIA GPU / no admin rights) in which
    /// case `activity()` is a cheap no-op.
    pub fn start() -> Self {
        let nvml = match Nvml::open() {
            Ok(n) => n,
            Err(reason) => return Self::disabled(format!("clk=off({reason})")),
        };
        // Clears any floor left behind by a previous crashed session and proves we have the
        // privilege (NVML_ERROR_NO_PERMISSION = 4 for non-admin processes).
        let st = nvml.reset();
        if st != NVML_SUCCESS {
            return Self::disabled(format!("clk=off(nvml-perm={st})"));
        }
        let floor = nvml.devices[0].1;
        let (tx, rx) = mpsc::sync_channel::<()>(1);
        let locked = Arc::new(AtomicBool::new(false));
        let locked_w = Arc::clone(&locked);
        let worker = thread::Builder::new().name("dgpu-clk-boost".into()).spawn(move || {
            let mut last_activity = Instant::now();
            loop {
                match rx.recv_timeout(Duration::from_millis(500)) {
                    Ok(()) => {
                        last_activity = Instant::now();
                        if !locked_w.load(Ordering::Acquire) && nvml.lock() == NVML_SUCCESS {
                            locked_w.store(true, Ordering::Release);
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        if locked_w.load(Ordering::Acquire) && last_activity.elapsed() >= IDLE_RELEASE {
                            nvml.reset();
                            locked_w.store(false, Ordering::Release);
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
            if locked_w.load(Ordering::Acquire) {
                nvml.reset();
                locked_w.store(false, Ordering::Release);
            }
        });
        match worker {
            Ok(h) => Self {
                tx: Some(tx),
                locked,
                worker: Some(h),
                status: format!("clk=nvml>={floor}MHz"),
            },
            Err(_) => Self::disabled("clk=off(thread)".into()),
        }
    }

    fn disabled(status: String) -> Self {
        Self {
            tx: None,
            locked: Arc::new(AtomicBool::new(false)),
            worker: None,
            status,
        }
    }

    /// Mark one encoded frame. Wakes the worker immediately when the floor is not yet raised;
    /// while locked it only refreshes the idle timer (non-blocking `try_send`).
    pub fn activity(&self) {
        if let Some(ref tx) = self.tx {
            let _ = tx.try_send(());
        }
    }

    #[cfg(test)]
    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Acquire)
    }
}

impl Drop for GpuClockBoost {
    fn drop(&mut self) {
        self.tx = None;
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nvml_probe_and_boost_lifecycle() {
        match Nvml::open() {
            Ok(n) => {
                assert!(!n.devices.is_empty());
                for &(_, floor, max_mhz) in &n.devices {
                    assert!(floor > 0 && floor <= BOOST_MIN_MHZ && floor <= max_mhz);
                }
                println!("[NVML-TEST] devices={} floor={}MHz", n.devices.len(), n.devices[0].1);
            }
            Err(reason) => println!("[NVML-TEST] NVML unavailable on this machine: {reason}"),
        }
        // Lifecycle must be safe with or without admin rights / NVIDIA hardware.
        let boost = GpuClockBoost::start();
        println!("[NVML-TEST] status={}", boost.status);
        assert!(boost.status.starts_with("clk="));
        boost.activity();
        thread::sleep(Duration::from_millis(100));
        if boost.status.starts_with("clk=nvml") {
            assert!(boost.is_locked(), "floor must be raised right after activity");
        } else {
            assert!(!boost.is_locked());
        }
        drop(boost); // must reset the floor & join cleanly
    }
}
