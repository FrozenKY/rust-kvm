//! Zero-dependency Windows Core Audio (WASAPI) System Audio Loopback Capture & Low-Latency Playback.
//!
//! Architecture:
//! - Capture (Laptop): `IMMDeviceEnumerator::GetDefaultAudioEndpoint(eRender, eConsole)` +
//!   `IAudioClient::Initialize(SHARED, LOOPBACK | EVENTCALLBACK)` -> converts ANY system mix format
//!   (`f32`/`i16`/`i24`/`i32`, mono/stereo/5.1/7.1, 44.1/48/96/192 kHz) to 48 kHz 16-bit Stereo PCM
//!   in 5 ms (`240`-frame / `960`-byte) chunks with silence suppression (0 B/s idle) and automatic
//!   default-device hot-switching.
//! - Playback (Desktop): Event-driven WASAPI shared-mode render (`20 ms` buffer) fed by an adaptive
//!   jitter buffer (`25 ms` target) with ±0.4% inaudible clock-drift micro-resampling and 2 ms
//!   clickless fade-in/fade-out ramps — zero pops, zero drift across multi-hour meetings!

#![cfg(windows)]

use std::collections::VecDeque;
use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::mf::{Guid, S_OK, com_release, vtable_fn};
use crate::protocol::{AUDIO_CHANNELS, AUDIO_SAMPLE_RATE, AUDIO_UDP_CHUNK_FRAMES};

const COINIT_MULTITHREADED: u32 = 0x0;
const CLSCTX_ALL: u32 = 0x17;
const E_RENDER: u32 = 0;
const E_CONSOLE: u32 = 0;
const AUDCLNT_SHAREMODE_SHARED: u32 = 0;
const AUDCLNT_STREAMFLAGS_LOOPBACK: u32 = 0x0002_0000;
const AUDCLNT_STREAMFLAGS_EVENTCALLBACK: u32 = 0x0004_0000;
const AUDCLNT_BUFFERFLAGS_SILENT: u32 = 0x0000_0002;
const AUDCLNT_E_DEVICE_INVALIDATED: i32 = 0x8889_0004u32 as i32;
const WAVE_FORMAT_PCM: u16 = 1;
const WAVE_FORMAT_IEEE_FLOAT: u16 = 3;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;

/// Silence threshold in 16-bit PCM (~-72 dBFS); suppresses idle network traffic cleanly.
const SILENCE_PEAK_THRESHOLD: i16 = 8;
/// Consecutive silent 5 ms chunks before pausing transmission (50 * 5ms = 250 ms tail).
const SILENCE_HOLD_CHUNKS: u32 = 50;
/// 100ns units: 20 ms WASAPI shared buffer duration.
const WASAPI_BUFFER_HNS: i64 = 200_000;

/// Desktop adaptive playout ring parameters (at 48 kHz wire rate).
const RING_MAX_FRAMES: usize = 24_000; // 500 ms hard capacity
const RING_PREFILL_FRAMES: usize = 960; // 20 ms cold-start / resume cushion
const RING_TARGET_FRAMES: f64 = 1_200.0; // 25 ms steady-state target
const RING_HIGH_FRAMES: f64 = 1_800.0; // 37.5 ms -> gentle +0.4% speed-up
const RING_LOW_FRAMES: f64 = 600.0; // 12.5 ms -> gentle -0.4% slow-down
const RING_SURGE_TRIM_FRAMES: usize = 4_800; // 100 ms Wi-Fi burst trim ceiling
const FADE_SAMPLES: u32 = 96; // 2 ms clickless fade-in / fade-out ramp

// Verified against Windows SDK 10.0.26100.0 (mmdeviceapi.h, audioclient.h, ksmedia.h)
const CLSID_MM_DEVICE_ENUMERATOR: Guid = Guid {
    data1: 0xBCDE_0395,
    data2: 0xE52F,
    data3: 0x467C,
    data4: [0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E],
};

const IID_IMM_DEVICE_ENUMERATOR: Guid = Guid {
    data1: 0xA956_64D2,
    data2: 0x9614,
    data3: 0x4F35,
    data4: [0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6],
};

const IID_IAUDIO_CLIENT: Guid = Guid {
    data1: 0x1CB9_AD4C,
    data2: 0xDBFA,
    data3: 0x4C32,
    data4: [0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2],
};

const IID_IAUDIO_RENDER_CLIENT: Guid = Guid {
    data1: 0xF294_ACFC,
    data2: 0x3146,
    data3: 0x4483,
    data4: [0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2],
};

const IID_IAUDIO_CAPTURE_CLIENT: Guid = Guid {
    data1: 0xC8AD_BD64,
    data2: 0xE71E,
    data3: 0x48A0,
    data4: [0xA4, 0xDE, 0x18, 0x5C, 0x39, 0x5C, 0xD3, 0x17],
};

const KSDATAFORMAT_SUBTYPE_PCM: Guid = Guid {
    data1: 0x0000_0001,
    data2: 0x0000,
    data3: 0x0010,
    data4: [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
};

const KSDATAFORMAT_SUBTYPE_IEEE_FLOAT: Guid = Guid {
    data1: 0x0000_0003,
    data2: 0x0000,
    data3: 0x0010,
    data4: [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
};

const IID_IAUDIO_ENDPOINT_VOLUME: Guid = Guid {
    data1: 0x5CDF_2C82,
    data2: 0x841E,
    data3: 0x4546,
    data4: [0x97, 0x22, 0x0C, 0xF7, 0x40, 0x78, 0x22, 0x9A],
};

const IID_IUNKNOWN: Guid = Guid {
    data1: 0x0000_0000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

const IID_IAGILE_OBJECT: Guid = Guid {
    data1: 0x94EA_2B94,
    data2: 0xE9CC,
    data3: 0x49E0,
    data4: [0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90],
};

const IID_IACTIVATE_AUDIO_INTERFACE_COMPLETION_HANDLER: Guid = Guid {
    data1: 0x41D9_49AB,
    data2: 0x9862,
    data3: 0x444A,
    data4: [0x80, 0xF6, 0xC2, 0x61, 0x33, 0x4D, 0xA5, 0xEB],
};

const AUDIO_MUTED_FLAG_PATH: &str = r"C:\ProgramData\RustKVM\audio_muted.flag";
const VT_BLOB: u16 = 65;
const AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK: u32 = 1;
const PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE: u32 = 1;

#[repr(C)]
struct AudioClientActivationParams {
    activation_type: u32,
    target_process_id: u32,
    process_loopback_mode: u32,
}

#[repr(C)]
struct PropVariantBlob {
    vt: u16,
    w_reserved1: u16,
    w_reserved2: u16,
    w_reserved3: u16,
    cb_size: u32,
    _pad: u32,
    p_blob_data: *mut u8,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct WaveFormatEx {
    format_tag: u16,
    channels: u16,
    samples_per_sec: u32,
    avg_bytes_per_sec: u32,
    block_align: u16,
    bits_per_sample: u16,
    cb_size: u16,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct WaveFormatExtensible {
    format: WaveFormatEx,
    valid_bits_per_sample: u16,
    channel_mask: u32,
    sub_format: Guid,
}

const _: () = {
    assert!(size_of::<WaveFormatEx>() == 18);
    assert!(size_of::<WaveFormatExtensible>() == 40);
};

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoInitializeEx(pv_reserved: *mut c_void, dw_coinit: u32) -> i32;
    fn CoUninitialize();
    fn CoCreateInstance(
        rclsid: *const Guid,
        punk_outer: *mut c_void,
        dw_cls_context: u32,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32;
    fn CoTaskMemFree(pv: *mut c_void);
}

#[link(name = "mmdevapi")]
unsafe extern "system" {
    fn ActivateAudioInterfaceAsync(
        device_interface_path: *const u16,
        riid: *const Guid,
        activation_params: *mut PropVariantBlob,
        completion_handler: *mut c_void,
        activation_operation: *mut *mut c_void,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcessId() -> u32;
    fn CreateEventW(
        lp_event_attributes: *const c_void,
        b_manual_reset: i32,
        b_initial_state: i32,
        lp_name: *const u16,
    ) -> isize;
    fn SetEvent(h_event: isize) -> i32;
    fn WaitForSingleObject(h_handle: isize, dw_milliseconds: u32) -> u32;
    fn CloseHandle(h_object: isize) -> i32;
}

struct ComGuard {
    uninit: bool,
}

impl ComGuard {
    fn init_mta() -> Self {
        let hr = unsafe { CoInitializeEx(null_mut(), COINIT_MULTITHREADED) };
        // S_OK (0) or S_FALSE (1) both require a matching CoUninitialize; RPC_E_CHANGED_MODE does not.
        Self {
            uninit: hr == 0 || hr == 1,
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.uninit {
            unsafe { CoUninitialize() };
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MixFormat {
    pub sample_rate: u32,
    pub channels: u16,
    pub bits_per_sample: u16,
    pub block_align: u16,
    pub is_float: bool,
}

impl MixFormat {
    unsafe fn parse(ptr: *const WaveFormatEx) -> Option<Self> {
        if ptr.is_null() {
            return None;
        }
        let wf = unsafe { std::ptr::read_unaligned(ptr) };
        let tag = wf.format_tag;
        let channels = wf.channels;
        let sample_rate = wf.samples_per_sec;
        let bits = wf.bits_per_sample;
        let align = wf.block_align;
        if channels == 0 || sample_rate < 8_000 || sample_rate > 384_000 || align == 0 {
            return None;
        }
        let is_float = match tag {
            WAVE_FORMAT_IEEE_FLOAT => true,
            WAVE_FORMAT_PCM => false,
            WAVE_FORMAT_EXTENSIBLE => {
                if wf.cb_size < 22 {
                    return None;
                }
                let ext = unsafe { std::ptr::read_unaligned(ptr.cast::<WaveFormatExtensible>()) };
                let sub = ext.sub_format;
                if sub == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT {
                    true
                } else if sub == KSDATAFORMAT_SUBTYPE_PCM {
                    false
                } else {
                    return None;
                }
            }
            _ => return None,
        };
        if is_float && bits != 32 {
            return None;
        }
        if !is_float && !matches!(bits, 16 | 24 | 32) {
            return None;
        }
        Some(Self {
            sample_rate,
            channels,
            bits_per_sample: bits,
            block_align: align,
            is_float,
        })
    }

    pub fn summary(&self) -> String {
        let kind = if self.is_float {
            "f32"
        } else {
            match self.bits_per_sample {
                16 => "i16",
                24 => "i24",
                _ => "i32",
            }
        };
        format!("{}Hz {}ch {kind}", self.sample_rate, self.channels)
    }
}

/// Read one sample at channel `ch` from a single interleaved WASAPI audio frame as normalized `f32` in `[-1.0, 1.0]`.
#[inline]
fn read_sample_f32(frame: &[u8], ch: usize, fmt: MixFormat) -> f32 {
    let bps = (fmt.bits_per_sample / 8) as usize;
    let off = ch * bps;
    if off + bps > frame.len() {
        return 0.0;
    }
    if fmt.is_float {
        f32::from_le_bytes([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]])
    } else {
        match fmt.bits_per_sample {
            16 => {
                let s = i16::from_le_bytes([frame[off], frame[off + 1]]);
                s as f32 / 32768.0
            }
            24 => {
                let raw = (frame[off] as i32)
                    | ((frame[off + 1] as i32) << 8)
                    | ((frame[off + 2] as i8 as i32) << 16);
                raw as f32 / 8_388_608.0
            }
            32 => {
                let s = i32::from_le_bytes([
                    frame[off],
                    frame[off + 1],
                    frame[off + 2],
                    frame[off + 3],
                ]);
                s as f32 / 2_147_483_648.0
            }
            _ => 0.0,
        }
    }
}

/// Convert any channel layout (mono, stereo, 4.0, 5.1, 7.1) to a normalized stereo `(l, r)` pair.
#[inline]
fn frame_to_stereo_f32(frame: &[u8], fmt: MixFormat) -> (f32, f32) {
    let ch = fmt.channels as usize;
    if ch == 1 {
        let m = read_sample_f32(frame, 0, fmt);
        return (m, m);
    }
    let mut l = read_sample_f32(frame, 0, fmt);
    let mut r = read_sample_f32(frame, 1, fmt);
    if ch >= 6 {
        // Standard Windows channel order: 0=FL, 1=FR, 2=FC, 3=LFE, 4=BL, 5=BR, 6=SL, 7=SR
        let fc = read_sample_f32(frame, 2, fmt) * 0.7071;
        let bl = read_sample_f32(frame, 4, fmt) * 0.7071;
        let br = read_sample_f32(frame, 5, fmt) * 0.7071;
        l += fc + bl;
        r += fc + br;
        if ch >= 8 {
            l += read_sample_f32(frame, 6, fmt) * 0.7071;
            r += read_sample_f32(frame, 7, fmt) * 0.7071;
        }
        // Soft headroom scale so surround downmix never clips
        l *= 0.7;
        r *= 0.7;
    } else if ch == 4 {
        l = (l + read_sample_f32(frame, 2, fmt) * 0.7071) * 0.8;
        r = (r + read_sample_f32(frame, 3, fmt) * 0.7071) * 0.8;
    }
    (l.clamp(-1.0, 1.0), r.clamp(-1.0, 1.0))
}

#[inline]
fn f32_to_i16(v: f32) -> i16 {
    (v.clamp(-1.0, 1.0) * 32767.0).round() as i16
}

/// Continuous-phase linear stereo resampler (`src_rate -> 48_000 Hz` stereo `i16` LE wire bytes).
pub struct CaptureResampler {
    src_rate: u32,
    dst_rate: u32,
    phase: f64,
    prev: (f32, f32),
    has_prev: bool,
}

impl CaptureResampler {
    pub fn new(src_rate: u32, dst_rate: u32) -> Self {
        Self {
            src_rate: src_rate.max(8_000),
            dst_rate: dst_rate.max(8_000),
            phase: 0.0,
            prev: (0.0, 0.0),
            has_prev: false,
        }
    }

    pub fn push_frames(
        &mut self,
        raw: &[u8],
        frames: usize,
        fmt: MixFormat,
        silent: bool,
        out_pcm_bytes: &mut Vec<u8>,
    ) {
        if frames == 0 {
            return;
        }
        let stride = fmt.block_align as usize;
        if self.src_rate == self.dst_rate {
            out_pcm_bytes.reserve(frames * 4);
            if silent {
                out_pcm_bytes.resize(out_pcm_bytes.len() + frames * 4, 0);
                self.prev = (0.0, 0.0);
                self.has_prev = true;
                return;
            }
            for i in 0..frames {
                let start = i * stride;
                if start + stride > raw.len() {
                    break;
                }
                let (l, r) = frame_to_stereo_f32(&raw[start..start + stride], fmt);
                out_pcm_bytes.extend_from_slice(&f32_to_i16(l).to_le_bytes());
                out_pcm_bytes.extend_from_slice(&f32_to_i16(r).to_le_bytes());
                self.prev = (l, r);
            }
            self.has_prev = true;
            return;
        }

        // General continuous-phase linear resampler (handles 44.1 kHz / 96 kHz / 192 kHz -> 48 kHz)
        let step = self.src_rate as f64 / self.dst_rate as f64;
        let get_sample = |idx: usize| -> (f32, f32) {
            if silent {
                return (0.0, 0.0);
            }
            let start = idx * stride;
            if start + stride <= raw.len() {
                frame_to_stereo_f32(&raw[start..start + stride], fmt)
            } else {
                (0.0, 0.0)
            }
        };

        if !self.has_prev {
            self.prev = get_sample(0);
            self.has_prev = true;
        }

        // Virtual timeline: index 0 is `self.prev`, indices 1..=frames are `raw[0..frames]`.
        let total = frames as f64;
        let mut pos = self.phase;
        while pos < total {
            let i0 = pos.floor() as usize;
            let frac = (pos - i0 as f64) as f32;
            let s0 = if i0 == 0 { self.prev } else { get_sample(i0 - 1) };
            let s1 = get_sample(i0.min(frames - 1));
            let l = s0.0 + (s1.0 - s0.0) * frac;
            let r = s0.1 + (s1.1 - s0.1) * frac;
            out_pcm_bytes.extend_from_slice(&f32_to_i16(l).to_le_bytes());
            out_pcm_bytes.extend_from_slice(&f32_to_i16(r).to_le_bytes());
            pos += step;
        }
        self.phase = pos - total;
        self.prev = get_sample(frames - 1);
    }
}

/// Query the default render endpoint and its Windows device ID string.
unsafe fn open_default_render_device() -> Option<(*mut c_void, *mut c_void, String)> {
    unsafe {
        let mut enumerator: *mut c_void = null_mut();
        let hr = CoCreateInstance(
            &CLSID_MM_DEVICE_ENUMERATOR,
            null_mut(),
            CLSCTX_ALL,
            &IID_IMM_DEVICE_ENUMERATOR,
            &mut enumerator,
        );
        if hr != S_OK || enumerator.is_null() {
            return None;
        }
        // IMMDeviceEnumerator::GetDefaultAudioEndpoint = slot 4
        let get_def: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(vtable_fn(enumerator, 4));
        let mut device: *mut c_void = null_mut();
        if get_def(enumerator, E_RENDER, E_CONSOLE, &mut device) != S_OK || device.is_null() {
            com_release(enumerator);
            return None;
        }
        let id = read_device_id(device);
        Some((enumerator, device, id))
    }
}

unsafe fn query_default_render_device_id(enumerator: *mut c_void) -> Option<String> {
    if enumerator.is_null() {
        return None;
    }
    unsafe {
        let get_def: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(vtable_fn(enumerator, 4));
        let mut device: *mut c_void = null_mut();
        if get_def(enumerator, E_RENDER, E_CONSOLE, &mut device) != S_OK || device.is_null() {
            return None;
        }
        let id = read_device_id(device);
        com_release(device);
        Some(id)
    }
}

unsafe fn read_device_id(device: *mut c_void) -> String {
    unsafe {
        // IMMDevice::GetId = slot 5
        let get_id: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32 =
            std::mem::transmute(vtable_fn(device, 5));
        let mut ptr: *mut u16 = null_mut();
        if get_id(device, &mut ptr) != S_OK || ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while len < 1024 && *ptr.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
        CoTaskMemFree(ptr.cast::<c_void>());
        s
    }
}

// ======================= Laptop: Pre-Mute Process-Loopback & Speaker Mute Guard =======================

#[repr(C)]
struct ActivateHandlerVtbl {
    qi: unsafe extern "system" fn(*mut ActivateHandler, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut ActivateHandler) -> u32,
    release: unsafe extern "system" fn(*mut ActivateHandler) -> u32,
    activate_completed: unsafe extern "system" fn(*mut ActivateHandler, *mut c_void) -> i32,
}

#[repr(C)]
struct ActivateHandler {
    vtbl: *const ActivateHandlerVtbl,
    refs: AtomicU32,
    done_ev: AtomicIsize,
}

unsafe extern "system" fn ah_qi(
    this: *mut ActivateHandler,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> i32 {
    if riid.is_null() || out.is_null() {
        return 0x8000_4003u32 as i32; // E_POINTER
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN
        || g == IID_IAGILE_OBJECT
        || g == IID_IACTIVATE_AUDIO_INTERFACE_COMPLETION_HANDLER
    {
        unsafe {
            (*this).refs.fetch_add(1, Ordering::Relaxed);
            *out = this.cast();
        }
        S_OK
    } else {
        unsafe {
            *out = null_mut();
        }
        0x8000_4002u32 as i32 // E_NOINTERFACE
    }
}

unsafe extern "system" fn ah_add_ref(this: *mut ActivateHandler) -> u32 {
    unsafe { (*this).refs.fetch_add(1, Ordering::Relaxed) + 1 }
}

unsafe extern "system" fn ah_release(this: *mut ActivateHandler) -> u32 {
    let prev = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        let _ = unsafe { Box::from_raw(this) };
    }
    prev.saturating_sub(1)
}

unsafe extern "system" fn ah_completed(this: *mut ActivateHandler, _op: *mut c_void) -> i32 {
    let ev = unsafe { (*this).done_ev.load(Ordering::Acquire) };
    if ev != 0 {
        unsafe {
            let _ = SetEvent(ev);
        }
    }
    S_OK
}

static ACTIVATE_HANDLER_VTBL: ActivateHandlerVtbl = ActivateHandlerVtbl {
    qi: ah_qi,
    add_ref: ah_add_ref,
    release: ah_release,
    activate_completed: ah_completed,
};

unsafe fn open_device_by_id_or_default(
    enumerator: *mut c_void,
    dev_id: Option<&str>,
) -> Option<(*mut c_void, String)> {
    unsafe {
        if let Some(id) = dev_id
            && !id.is_empty()
        {
            // IMMDeviceEnumerator::GetDevice = slot 5
            let get_dev: unsafe extern "system" fn(*mut c_void, *const u16, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(enumerator, 5));
            let wide: Vec<u16> = id.encode_utf16().chain(std::iter::once(0)).collect();
            let mut dev: *mut c_void = null_mut();
            if get_dev(enumerator, wide.as_ptr(), &mut dev) == S_OK && !dev.is_null() {
                return Some((dev, id.to_string()));
            }
        }
        let get_def: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(vtable_fn(enumerator, 4));
        let mut dev: *mut c_void = null_mut();
        if get_def(enumerator, E_RENDER, E_CONSOLE, &mut dev) == S_OK && !dev.is_null() {
            let id = read_device_id(dev);
            return Some((dev, id));
        }
        None
    }
}

unsafe fn set_device_endpoint_mute(dev: *mut c_void, mute: bool) -> Option<bool> {
    unsafe {
        let activate: unsafe extern "system" fn(
            *mut c_void,
            *const Guid,
            u32,
            *mut c_void,
            *mut *mut c_void,
        ) -> i32 = std::mem::transmute(vtable_fn(dev, 3));
        let mut epv: *mut c_void = null_mut();
        if activate(dev, &IID_IAUDIO_ENDPOINT_VOLUME, CLSCTX_ALL, null_mut(), &mut epv) != S_OK
            || epv.is_null()
        {
            return None;
        }
        // IAudioEndpointVolume: SetMute = slot 14, GetMute = slot 15
        let set_mute: unsafe extern "system" fn(*mut c_void, i32, *const Guid) -> i32 =
            std::mem::transmute(vtable_fn(epv, 14));
        let get_mute: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
            std::mem::transmute(vtable_fn(epv, 15));
        let mut prev_mute: i32 = 0;
        let ok = get_mute(epv, &mut prev_mute) == S_OK;
        let was_muted = prev_mute != 0;
        if ok && was_muted != mute {
            let _ = set_mute(epv, i32::from(mute), null());
        }
        com_release(epv);
        if ok { Some(was_muted) } else { None }
    }
}

fn write_audio_muted_flag(dev_id: &str) {
    if let Some(parent) = std::path::Path::new(AUDIO_MUTED_FLAG_PATH).parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(AUDIO_MUTED_FLAG_PATH, dev_id);
}

fn clear_audio_muted_flag() {
    let _ = fs::remove_file(AUDIO_MUTED_FLAG_PATH);
}

/// Crash-safety startup recovery: if a previous Laptop agent crashed while speakers were muted for
/// Remote Desktop, immediately unmute the saved endpoint and remove `audio_muted.flag`.
pub fn recover_laptop_audio_mute_if_dirty() {
    let Ok(saved_id) = fs::read_to_string(AUDIO_MUTED_FLAG_PATH) else {
        return;
    };
    let _com = ComGuard::init_mta();
    unsafe {
        let mut enumerator: *mut c_void = null_mut();
        if CoCreateInstance(
            &CLSID_MM_DEVICE_ENUMERATOR,
            null_mut(),
            CLSCTX_ALL,
            &IID_IMM_DEVICE_ENUMERATOR,
            &mut enumerator,
        ) == S_OK
            && !enumerator.is_null()
        {
            let trimmed = saved_id.trim();
            if let Some((dev, _)) = open_device_by_id_or_default(
                enumerator,
                if trimmed.is_empty() { None } else { Some(trimmed) },
            ) {
                let _ = set_device_endpoint_mute(dev, false);
                com_release(dev);
            }
            com_release(enumerator);
        }
    }
    clear_audio_muted_flag();
}

/// Automatically mutes the Laptop's physical speakers while Remote Desktop is active (audio plays
/// ONLY on Desktop!), handles default output device switches cleanly, and restores exact original
/// mute state on close, disconnect, or Drop.
struct LaptopMuteGuard {
    muted_device_id: Option<String>,
    engaged: bool,
    last_dev_check: Instant,
}

impl LaptopMuteGuard {
    fn new() -> Self {
        Self {
            muted_device_id: None,
            engaged: false,
            last_dev_check: Instant::now() - Duration::from_secs(5),
        }
    }

    fn ensure_engaged<L: FnMut(String)>(&mut self, on_log: &mut L) {
        if self.engaged {
            if self.last_dev_check.elapsed() >= Duration::from_millis(1500) {
                self.last_dev_check = Instant::now();
                self.check_device_switch(on_log);
            }
            return;
        }
        self.engaged = true;
        self.last_dev_check = Instant::now();
        unsafe {
            let Some((enumerator, dev, dev_id)) = open_default_render_device() else {
                return;
            };
            let was_muted = set_device_endpoint_mute(dev, true);
            com_release(dev);
            com_release(enumerator);
            if was_muted == Some(false) {
                self.muted_device_id = Some(dev_id.clone());
                write_audio_muted_flag(&dev_id);
                on_log(
                    "[Audio] Muted Laptop speakers while Remote Desktop is open (audio plays on Desktop only)."
                        .into(),
                );
            }
        }
    }

    fn check_device_switch<L: FnMut(String)>(&mut self, on_log: &mut L) {
        unsafe {
            let Some((enumerator, dev, cur_id)) = open_default_render_device() else {
                return;
            };
            let changed = match self.muted_device_id.as_deref() {
                Some(old_id) => !cur_id.is_empty() && cur_id != old_id,
                None => false,
            };
            if changed {
                if let Some(old_id) = self.muted_device_id.take()
                    && let Some((old_dev, _)) = open_device_by_id_or_default(enumerator, Some(&old_id))
                {
                    let _ = set_device_endpoint_mute(old_dev, false);
                    com_release(old_dev);
                }
                if set_device_endpoint_mute(dev, true) == Some(false) {
                    self.muted_device_id = Some(cur_id.clone());
                    write_audio_muted_flag(&cur_id);
                    on_log("[Audio] Laptop playback device switched — muted new speaker endpoint.".into());
                } else {
                    clear_audio_muted_flag();
                }
            }
            com_release(dev);
            com_release(enumerator);
        }
    }

    fn restore<L: FnMut(String)>(&mut self, on_log: &mut L) {
        if !self.engaged && self.muted_device_id.is_none() {
            return;
        }
        self.engaged = false;
        if let Some(dev_id) = self.muted_device_id.take() {
            unsafe {
                let mut enumerator: *mut c_void = null_mut();
                if CoCreateInstance(
                    &CLSID_MM_DEVICE_ENUMERATOR,
                    null_mut(),
                    CLSCTX_ALL,
                    &IID_IMM_DEVICE_ENUMERATOR,
                    &mut enumerator,
                ) == S_OK
                    && !enumerator.is_null()
                {
                    if let Some((dev, _)) = open_device_by_id_or_default(enumerator, Some(&dev_id)) {
                        let _ = set_device_endpoint_mute(dev, false);
                        com_release(dev);
                    }
                    com_release(enumerator);
                }
            }
            clear_audio_muted_flag();
            on_log("[Audio] Restored Laptop speakers after Remote Desktop closed.".into());
        }
    }
}

impl Drop for LaptopMuteGuard {
    fn drop(&mut self) {
        let mut noop = |_: String| {};
        self.restore(&mut noop);
    }
}

struct LoopbackSession {
    enumerator: *mut c_void,
    device: *mut c_void,
    client: *mut c_void,
    capture: *mut c_void,
    event: isize,
    device_id: String,
    is_process_loopback: bool,
    fmt: MixFormat,
}

impl LoopbackSession {
    /// Open Windows 10 2004+ / Windows 11 Process-Exclude Loopback (`VAD\Process_Loopback`),
    /// capturing clean pre-endpoint-mute, pre-APO 48 kHz 16-bit stereo system audio directly
    /// (works even when Laptop speakers are hardware-muted OR software-muted!).
    /// Automatically falls back to classic default-endpoint WASAPI loopback on older Windows builds.
    unsafe fn open() -> Result<Self, String> {
        if let Ok(proc_lb) = unsafe { Self::open_process_loopback() } {
            return Ok(proc_lb);
        }
        unsafe { Self::open_endpoint_loopback() }
    }

    unsafe fn open_process_loopback() -> Result<Self, String> {
        unsafe {
            let mut ap = AudioClientActivationParams {
                activation_type: AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK,
                target_process_id: GetCurrentProcessId(),
                process_loopback_mode: PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE,
            };
            let mut pv = PropVariantBlob {
                vt: VT_BLOB,
                w_reserved1: 0,
                w_reserved2: 0,
                w_reserved3: 0,
                cb_size: size_of::<AudioClientActivationParams>() as u32,
                _pad: 0,
                p_blob_data: (&mut ap as *mut AudioClientActivationParams).cast(),
            };
            let ev_act = CreateEventW(null(), 0, 0, null());
            if ev_act == 0 {
                return Err("CreateEventW failed".into());
            }
            let handler = Box::into_raw(Box::new(ActivateHandler {
                vtbl: &ACTIVATE_HANDLER_VTBL,
                refs: AtomicU32::new(1),
                done_ev: AtomicIsize::new(ev_act),
            }));
            let vad_path: Vec<u16> = "VAD\\Process_Loopback\0".encode_utf16().collect();
            let mut op: *mut c_void = null_mut();
            let hr_aa = ActivateAudioInterfaceAsync(
                vad_path.as_ptr(),
                &IID_IAUDIO_CLIENT,
                &mut pv,
                handler.cast(),
                &mut op,
            );
            if hr_aa != S_OK || op.is_null() {
                ah_release(handler);
                let _ = CloseHandle(ev_act);
                return Err(format!("ActivateAudioInterfaceAsync failed hr=0x{:08X}", hr_aa as u32));
            }

            let wait_res = WaitForSingleObject(ev_act, 3000);
            let mut act_hr: i32 = -1;
            let mut client: *mut c_void = null_mut();
            if wait_res == 0 {
                // IActivateAudioInterfaceAsyncOperation::GetActivateResult = slot 3
                let get_res: unsafe extern "system" fn(
                    *mut c_void,
                    *mut i32,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(vtable_fn(op, 3));
                let _ = get_res(op, &mut act_hr, &mut client);
            }
            com_release(op);
            (*handler).done_ev.store(0, Ordering::Release);
            ah_release(handler);
            let _ = CloseHandle(ev_act);

            if act_hr != S_OK || client.is_null() {
                com_release(client);
                return Err(format!("ProcessLoopback activate failed hr=0x{:08X}", act_hr as u32));
            }

            let wf = WaveFormatEx {
                format_tag: WAVE_FORMAT_PCM,
                channels: AUDIO_CHANNELS,
                samples_per_sec: AUDIO_SAMPLE_RATE,
                avg_bytes_per_sec: AUDIO_SAMPLE_RATE * (AUDIO_CHANNELS as u32) * 2,
                block_align: AUDIO_CHANNELS * 2,
                bits_per_sample: 16,
                cb_size: 0,
            };
            let init_fn: unsafe extern "system" fn(
                *mut c_void,
                u32,
                u32,
                i64,
                i64,
                *const WaveFormatEx,
                *const Guid,
            ) -> i32 = std::mem::transmute(vtable_fn(client, 3));

            let mut event: isize = 0;
            let mut hr_init = init_fn(
                client,
                AUDCLNT_SHAREMODE_SHARED,
                AUDCLNT_STREAMFLAGS_LOOPBACK | AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                WASAPI_BUFFER_HNS,
                0,
                &wf,
                null(),
            );
            if hr_init == S_OK {
                event = CreateEventW(null(), 0, 0, null());
                if event != 0 {
                    let set_ev: unsafe extern "system" fn(*mut c_void, isize) -> i32 =
                        std::mem::transmute(vtable_fn(client, 13));
                    if set_ev(client, event) != S_OK {
                        let _ = CloseHandle(event);
                        event = 0;
                    }
                }
            } else {
                hr_init = init_fn(
                    client,
                    AUDCLNT_SHAREMODE_SHARED,
                    AUDCLNT_STREAMFLAGS_LOOPBACK,
                    WASAPI_BUFFER_HNS,
                    0,
                    &wf,
                    null(),
                );
            }
            if hr_init != S_OK {
                if event != 0 {
                    let _ = CloseHandle(event);
                }
                com_release(client);
                return Err(format!("ProcessLoopback Initialize failed hr=0x{:08X}", hr_init as u32));
            }

            let get_svc: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(client, 14));
            let mut capture: *mut c_void = null_mut();
            let hr_svc = get_svc(client, &IID_IAUDIO_CAPTURE_CLIENT, &mut capture);
            if hr_svc != S_OK || capture.is_null() {
                if event != 0 {
                    let _ = CloseHandle(event);
                }
                com_release(client);
                return Err(format!("ProcessLoopback GetService failed hr=0x{:08X}", hr_svc as u32));
            }

            let start_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(client, 10));
            let hr_start = start_fn(client);
            if hr_start != S_OK {
                com_release(capture);
                if event != 0 {
                    let _ = CloseHandle(event);
                }
                com_release(client);
                return Err(format!("ProcessLoopback Start failed hr=0x{:08X}", hr_start as u32));
            }

            Ok(Self {
                enumerator: null_mut(),
                device: null_mut(),
                client,
                capture,
                event,
                device_id: String::new(),
                is_process_loopback: true,
                fmt: MixFormat {
                    sample_rate: AUDIO_SAMPLE_RATE,
                    channels: AUDIO_CHANNELS,
                    bits_per_sample: 16,
                    block_align: AUDIO_CHANNELS * 2,
                    is_float: false,
                },
            })
        }
    }

    unsafe fn open_endpoint_loopback() -> Result<Self, String> {
        unsafe {
            let (enumerator, device, device_id) = open_default_render_device()
                .ok_or_else(|| "no active Windows audio playback device".to_string())?;

            // IMMDevice::Activate = slot 3
            let activate: unsafe extern "system" fn(
                *mut c_void,
                *const Guid,
                u32,
                *mut c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(device, 3));
            let mut client: *mut c_void = null_mut();
            let hr_act = activate(device, &IID_IAUDIO_CLIENT, CLSCTX_ALL, null_mut(), &mut client);
            if hr_act != S_OK || client.is_null() {
                com_release(device);
                com_release(enumerator);
                return Err(format!("IMMDevice::Activate failed hr=0x{:08X}", hr_act as u32));
            }

            // IAudioClient::GetMixFormat = slot 8
            let get_mix: unsafe extern "system" fn(*mut c_void, *mut *mut WaveFormatEx) -> i32 =
                std::mem::transmute(vtable_fn(client, 8));
            let mut wf_ptr: *mut WaveFormatEx = null_mut();
            let hr_fmt = get_mix(client, &mut wf_ptr);
            if hr_fmt != S_OK || wf_ptr.is_null() {
                com_release(client);
                com_release(device);
                com_release(enumerator);
                return Err(format!("GetMixFormat failed hr=0x{:08X}", hr_fmt as u32));
            }
            let Some(fmt) = MixFormat::parse(wf_ptr) else {
                CoTaskMemFree(wf_ptr.cast::<c_void>());
                com_release(client);
                com_release(device);
                com_release(enumerator);
                return Err("unsupported WASAPI loopback mix format".to_string());
            };

            // IAudioClient::Initialize = slot 3
            let init_fn: unsafe extern "system" fn(
                *mut c_void,
                u32,
                u32,
                i64,
                i64,
                *const WaveFormatEx,
                *const Guid,
            ) -> i32 = std::mem::transmute(vtable_fn(client, 3));

            let mut event: isize = 0;
            let mut hr_init = init_fn(
                client,
                AUDCLNT_SHAREMODE_SHARED,
                AUDCLNT_STREAMFLAGS_LOOPBACK | AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                WASAPI_BUFFER_HNS,
                0,
                wf_ptr,
                null(),
            );
            if hr_init == S_OK {
                event = CreateEventW(null(), 0, 0, null());
                if event != 0 {
                    // IAudioClient::SetEventHandle = slot 13
                    let set_ev: unsafe extern "system" fn(*mut c_void, isize) -> i32 =
                        std::mem::transmute(vtable_fn(client, 13));
                    if set_ev(client, event) != S_OK {
                        let _ = CloseHandle(event);
                        event = 0;
                    }
                }
            } else {
                // Fallback for virtual drivers that reject EVENTCALLBACK + LOOPBACK
                hr_init = init_fn(
                    client,
                    AUDCLNT_SHAREMODE_SHARED,
                    AUDCLNT_STREAMFLAGS_LOOPBACK,
                    WASAPI_BUFFER_HNS,
                    0,
                    wf_ptr,
                    null(),
                );
            }
            CoTaskMemFree(wf_ptr.cast::<c_void>());

            if hr_init != S_OK {
                if event != 0 {
                    let _ = CloseHandle(event);
                }
                com_release(client);
                com_release(device);
                com_release(enumerator);
                return Err(format!("IAudioClient::Initialize(LOOPBACK) failed hr=0x{:08X}", hr_init as u32));
            }

            // IAudioClient::GetService = slot 14
            let get_svc: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(client, 14));
            let mut capture: *mut c_void = null_mut();
            let hr_svc = get_svc(client, &IID_IAUDIO_CAPTURE_CLIENT, &mut capture);
            if hr_svc != S_OK || capture.is_null() {
                if event != 0 {
                    let _ = CloseHandle(event);
                }
                com_release(client);
                com_release(device);
                com_release(enumerator);
                return Err(format!("GetService(IAudioCaptureClient) failed hr=0x{:08X}", hr_svc as u32));
            }

            // IAudioClient::Start = slot 10
            let start_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(client, 10));
            let hr_start = start_fn(client);
            if hr_start != S_OK {
                com_release(capture);
                if event != 0 {
                    let _ = CloseHandle(event);
                }
                com_release(client);
                com_release(device);
                com_release(enumerator);
                return Err(format!("IAudioClient::Start failed hr=0x{:08X}", hr_start as u32));
            }

            Ok(Self {
                enumerator,
                device,
                client,
                capture,
                event,
                device_id,
                is_process_loopback: false,
                fmt,
            })
        }
    }

    /// Wait up to `ms` for the next loopback packet (event-driven when available).
    fn wait_packet(&self, ms: u32) {
        if self.event != 0 {
            unsafe {
                let _ = WaitForSingleObject(self.event, ms);
            }
        } else {
            thread::sleep(Duration::from_millis(ms.min(5) as u64));
        }
    }

    fn device_changed(&self) -> bool {
        if self.is_process_loopback || self.device_id.is_empty() {
            return false;
        }
        unsafe {
            query_default_render_device_id(self.enumerator)
                .map(|cur| !cur.is_empty() && cur != self.device_id)
                .unwrap_or(false)
        }
    }

    /// Drain all pending WASAPI loopback packets into `resampler` -> `pcm_queue`.
    /// Returns `Err(hr)` on device invalidation / loss.
    unsafe fn drain_into(
        &self,
        resampler: &mut CaptureResampler,
        pcm_queue: &mut Vec<u8>,
    ) -> Result<usize, i32> {
        unsafe {
            // IAudioCaptureClient: GetBuffer = 3, ReleaseBuffer = 4, GetNextPacketSize = 5
            let get_next: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
                std::mem::transmute(vtable_fn(self.capture, 5));
            let get_buf: unsafe extern "system" fn(
                *mut c_void,
                *mut *mut u8,
                *mut u32,
                *mut u32,
                *mut u64,
                *mut u64,
            ) -> i32 = std::mem::transmute(vtable_fn(self.capture, 3));
            let rel_buf: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
                std::mem::transmute(vtable_fn(self.capture, 4));

            let mut total_frames = 0usize;
            for _ in 0..32 {
                let mut pkt_frames: u32 = 0;
                let hr_n = get_next(self.capture, &mut pkt_frames);
                if hr_n != S_OK {
                    return Err(hr_n);
                }
                if pkt_frames == 0 {
                    break;
                }
                let mut data_ptr: *mut u8 = null_mut();
                let mut frames_read: u32 = 0;
                let mut flags: u32 = 0;
                let hr_b = get_buf(
                    self.capture,
                    &mut data_ptr,
                    &mut frames_read,
                    &mut flags,
                    null_mut(),
                    null_mut(),
                );
                if hr_b != S_OK {
                    return Err(hr_b);
                }
                let silent = (flags & AUDCLNT_BUFFERFLAGS_SILENT) != 0 || data_ptr.is_null();
                if frames_read > 0 {
                    let byte_len = (frames_read as usize) * (self.fmt.block_align as usize);
                    let raw = if silent {
                        &[][..]
                    } else {
                        std::slice::from_raw_parts(data_ptr, byte_len)
                    };
                    resampler.push_frames(raw, frames_read as usize, self.fmt, silent, pcm_queue);
                    total_frames += frames_read as usize;
                }
                let _ = rel_buf(self.capture, frames_read);
            }
            Ok(total_frames)
        }
    }
}

impl Drop for LoopbackSession {
    fn drop(&mut self) {
        unsafe {
            if !self.client.is_null() {
                let stop_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                    std::mem::transmute(vtable_fn(self.client, 11));
                let _ = stop_fn(self.client);
            }
            com_release(self.capture);
            if self.event != 0 {
                let _ = CloseHandle(self.event);
            }
            com_release(self.client);
            com_release(self.device);
            com_release(self.enumerator);
        }
    }
}

/// Check whether a 16-bit LE stereo PCM chunk exceeds the silence threshold.
#[inline]
fn pcm_chunk_has_audio(chunk: &[u8]) -> bool {
    let mut i = 0;
    while i + 2 <= chunk.len() {
        let s = i16::from_le_bytes([chunk[i], chunk[i + 1]]);
        if s > SILENCE_PEAK_THRESHOLD || s < -SILENCE_PEAK_THRESHOLD {
            return true;
        }
        i += 2;
    }
    false
}

/// Run the Laptop WASAPI loopback capture loop until `stop` or `session_alive == false`.
/// - Whenever `mute_local_speakers` is `true` (Remote Desktop open), automatically mutes the
///   Laptop's physical speakers so audio plays ONLY on Desktop, and restores them on close/disconnect!
/// - Prefers Windows 10 2004+ / Windows 11 pre-mute `VAD\Process_Loopback` so system audio is
///   captured cleanly at full digital scale even while Laptop speakers are muted (with automatic
///   fallback to classic endpoint loopback on older Windows builds).
pub fn run_loopback_capture_loop<F, L>(
    enabled: Arc<AtomicBool>,
    mute_local_speakers: Arc<AtomicBool>,
    session_alive: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    mut on_chunk: F,
    mut on_log: L,
) where
    F: FnMut(u32, &[u8]),
    L: FnMut(String),
{
    let _com = ComGuard::init_mta();
    crate::win32::boost_current_thread_priority();

    let chunk_bytes = AUDIO_UDP_CHUNK_FRAMES * (AUDIO_CHANNELS as usize) * 2;
    let mut seq: u32 = 1;
    let mut session: Option<LoopbackSession> = None;
    let mut mute_guard = LaptopMuteGuard::new();
    let mut resampler = CaptureResampler::new(AUDIO_SAMPLE_RATE, AUDIO_SAMPLE_RATE);
    let mut pcm_queue: Vec<u8> = Vec::with_capacity(chunk_bytes * 16);
    let mut silent_chunks: u32 = SILENCE_HOLD_CHUNKS;
    let mut last_dev_check = Instant::now();
    let mut last_err_log = Instant::now() - Duration::from_secs(30);
    let mut _timer_guard: Option<crate::win32::HighResTimerGuard> = None;

    while session_alive.load(Ordering::Relaxed) && !shutdown.load(Ordering::Relaxed) {
        let awake = crate::win32::current_power_state().0 == crate::protocol::POWER_STATE_AWAKE;
        if mute_local_speakers.load(Ordering::Acquire) && awake {
            mute_guard.ensure_engaged(&mut on_log);
        } else {
            mute_guard.restore(&mut on_log);
        }

        let active = enabled.load(Ordering::Acquire) && awake;
        if !active {
            if session.is_some() {
                session = None;
                pcm_queue.clear();
                silent_chunks = SILENCE_HOLD_CHUNKS;
                _timer_guard = None;
            }
            thread::sleep(Duration::from_millis(40));
            continue;
        }

        if session.is_none() {
            match unsafe { LoopbackSession::open() } {
                Ok(s) => {
                    resampler = CaptureResampler::new(s.fmt.sample_rate, AUDIO_SAMPLE_RATE);
                    pcm_queue.clear();
                    silent_chunks = SILENCE_HOLD_CHUNKS;
                    last_dev_check = Instant::now();
                    _timer_guard = Some(crate::win32::HighResTimerGuard::acquire());
                    let mode_tag = if s.is_process_loopback {
                        "Process-Loopback pre-mute"
                    } else {
                        "Endpoint-Loopback"
                    };
                    on_log(format!(
                        "[Audio] WASAPI {mode_tag} active ({} -> 48kHz stereo PCM).",
                        s.fmt.summary()
                    ));
                    session = Some(s);
                }
                Err(e) => {
                    if last_err_log.elapsed() >= Duration::from_secs(10) {
                        last_err_log = Instant::now();
                        on_log(format!("[Audio] WASAPI loopback init retry: {e}"));
                    }
                    thread::sleep(Duration::from_millis(400));
                    continue;
                }
            }
        }

        let Some(ref s) = session else { continue };
        s.wait_packet(10);

        if last_dev_check.elapsed() >= Duration::from_millis(1500) {
            last_dev_check = Instant::now();
            if s.device_changed() {
                on_log("[Audio] Default playback device changed — switching WASAPI loopback...".into());
                session = None;
                continue;
            }
        }

        match unsafe { s.drain_into(&mut resampler, &mut pcm_queue) } {
            Ok(_) => {
                let mut offset = 0usize;
                while offset + chunk_bytes <= pcm_queue.len() {
                    let chunk = &pcm_queue[offset..offset + chunk_bytes];
                    offset += chunk_bytes;
                    if pcm_chunk_has_audio(chunk) {
                        silent_chunks = 0;
                        on_chunk(seq, chunk);
                        seq = seq.wrapping_add(1);
                    } else if silent_chunks < SILENCE_HOLD_CHUNKS {
                        silent_chunks += 1;
                        on_chunk(seq, chunk);
                        seq = seq.wrapping_add(1);
                    }
                }
                if offset > 0 {
                    pcm_queue.drain(..offset);
                }
                if pcm_queue.len() > chunk_bytes * 24 {
                    // Never build unbounded latency if system stalled
                    let drop_n = pcm_queue.len() - chunk_bytes * 4;
                    pcm_queue.drain(..drop_n);
                }
            }
            Err(hr) => {
                if hr != AUDCLNT_E_DEVICE_INVALIDATED
                    && last_err_log.elapsed() >= Duration::from_secs(5)
                {
                    last_err_log = Instant::now();
                    on_log(format!(
                        "[Audio] WASAPI loopback stream reset (hr=0x{:08X}), reconnecting...",
                        hr as u32
                    ));
                }
                session = None;
                thread::sleep(Duration::from_millis(200));
            }
        }
    }
    drop(session);
    mute_guard.restore(&mut on_log);
}

// ======================= Desktop: Adaptive Jitter Buffer & WASAPI Render =======================

struct AudioRing {
    /// Interleaved stereo `(l, r)` normalized `f32` samples at 48 kHz wire rate.
    buf: VecDeque<(f32, f32)>,
    last_seq: u32,
    has_seq: bool,
    last_push_at: Option<Instant>,
    /// Smoothly tracks playback state for clickless fade-in / fade-out and prefill.
    playing: bool,
    fade_in_rem: u32,
    fade_out_rem: u32,
    last_out: (f32, f32),
    /// Fractional read cursor inside `buf[0]..buf[1]` for smooth resampling + drift compensation.
    frac_pos: f64,
    ema_fill: f64,
    packets_rx: u64,
    underruns: u64,
}

impl AudioRing {
    fn new() -> Self {
        Self {
            buf: VecDeque::with_capacity(RING_MAX_FRAMES + 1024),
            last_seq: 0,
            has_seq: false,
            last_push_at: None,
            playing: false,
            fade_in_rem: 0,
            fade_out_rem: 0,
            last_out: (0.0, 0.0),
            frac_pos: 0.0,
            ema_fill: RING_TARGET_FRAMES,
            packets_rx: 0,
            underruns: 0,
        }
    }

    fn clear(&mut self) {
        self.buf.clear();
        self.has_seq = false;
        self.last_push_at = None;
        if self.playing {
            self.playing = false;
            self.fade_out_rem = FADE_SAMPLES;
        }
        self.fade_in_rem = 0;
        self.frac_pos = 0.0;
        self.ema_fill = RING_TARGET_FRAMES;
    }

    fn push_pcm_i16(&mut self, seq: u32, pcm: &[u8]) {
        if pcm.len() < 4 || !pcm.len().is_multiple_of(4) {
            return;
        }
        let now = Instant::now();
        let stale_gap = self
            .last_push_at
            .map(|t| now.duration_since(t) > Duration::from_millis(250))
            .unwrap_or(true);
        if !stale_gap && self.has_seq {
            let diff = seq.wrapping_sub(self.last_seq) as i32;
            if diff <= 0 {
                // Duplicate or late out-of-order UDP packet
                return;
            }
        }
        self.last_seq = seq;
        self.has_seq = true;
        self.last_push_at = Some(now);
        self.packets_rx = self.packets_rx.wrapping_add(1);

        let frames = pcm.len() / 4;
        for i in 0..frames {
            let off = i * 4;
            let l = i16::from_le_bytes([pcm[off], pcm[off + 1]]) as f32 / 32768.0;
            let r = i16::from_le_bytes([pcm[off + 2], pcm[off + 3]]) as f32 / 32768.0;
            self.buf.push_back((l, r));
        }

        // Trim sudden Wi-Fi burst surges cleanly back down to steady-state target
        if self.buf.len() > RING_SURGE_TRIM_FRAMES {
            let target = RING_TARGET_FRAMES as usize;
            let drop_n = self.buf.len().saturating_sub(target);
            self.buf.drain(..drop_n);
            self.frac_pos = 0.0;
            self.fade_in_rem = FADE_SAMPLES / 2;
        } else if self.buf.len() > RING_MAX_FRAMES {
            let drop_n = self.buf.len() - RING_MAX_FRAMES;
            self.buf.drain(..drop_n);
        }
    }

    /// Pull `out_frames` stereo samples at `out_rate` with smooth drift compensation & clickless fades.
    fn pull_stereo(&mut self, out_rate: u32, out: &mut [(f32, f32)]) {
        if out.is_empty() {
            return;
        }
        let avail = self.buf.len();
        if !self.playing {
            if avail >= RING_PREFILL_FRAMES {
                self.playing = true;
                self.fade_in_rem = FADE_SAMPLES;
                self.fade_out_rem = 0;
                self.ema_fill = avail as f64;
                self.frac_pos = 0.0;
            } else {
                for dst in out.iter_mut() {
                    *dst = self.next_fade_out_or_zero();
                }
                return;
            }
        }

        // Exponentially smoothed fill level -> gentle ±0.4% micro-resample eliminates crystal clock drift
        self.ema_fill = self.ema_fill * 0.96 + (avail as f64) * 0.04;
        let drift_mul = if self.ema_fill > RING_HIGH_FRAMES {
            1.004
        } else if self.ema_fill < RING_LOW_FRAMES {
            0.996
        } else {
            1.0
        };
        let step = (AUDIO_SAMPLE_RATE as f64 / out_rate.max(8_000) as f64) * drift_mul;

        for dst in out.iter_mut() {
            let need = (self.frac_pos.floor() as usize) + 2;
            if self.buf.len() < need {
                // Silence or network underrun -> clickless 2 ms fade-out to zero
                self.playing = false;
                self.fade_out_rem = FADE_SAMPLES;
                self.underruns = self.underruns.wrapping_add(1);
                *dst = self.next_fade_out_or_zero();
                continue;
            }
            let idx = self.frac_pos.floor() as usize;
            let frac = (self.frac_pos - idx as f64) as f32;
            let s0 = self.buf[idx];
            let s1 = self.buf[idx + 1];
            let mut l = s0.0 + (s1.0 - s0.0) * frac;
            let mut r = s0.1 + (s1.1 - s0.1) * frac;

            if self.fade_in_rem > 0 {
                let g = 1.0 - (self.fade_in_rem as f32 / FADE_SAMPLES as f32);
                l *= g;
                r *= g;
                self.fade_in_rem -= 1;
            }
            self.last_out = (l, r);
            *dst = (l, r);

            self.frac_pos += step;
            let consume = self.frac_pos.floor() as usize;
            if consume > 0 {
                let actual = consume.min(self.buf.len());
                self.buf.drain(..actual);
                self.frac_pos -= actual as f64;
            }
        }
    }

    #[inline]
    fn next_fade_out_or_zero(&mut self) -> (f32, f32) {
        if self.fade_out_rem > 0 {
            let g = self.fade_out_rem as f32 / FADE_SAMPLES as f32;
            self.fade_out_rem -= 1;
            (self.last_out.0 * g, self.last_out.1 * g)
        } else {
            self.last_out = (0.0, 0.0);
            (0.0, 0.0)
        }
    }
}

struct RenderSession {
    enumerator: *mut c_void,
    device: *mut c_void,
    client: *mut c_void,
    render: *mut c_void,
    event: isize,
    device_id: String,
    buf_frames: u32,
    fmt: MixFormat,
}

impl RenderSession {
    unsafe fn open() -> Result<Self, String> {
        unsafe {
            let (enumerator, device, device_id) = open_default_render_device()
                .ok_or_else(|| "no active Windows playback device on Desktop".to_string())?;

            let activate: unsafe extern "system" fn(
                *mut c_void,
                *const Guid,
                u32,
                *mut c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(device, 3));
            let mut client: *mut c_void = null_mut();
            let hr_act = activate(device, &IID_IAUDIO_CLIENT, CLSCTX_ALL, null_mut(), &mut client);
            if hr_act != S_OK || client.is_null() {
                com_release(device);
                com_release(enumerator);
                return Err(format!("IMMDevice::Activate(render) failed hr=0x{:08X}", hr_act as u32));
            }

            let get_mix: unsafe extern "system" fn(*mut c_void, *mut *mut WaveFormatEx) -> i32 =
                std::mem::transmute(vtable_fn(client, 8));
            let mut wf_ptr: *mut WaveFormatEx = null_mut();
            let hr_fmt = get_mix(client, &mut wf_ptr);
            if hr_fmt != S_OK || wf_ptr.is_null() {
                com_release(client);
                com_release(device);
                com_release(enumerator);
                return Err(format!("GetMixFormat(render) failed hr=0x{:08X}", hr_fmt as u32));
            }
            let Some(fmt) = MixFormat::parse(wf_ptr) else {
                CoTaskMemFree(wf_ptr.cast::<c_void>());
                com_release(client);
                com_release(device);
                com_release(enumerator);
                return Err("unsupported Desktop playback mix format".to_string());
            };

            let init_fn: unsafe extern "system" fn(
                *mut c_void,
                u32,
                u32,
                i64,
                i64,
                *const WaveFormatEx,
                *const Guid,
            ) -> i32 = std::mem::transmute(vtable_fn(client, 3));
            let mut event: isize = 0;
            let mut hr_init = init_fn(
                client,
                AUDCLNT_SHAREMODE_SHARED,
                AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                WASAPI_BUFFER_HNS,
                0,
                wf_ptr,
                null(),
            );
            if hr_init == S_OK {
                event = CreateEventW(null(), 0, 0, null());
                if event != 0 {
                    let set_ev: unsafe extern "system" fn(*mut c_void, isize) -> i32 =
                        std::mem::transmute(vtable_fn(client, 13));
                    if set_ev(client, event) != S_OK {
                        let _ = CloseHandle(event);
                        event = 0;
                    }
                }
            } else {
                hr_init = init_fn(
                    client,
                    AUDCLNT_SHAREMODE_SHARED,
                    0,
                    WASAPI_BUFFER_HNS,
                    0,
                    wf_ptr,
                    null(),
                );
            }
            CoTaskMemFree(wf_ptr.cast::<c_void>());

            if hr_init != S_OK {
                if event != 0 {
                    let _ = CloseHandle(event);
                }
                com_release(client);
                com_release(device);
                com_release(enumerator);
                return Err(format!("IAudioClient::Initialize(render) failed hr=0x{:08X}", hr_init as u32));
            }

            // IAudioClient::GetBufferSize = slot 4
            let get_bsz: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
                std::mem::transmute(vtable_fn(client, 4));
            let mut buf_frames: u32 = 0;
            let _ = get_bsz(client, &mut buf_frames);
            if buf_frames == 0 {
                if event != 0 {
                    let _ = CloseHandle(event);
                }
                com_release(client);
                com_release(device);
                com_release(enumerator);
                return Err("WASAPI render buffer size is 0".to_string());
            }

            let get_svc: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(client, 14));
            let mut render: *mut c_void = null_mut();
            let hr_svc = get_svc(client, &IID_IAUDIO_RENDER_CLIENT, &mut render);
            if hr_svc != S_OK || render.is_null() {
                if event != 0 {
                    let _ = CloseHandle(event);
                }
                com_release(client);
                com_release(device);
                com_release(enumerator);
                return Err(format!("GetService(IAudioRenderClient) failed hr=0x{:08X}", hr_svc as u32));
            }

            // Pre-fill buffer with silence before Start() per WASAPI contract
            let get_buf: unsafe extern "system" fn(*mut c_void, u32, *mut *mut u8) -> i32 =
                std::mem::transmute(vtable_fn(render, 3));
            let rel_buf: unsafe extern "system" fn(*mut c_void, u32, u32) -> i32 =
                std::mem::transmute(vtable_fn(render, 4));
            let mut ptr: *mut u8 = null_mut();
            if get_buf(render, buf_frames, &mut ptr) == S_OK && !ptr.is_null() {
                std::ptr::write_bytes(ptr, 0, (buf_frames as usize) * (fmt.block_align as usize));
                let _ = rel_buf(render, buf_frames, AUDCLNT_BUFFERFLAGS_SILENT);
            }

            let start_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(client, 10));
            let hr_start = start_fn(client);
            if hr_start != S_OK {
                com_release(render);
                if event != 0 {
                    let _ = CloseHandle(event);
                }
                com_release(client);
                com_release(device);
                com_release(enumerator);
                return Err(format!("IAudioClient::Start(render) failed hr=0x{:08X}", hr_start as u32));
            }

            Ok(Self {
                enumerator,
                device,
                client,
                render,
                event,
                device_id,
                buf_frames,
                fmt,
            })
        }
    }

    fn wait_ready(&self, ms: u32) {
        if self.event != 0 {
            unsafe {
                let _ = WaitForSingleObject(self.event, ms);
            }
        } else {
            thread::sleep(Duration::from_millis(ms.min(5) as u64));
        }
    }

    fn device_changed(&self) -> bool {
        if self.device_id.is_empty() {
            return false;
        }
        unsafe {
            query_default_render_device_id(self.enumerator)
                .map(|cur| !cur.is_empty() && cur != self.device_id)
                .unwrap_or(false)
        }
    }

    unsafe fn write_from_ring(
        &self,
        ring: &Mutex<AudioRing>,
        scratch: &mut Vec<(f32, f32)>,
    ) -> Result<(), i32> {
        unsafe {
            // IAudioClient::GetCurrentPadding = slot 6
            let get_pad: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
                std::mem::transmute(vtable_fn(self.client, 6));
            let mut pad: u32 = 0;
            let hr_p = get_pad(self.client, &mut pad);
            if hr_p != S_OK {
                return Err(hr_p);
            }
            let avail = self.buf_frames.saturating_sub(pad);
            if avail == 0 {
                return Ok(());
            }

            let get_buf: unsafe extern "system" fn(*mut c_void, u32, *mut *mut u8) -> i32 =
                std::mem::transmute(vtable_fn(self.render, 3));
            let rel_buf: unsafe extern "system" fn(*mut c_void, u32, u32) -> i32 =
                std::mem::transmute(vtable_fn(self.render, 4));

            let mut dst_ptr: *mut u8 = null_mut();
            let hr_b = get_buf(self.render, avail, &mut dst_ptr);
            if hr_b != S_OK || dst_ptr.is_null() {
                return Err(hr_b);
            }

            scratch.resize(avail as usize, (0.0, 0.0));
            if let Ok(mut guard) = ring.lock() {
                guard.pull_stereo(self.fmt.sample_rate, scratch);
            } else {
                scratch.fill((0.0, 0.0));
            }

            let out_bytes =
                std::slice::from_raw_parts_mut(dst_ptr, (avail as usize) * (self.fmt.block_align as usize));
            write_stereo_to_wasapi(scratch, self.fmt, out_bytes);
            let _ = rel_buf(self.render, avail, 0);
            Ok(())
        }
    }
}

impl Drop for RenderSession {
    fn drop(&mut self) {
        unsafe {
            if !self.client.is_null() {
                let stop_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                    std::mem::transmute(vtable_fn(self.client, 11));
                let _ = stop_fn(self.client);
            }
            com_release(self.render);
            if self.event != 0 {
                let _ = CloseHandle(self.event);
            }
            com_release(self.client);
            com_release(self.device);
            com_release(self.enumerator);
        }
    }
}

/// Write normalized stereo `f32` frames into any Desktop WASAPI mix buffer (`f32`/`i16`/`i24`/`i32`, 1..8 ch).
fn write_stereo_to_wasapi(src: &[(f32, f32)], fmt: MixFormat, dst: &mut [u8]) {
    let stride = fmt.block_align as usize;
    let ch = fmt.channels as usize;
    let bps = (fmt.bits_per_sample / 8) as usize;
    dst.fill(0);
    for (i, &(l, r)) in src.iter().enumerate() {
        let base = i * stride;
        if base + stride > dst.len() {
            break;
        }
        let write_ch = |buf: &mut [u8], c: usize, val: f32| {
            let off = base + c * bps;
            if off + bps > buf.len() {
                return;
            }
            if fmt.is_float {
                buf[off..off + 4].copy_from_slice(&val.clamp(-1.0, 1.0).to_le_bytes());
            } else {
                match fmt.bits_per_sample {
                    16 => {
                        let s = f32_to_i16(val);
                        buf[off..off + 2].copy_from_slice(&s.to_le_bytes());
                    }
                    24 => {
                        let s = (val.clamp(-1.0, 1.0) * 8_388_607.0).round() as i32;
                        buf[off] = (s & 0xFF) as u8;
                        buf[off + 1] = ((s >> 8) & 0xFF) as u8;
                        buf[off + 2] = ((s >> 16) & 0xFF) as u8;
                    }
                    32 => {
                        let s = (val.clamp(-1.0, 1.0) * 2_147_483_647.0).round() as i32;
                        buf[off..off + 4].copy_from_slice(&s.to_le_bytes());
                    }
                    _ => {}
                }
            }
        };
        if ch == 1 {
            write_ch(dst, 0, (l + r) * 0.5);
        } else {
            write_ch(dst, 0, l);
            write_ch(dst, 1, r);
        }
    }
}

/// Thread-safe handle to Desktop's shared WASAPI audio playback engine.
/// Opens the audio endpoint ONLY when `active == true`, sleeps at 0% CPU when muted/closed.
pub struct AudioPlayer {
    ring: Arc<Mutex<AudioRing>>,
    active: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    packets_rx: Arc<AtomicU64>,
    worker: Option<thread::JoinHandle<()>>,
}

impl AudioPlayer {
    pub fn start<L>(mut on_log: L) -> Self
    where
        L: FnMut(String) + Send + 'static,
    {
        let ring = Arc::new(Mutex::new(AudioRing::new()));
        let active = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let packets_rx = Arc::new(AtomicU64::new(0));

        let r_bg = Arc::clone(&ring);
        let a_bg = Arc::clone(&active);
        let s_bg = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name("server-audio-play".into())
            .spawn(move || {
                let _com = ComGuard::init_mta();
                crate::win32::boost_current_thread_priority();
                let mut session: Option<RenderSession> = None;
                let mut scratch: Vec<(f32, f32)> = Vec::with_capacity(2048);
                let mut last_dev_check = Instant::now();
                let mut last_err_log = Instant::now() - Duration::from_secs(30);
                let mut _timer_guard: Option<crate::win32::HighResTimerGuard> = None;

                while !s_bg.load(Ordering::Relaxed) {
                    if !a_bg.load(Ordering::Acquire) {
                        if session.is_some() {
                            session = None;
                            _timer_guard = None;
                            if let Ok(mut g) = r_bg.lock() {
                                g.clear();
                            }
                        }
                        thread::sleep(Duration::from_millis(35));
                        continue;
                    }

                    if session.is_none() {
                        match unsafe { RenderSession::open() } {
                            Ok(s) => {
                                last_dev_check = Instant::now();
                                _timer_guard = Some(crate::win32::HighResTimerGuard::acquire());
                                on_log(format!(
                                    "[Audio] Desktop WASAPI playback active ({} <- 48kHz stereo PCM).",
                                    s.fmt.summary()
                                ));
                                session = Some(s);
                            }
                            Err(e) => {
                                if last_err_log.elapsed() >= Duration::from_secs(10) {
                                    last_err_log = Instant::now();
                                    on_log(format!("[Audio] Desktop WASAPI playback retry: {e}"));
                                }
                                thread::sleep(Duration::from_millis(400));
                                continue;
                            }
                        }
                    }

                    let Some(ref s) = session else { continue };
                    s.wait_ready(15);

                    if last_dev_check.elapsed() >= Duration::from_millis(1500) {
                        last_dev_check = Instant::now();
                        if s.device_changed() {
                            on_log(
                                "[Audio] Desktop output device changed — switching WASAPI playback..."
                                    .into(),
                            );
                            session = None;
                            continue;
                        }
                    }

                    if let Err(hr) = unsafe { s.write_from_ring(&r_bg, &mut scratch) } {
                        if hr != AUDCLNT_E_DEVICE_INVALIDATED
                            && last_err_log.elapsed() >= Duration::from_secs(5)
                        {
                            last_err_log = Instant::now();
                            on_log(format!(
                                "[Audio] Desktop WASAPI render reset (hr=0x{:08X}), reconnecting...",
                                hr as u32
                            ));
                        }
                        session = None;
                        thread::sleep(Duration::from_millis(200));
                    }
                }
                drop(session);
            })
            .ok();

        Self {
            ring,
            active,
            stop,
            packets_rx,
            worker,
        }
    }

    pub fn set_active(&self, on: bool) {
        let prev = self.active.swap(on, Ordering::AcqRel);
        if !on && prev {
            self.clear();
        }
    }

    pub fn push_pcm(&self, seq: u32, pcm: &[u8]) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        self.packets_rx.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut g) = self.ring.lock() {
            g.push_pcm_i16(seq, pcm);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.ring.lock() {
            g.clear();
        }
    }

    #[allow(dead_code)]
    pub fn packets_received(&self) -> u64 {
        self.packets_rx.load(Ordering::Relaxed)
    }
}

impl Drop for AudioPlayer {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resampler_44100_to_48000_and_surround_downmix() {
        // 44.1 kHz 5.1 float32 -> 48 kHz stereo i16 PCM
        let fmt = MixFormat {
            sample_rate: 44_100,
            channels: 6,
            bits_per_sample: 32,
            block_align: 24,
            is_float: true,
        };
        let in_frames = 441usize; // exact 10 ms at 44.1 kHz
        let mut raw = vec![0u8; in_frames * 24];
        for i in 0..in_frames {
            let t = i as f32 / 44_100.0;
            let tone = (t * 440.0 * std::f32::consts::TAU).sin() * 0.5;
            let off = i * 24;
            raw[off..off + 4].copy_from_slice(&tone.to_le_bytes()); // FL
            raw[off + 4..off + 8].copy_from_slice(&(-tone).to_le_bytes()); // FR
            raw[off + 8..off + 12].copy_from_slice(&(0.2f32 * tone).to_le_bytes()); // FC
        }
        let mut resamp = CaptureResampler::new(44_100, 48_000);
        let mut out = Vec::new();
        resamp.push_frames(&raw, in_frames, fmt, false, &mut out);
        let out_frames = out.len() / 4;
        assert!(
            (478..=482).contains(&out_frames),
            "10ms at 44.1kHz must resample to ~480 frames at 48kHz, got {out_frames}"
        );
        assert!(pcm_chunk_has_audio(&out), "non-silent tone must pass silence detector");
        assert!(!pcm_chunk_has_audio(&vec![0u8; 960]), "zero PCM must be detected as silent");
    }

    #[test]
    fn test_audio_ring_prefill_fade_and_drift_compensation() {
        let mut ring = AudioRing::new();
        // Push 4 chunks of 5 ms (20 ms = 960 frames) of constant +0.5 stereo signal
        let mut chunk = vec![0u8; 240 * 4];
        for i in 0..240 {
            let s = 16384i16.to_le_bytes();
            chunk[i * 4..i * 4 + 2].copy_from_slice(&s);
            chunk[i * 4 + 2..i * 4 + 4].copy_from_slice(&s);
        }
        // Before prefill threshold (15 ms = 720 frames), pull returns silence
        for seq in 1..=3 {
            ring.push_pcm_i16(seq, &chunk);
        }
        let mut out = vec![(0.0f32, 0.0f32); 120];
        ring.pull_stereo(48_000, &mut out);
        assert!(out.iter().all(|&(l, r)| l == 0.0 && r == 0.0));

        // 4th chunk reaches 20 ms prefill -> starts playing with smooth clickless fade-in!
        ring.push_pcm_i16(4, &chunk);
        // Duplicate/out-of-order seq must be ignored
        ring.push_pcm_i16(4, &chunk);
        ring.push_pcm_i16(2, &chunk);
        assert_eq!(ring.buf.len(), 960);

        ring.pull_stereo(48_000, &mut out);
        assert!(out[0].0.abs() < 0.05, "fade-in must start near zero (no click): {:?}", out[0]);
        assert!(
            out[119].0 > 0.45 && out[119].0 < 0.55,
            "after 2ms fade-in, signal must reach steady ~0.5: {:?}",
            out[119]
        );
    }

    #[test]
    fn test_wasapi_real_hardware_loopback_and_render_init() {
        let _com = ComGuard::init_mta();
        // Verify real Windows WASAPI loopback + render sessions open cleanly on this PC's audio hardware!
        match unsafe { LoopbackSession::open() } {
            Ok(lb) => {
                eprintln!(
                    "[WASAPI-TEST] Loopback opened: {} (process_loopback={})",
                    lb.fmt.summary(),
                    lb.is_process_loopback
                );
                assert!(
                    lb.is_process_loopback,
                    "Windows 10 2004+ / Windows 11 should activate pre-mute Process-Loopback"
                );
                let mut resamp = CaptureResampler::new(lb.fmt.sample_rate, AUDIO_SAMPLE_RATE);
                let mut pcm = Vec::new();
                lb.wait_packet(10);
                let _ = unsafe { lb.drain_into(&mut resamp, &mut pcm) };
                drop(lb);
            }
            Err(e) => {
                // Headless/no-audio-device CI boxes may have no endpoint; Desktop has real speakers/HDMI.
                eprintln!("[WASAPI-TEST] Loopback unavailable on this host: {e}");
            }
        }
        match unsafe { RenderSession::open() } {
            Ok(rd) => {
                eprintln!(
                    "[WASAPI-TEST] Render opened: {} (buf={} frames)",
                    rd.fmt.summary(),
                    rd.buf_frames
                );
                let ring = Mutex::new(AudioRing::new());
                let mut scratch = Vec::new();
                assert!(unsafe { rd.write_from_ring(&ring, &mut scratch) }.is_ok());
                drop(rd);
            }
            Err(e) => {
                eprintln!("[WASAPI-TEST] Render unavailable on this host: {e}");
            }
        }
    }
}
