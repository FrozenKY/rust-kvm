//! Pure-GPU Zero-Copy Hardware H.264 Decoder & Direct SwapChain Presenter (RTX / DXVA2 / NVDEC).
//!
//! Zero CPU pixel copy from end to end:
//!   Annex-B H.264 NAL Packet (~15-50 KB)
//!     -> CLSID_CMSH264DecoderMFT + IMFDXGIDeviceManager (RTX NVDEC / DXVA Hardware Decode, ~1 ms)
//!     -> IMFDXGIBuffer -> ID3D11Texture2D (NV12 in GPU VRAM)
//!     -> ID3D11VideoProcessor::VideoProcessorBlt (NV12 -> SwapChain BGRA + aspect-ratio scaling, ~0.2 ms)
//!     -> IDXGISwapChain::Present(0, 0) (zero VSync wait, thread-safe direct GPU presentation!)

#![cfg(windows)]

use std::ffi::c_void;
use std::mem::zeroed;
use std::ptr::{null, null_mut};

use crate::mf::{
    self, CLSID_CMSH264_DECODER_MFT, CODECAPI_AV_LOW_LATENCY_MODE,
    CODECAPI_AVDEC_VIDEO_ACCELERATION_H264, D3D_DRIVER_TYPE_HARDWARE,
    D3D11_BIND_RENDER_TARGET, D3D11_BIND_SHADER_RESOURCE, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
    D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION, D3D11_USAGE_DEFAULT,
    DXGI_ALPHA_MODE_IGNORE, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_NV12, DXGI_SCALING_STRETCH,
    DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT, DXGI_SWAP_EFFECT_DISCARD,
    DXGI_SWAP_EFFECT_FLIP_DISCARD, DXGI_USAGE_RENDER_TARGET_OUTPUT, D3d11Texture2dDesc,
    D3d11VideoColorRgba, DxgiModeDesc, DxgiRational, DxgiSampleDesc, DxgiSwapChainDesc,
    DxgiSwapChainDesc1, GpuVideoProcessor, IID_ID3D11_TEXTURE2D, IID_IDXGI_DEVICE,
    IID_IDXGI_FACTORY1, IID_IDXGI_FACTORY2, IID_IDXGI_SWAP_CHAIN2, IID_IMF_DXGI_BUFFER,
    IID_IMF_TRANSFORM, MF_E_TRANSFORM_NEED_MORE_INPUT, MF_E_TRANSFORM_STREAM_CHANGE,
    MF_MEDIA_TYPE_VIDEO, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE,
    MF_MT_MAJOR_TYPE, MF_MT_PIXEL_ASPECT_RATIO, MF_MT_SUBTYPE, MF_SAMPLE_EXTENSION_CLEAN_POINT,
    MF_VIDEO_FORMAT_H264, MF_VIDEO_FORMAT_NV12, MFT_MESSAGE_COMMAND_FLUSH,
    MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_END_STREAMING,
    MFT_MESSAGE_NOTIFY_START_OF_STREAM, MFT_MESSAGE_SET_D3D_MANAGER,
    MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
    MftOutputDataBuffer, MftOutputStreamInfo, S_OK, com_qi, com_release, vtable_fn,
};
use crate::win32::{self, RECT};

const CLSCTX_INPROC_SERVER: u32 = 1;
/// Vsync pacing: own NV12 copies (queue max + shown + one being written + spare).
const PACE_RING_LEN: usize = 5;
const PACE_QUEUE_MAX: usize = 2;
/// Consecutive refresh ticks with >=1 leftover frame before skipping one to drain persistent
/// backlog back to 0 extra frames (still absorbs transient 1-2 tick jitter bursts with 0 drops!).
const PACE_BACKLOG_TICKS: u32 = 3;

/// Vsync-pacing counters (per telemetry window).
#[derive(Clone, Copy, Default, Debug)]
pub struct PaceStats {
    /// Refresh ticks that presented a new frame.
    pub presented: u32,
    /// Ticks with no new frame while the stream was active (display repeated the previous frame).
    pub repeats: u32,
    /// Frames skipped to bound latency (queue overflow or persistent backlog).
    pub dropped: u32,
    pub max_queue: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SharpD3d11Box {
    left: u32,
    top: u32,
    front: u32,
    right: u32,
    bottom: u32,
    back: u32,
}

/// Blocks on the vertical blank of one specific monitor (`IDXGIOutput::WaitForVBlank`).
/// Works for monitors on any adapter (e.g. the AMD iGPU output while decoding on the RTX GPU).
pub struct VblankWaiter {
    output: *mut c_void,
    pub hmonitor: isize,
}

unsafe impl Send for VblankWaiter {}

impl VblankWaiter {
    /// Find the DXGI output whose `DXGI_OUTPUT_DESC.Monitor == hmonitor` across all adapters.
    pub fn for_monitor(hmonitor: isize) -> Option<Self> {
        if hmonitor == 0 {
            return None;
        }
        #[repr(C)]
        struct DxgiOutputDesc {
            device_name: [u16; 32],
            desktop: RECT,
            attached: i32,
            rotation: u32,
            monitor: isize,
        }
        unsafe {
            let mut factory: *mut c_void = null_mut();
            if mf::CreateDXGIFactory1(&IID_IDXGI_FACTORY1, &mut factory) != S_OK || factory.is_null() {
                return None;
            }
            let enum_adapters1: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(factory, 12));
            let mut found: *mut c_void = null_mut();
            'outer: for ai in 0..16u32 {
                let mut adapter: *mut c_void = null_mut();
                if enum_adapters1(factory, ai, &mut adapter) != S_OK || adapter.is_null() {
                    break;
                }
                let enum_outputs: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                    std::mem::transmute(vtable_fn(adapter, 7));
                for oi in 0..16u32 {
                    let mut output: *mut c_void = null_mut();
                    if enum_outputs(adapter, oi, &mut output) != S_OK || output.is_null() {
                        break;
                    }
                    // IDXGIOutput::GetDesc = slot 7
                    let get_desc: unsafe extern "system" fn(*mut c_void, *mut DxgiOutputDesc) -> i32 =
                        std::mem::transmute(vtable_fn(output, 7));
                    let mut d: DxgiOutputDesc = zeroed();
                    if get_desc(output, &mut d) == S_OK && d.monitor == hmonitor {
                        found = output;
                        com_release(adapter);
                        break 'outer;
                    }
                    com_release(output);
                }
                com_release(adapter);
            }
            com_release(factory);
            if found.is_null() {
                None
            } else {
                Some(Self {
                    output: found,
                    hmonitor,
                })
            }
        }
    }

    /// Block until the next vertical blank of this monitor. Returns `false` on failure.
    pub fn wait(&self) -> bool {
        unsafe {
            // IDXGIOutput::WaitForVBlank = slot 10
            let wait_vb: unsafe extern "system" fn(*mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(self.output, 10));
            wait_vb(self.output) == S_OK
        }
    }
}

impl Drop for VblankWaiter {
    fn drop(&mut self) {
        unsafe { com_release(self.output) };
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn WaitForSingleObject(handle: isize, timeout_ms: u32) -> u32;
    fn CloseHandle(handle: isize) -> i32;
}

/// Hardware-accelerated H.264 decoder + zero-copy D3D11 VideoProcessor SwapChain presenter.
pub struct HwH264Presenter {
    hwnd: isize,
    device: *mut c_void,
    context: *mut c_void,
    dev_mgr: *mut c_void,
    swap_chain: *mut c_void,
    sc_flags: u32,
    frame_waitable: isize,
    backbuffer_ov: *mut c_void,
    mft: *mut c_void,
    mft_provides_samples: bool,
    output_buf_size: u32,
    vp: Option<GpuVideoProcessor>,
    /// Reusable NV12 texture for software-buffer fallback (only allocated if MFT returns CPU memory).
    sw_nv12_tex: *mut c_void,
    sw_nv12_w: u32,
    sw_nv12_h: u32,
    /// Cached last decoded GPU NV12 texture + subresource so `WM_SIZE` / `WM_PAINT` can re-present instantly!
    last_sample: *mut c_void,
    vid_w: u32,
    vid_h: u32,
    win_w: u32,
    win_h: u32,
    frame_idx: u64,
    allow_tearing: bool,
    fed_keyframe: bool,
    last_present_us: u64,
    pub hw_accelerated: bool,
    pub last_decoded_gpu: bool,
    /// Vsync-paced presentation: decoded frames are copied into `pace_ring` and presented FIFO,
    /// exactly one per display refresh, by `present_paced_tick()`.
    pace_mode: bool,
    pace_ring: [*mut c_void; PACE_RING_LEN],
    pace_ring_dims: (u32, u32),
    pace_queue: std::collections::VecDeque<usize>,
    pace_shown: Option<usize>,
    pace_next: usize,
    pace_backlog_ticks: u32,
    pace_last_enqueue: Option<std::time::Instant>,
    pace_stats: PaceStats,
    /// Native-resolution lossless 4:4:4 BGRA texture for static text refinement on the SAME SwapChain
    /// (preserves H.264 NVDEC decoder + DPB state so motion resumes on the very next P-frame in 0ms!).
    sharp_tex: *mut c_void,
    sharp_dims: (u32, u32),
    sharp_vp: Option<GpuVideoProcessor>,
    sharp_backbuffer_ov: *mut c_void,
    sharp_decoder: crate::screen::TileDecoder,
    sharp_scratch: crate::screen::DecodeScratch,
    sharp_has_full: bool,
    sharp_active: bool,
}

unsafe impl Send for HwH264Presenter {}

impl HwH264Presenter {
    /// Initialize RTX/GPU D3D11 device, SwapChain bound to `hwnd` (pass `0` for headless test mode),
    /// and hardware-accelerated `CLSID_CMSH264DecoderMFT`.
    pub fn new(hwnd: isize, width: u32, height: u32) -> Option<Self> {
        if !mf::ensure_mf_started() || width < 64 || height < 64 {
            return None;
        }
        unsafe {
            let mut device: *mut c_void = null_mut();
            let mut context: *mut c_void = null_mut();
            let mut fl: u32 = 0;
            let hr = mf::D3D11CreateDevice(
                null_mut(),
                D3D_DRIVER_TYPE_HARDWARE,
                0,
                D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                null(),
                0,
                D3D11_SDK_VERSION,
                &mut device,
                &mut fl,
                &mut context,
            );
            if hr != S_OK || device.is_null() || context.is_null() {
                return None;
            }
            mf::enable_d3d11_multithread(device);
            let _ = mf::set_gpu_thread_priority(device, 7);
            // Keep DXGI presentation queue at 1 frame max so cross-adapter monitors never build +34ms lag!
            let _ = mf::set_dxgi_max_frame_latency(device, 1);

            let Some(dev_mgr) = mf::create_dxgi_device_manager(device) else {
                com_release(context);
                com_release(device);
                return None;
            };

            let (swap_chain, sc_flags, frame_waitable, win_w, win_h, allow_tearing) = if hwnd != 0 {
                let client = win32::get_client_rect(hwnd);
                let cw = (client.right - client.left).max(1) as u32;
                let ch = (client.bottom - client.top).max(1) as u32;
                match Self::create_swap_chain(device, hwnd, cw, ch) {
                    Some((sc, flags, wait_h, tearing)) => (sc, flags, wait_h, cw, ch, tearing),
                    None => {
                        com_release(dev_mgr);
                        com_release(context);
                        com_release(device);
                        return None;
                    }
                }
            } else {
                (null_mut(), 0, 0, width, height, false)
            };

            let Some((mft, hw_accel, provides, out_sz)) =
                Self::create_decoder_mft(dev_mgr, width, height)
            else {
                if frame_waitable != 0 {
                    let _ = CloseHandle(frame_waitable);
                }
                com_release(swap_chain);
                com_release(dev_mgr);
                com_release(context);
                com_release(device);
                return None;
            };

            let mut pres = Self {
                hwnd,
                device,
                context,
                dev_mgr,
                swap_chain,
                sc_flags,
                frame_waitable,
                backbuffer_ov: null_mut(),
                mft,
                mft_provides_samples: provides,
                output_buf_size: out_sz,
                vp: None,
                sw_nv12_tex: null_mut(),
                sw_nv12_w: 0,
                sw_nv12_h: 0,
                last_sample: null_mut(),
                vid_w: width,
                vid_h: height,
                win_w,
                win_h,
                frame_idx: 0,
                allow_tearing,
                fed_keyframe: false,
                last_present_us: 0,
                hw_accelerated: hw_accel,
                last_decoded_gpu: false,
                pace_mode: false,
                pace_ring: [null_mut(); PACE_RING_LEN],
                pace_ring_dims: (0, 0),
                pace_queue: std::collections::VecDeque::with_capacity(PACE_QUEUE_MAX + 1),
                pace_shown: None,
                pace_next: 0,
                pace_backlog_ticks: 0,
                pace_last_enqueue: None,
                pace_stats: PaceStats::default(),
                sharp_tex: null_mut(),
                sharp_dims: (0, 0),
                sharp_vp: None,
                sharp_backbuffer_ov: null_mut(),
                sharp_decoder: crate::screen::TileDecoder::new(),
                sharp_scratch: crate::screen::DecodeScratch::new(),
                sharp_has_full: false,
                sharp_active: false,
            };

            if hwnd != 0 && !pres.ensure_vp_and_backbuffer(width, height) {
                return None;
            }

            Some(pres)
        }
    }

    pub fn video_dims(&self) -> (u32, u32) {
        (self.vid_w, self.vid_h)
    }

    pub fn win_dims(&self) -> (u32, u32) {
        (self.win_w, self.win_h)
    }

    pub fn allow_tearing(&self) -> bool {
        self.allow_tearing
    }

    pub fn last_present_us(&self) -> u64 {
        self.last_present_us
    }

    unsafe fn create_swap_chain(
        device: *mut c_void,
        hwnd: isize,
        w: u32,
        h: u32,
    ) -> Option<(*mut c_void, u32, isize, bool)> {
        unsafe {
            let dxgi_dev = com_qi(device, &IID_IDXGI_DEVICE)?;
            // IDXGIDevice::GetAdapter = slot 7
            let get_adapter: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(dxgi_dev, 7));
            let mut adapter: *mut c_void = null_mut();
            let hr_a = get_adapter(dxgi_dev, &mut adapter);
            com_release(dxgi_dev);
            if hr_a != S_OK || adapter.is_null() {
                return None;
            }

            // IDXGIObject::GetParent = slot 6
            let get_parent: unsafe extern "system" fn(
                *mut c_void,
                *const mf::Guid,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(adapter, 6));
            let mut factory: *mut c_void = null_mut();
            let hr_f = get_parent(adapter, &IID_IDXGI_FACTORY1, &mut factory);
            com_release(adapter);
            if hr_f != S_OK || factory.is_null() {
                return None;
            }

            // Disable DXGI Alt+Enter interception so Alt+Enter passes through to the laptop cleanly!
            let make_assoc: unsafe extern "system" fn(*mut c_void, isize, u32) -> i32 =
                std::mem::transmute(vtable_fn(factory, 8));

            // Tear-free non-blocking Mailbox presentation via DXGI 1.2 CreateSwapChainForHwnd:
            // 3-buffer FLIP_DISCARD + DXGI_SCALING_STRETCH + DXGI_ALPHA_MODE_IGNORE +
            // DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT + Present(0, 0).
            // - Strictly flips complete frames on VBlank (0% horizontal tearing!)
            // - Eliminates cross-adapter 16.8ms..33.4ms Present(0,0) stalls on secondary 59Hz monitors
            //   (0.21ms avg / 0.65ms max vs 15.89ms avg without WAITABLE_OBJECT -> bmax=1, skip=0!)
            // - DXGI_SCALING_STRETCH prevents any transient crop/clipping during resize/maximize/DPI switch.
            let mut sc: *mut c_void = null_mut();
            let mut hr: i32 = -1;
            let mut used_flags: u32 = 0;
            let mut wait_h: isize = 0;
            if let Some(factory2) = com_qi(factory, &IID_IDXGI_FACTORY2) {
                // IDXGIFactory2::CreateSwapChainForHwnd = vtable slot 15 (verified against SDK 10.0.26100.0)
                let create_sc_hwnd: unsafe extern "system" fn(
                    *mut c_void,
                    *mut c_void,
                    isize,
                    *const DxgiSwapChainDesc1,
                    *const c_void,
                    *mut c_void,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(vtable_fn(factory2, 15));
                let mut desc1 = DxgiSwapChainDesc1 {
                    width: w,
                    height: h,
                    format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    stereo: 0,
                    sample_desc: DxgiSampleDesc {
                        count: 1,
                        quality: 0,
                    },
                    buffer_usage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                    buffer_count: 3,
                    scaling: DXGI_SCALING_STRETCH,
                    swap_effect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                    alpha_mode: DXGI_ALPHA_MODE_IGNORE,
                    flags: DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT,
                };
                hr = create_sc_hwnd(factory2, device, hwnd, &desc1, null(), null_mut(), &mut sc);
                if hr == S_OK && !sc.is_null() {
                    used_flags = DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT;
                    if let Some(sc2) = com_qi(sc, &IID_IDXGI_SWAP_CHAIN2) {
                        // Verified against Windows SDK 10.0.26100.0 dxgi1_3.h:
                        // IDXGISwapChain2::SetMaximumFrameLatency = slot 31
                        // IDXGISwapChain2::GetFrameLatencyWaitableObject = slot 33
                        let set_mfl: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
                            std::mem::transmute(vtable_fn(sc2, 31));
                        let get_wo: unsafe extern "system" fn(*mut c_void) -> isize =
                            std::mem::transmute(vtable_fn(sc2, 33));
                        let _ = set_mfl(sc2, 1);
                        wait_h = get_wo(sc2);
                        com_release(sc2);
                    }
                } else {
                    desc1.flags = 0;
                    hr = create_sc_hwnd(factory2, device, hwnd, &desc1, null(), null_mut(), &mut sc);
                    used_flags = 0;
                }
                com_release(factory2);
            }

            if hr != S_OK || sc.is_null() {
                // Fallback to DXGI 1.0 CreateSwapChain (FLIP_DISCARD -> classic DISCARD)
                let create_sc: unsafe extern "system" fn(
                    *mut c_void,
                    *mut c_void,
                    *mut DxgiSwapChainDesc,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(vtable_fn(factory, 10));
                let mut desc = DxgiSwapChainDesc {
                    buffer_desc: DxgiModeDesc {
                        width: w,
                        height: h,
                        refresh_rate: DxgiRational {
                            numerator: 0,
                            denominator: 1,
                        },
                        format: DXGI_FORMAT_B8G8R8A8_UNORM,
                        scanline_ordering: 0,
                        scaling: 0,
                    },
                    sample_desc: DxgiSampleDesc {
                        count: 1,
                        quality: 0,
                    },
                    buffer_usage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                    buffer_count: 3,
                    output_window: hwnd,
                    windowed: 1,
                    swap_effect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                    flags: 0,
                };
                hr = create_sc(factory, device, &mut desc, &mut sc);
                if hr != S_OK || sc.is_null() {
                    desc.swap_effect = DXGI_SWAP_EFFECT_DISCARD;
                    desc.buffer_count = 1;
                    desc.flags = 0;
                    hr = create_sc(factory, device, &mut desc, &mut sc);
                }
                used_flags = 0;
            }
            let _ = make_assoc(factory, hwnd, 0x0003); // DXGI_MWA_NO_WINDOW_CHANGES | DXGI_MWA_NO_ALT_ENTER
            com_release(factory);

            if hr == S_OK && !sc.is_null() {
                Some((sc, used_flags, wait_h, false))
            } else {
                if wait_h != 0 {
                    let _ = CloseHandle(wait_h);
                }
                None
            }
        }
    }

    unsafe fn create_decoder_mft(
        dev_mgr: *mut c_void,
        width: u32,
        height: u32,
    ) -> Option<(*mut c_void, bool, bool, u32)> {
        unsafe {
            let mut mft: *mut c_void = null_mut();
            let hr = mf::CoCreateInstance(
                &CLSID_CMSH264_DECODER_MFT,
                null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_IMF_TRANSFORM,
                &mut mft,
            );
            if hr != S_OK || mft.is_null() {
                return None;
            }

            // Enable low-latency zero-reordering decode & hardware DXVA H.264 acceleration
            let get_attrs: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(mft, 8));
            let mut attrs: *mut c_void = null_mut();
            if get_attrs(mft, &mut attrs) == S_OK && !attrs.is_null() {
                let _ = mf::attr_set_u32(attrs, &CODECAPI_AV_LOW_LATENCY_MODE, 1);
                let _ = mf::attr_set_u32(attrs, &CODECAPI_AVDEC_VIDEO_ACCELERATION_H264, 1);
                com_release(attrs);
            }
            let _ = mf::codec_api_set_bool(mft, &CODECAPI_AV_LOW_LATENCY_MODE, true);

            // Bind D3D11 Device Manager -> activates RTX/GPU NVDEC hardware decoding!
            let proc_msg: unsafe extern "system" fn(*mut c_void, u32, usize) -> i32 =
                std::mem::transmute(vtable_fn(mft, 23));
            let hw_accel = proc_msg(mft, MFT_MESSAGE_SET_D3D_MANAGER, dev_mgr as usize) == S_OK;

            // Set H.264 input type
            let mut in_mt: *mut c_void = null_mut();
            if mf::MFCreateMediaType(&mut in_mt) != S_OK || in_mt.is_null() {
                com_release(mft);
                return None;
            }
            let _ = mf::attr_set_guid(in_mt, &MF_MT_MAJOR_TYPE, &MF_MEDIA_TYPE_VIDEO);
            let _ = mf::attr_set_guid(in_mt, &MF_MT_SUBTYPE, &MF_VIDEO_FORMAT_H264);
            let _ = mf::attr_set_u32(in_mt, &MF_MT_INTERLACE_MODE, 2);
            let _ = mf::attr_set_u64(in_mt, &MF_MT_FRAME_SIZE, mf::pack_u64(width, height));
            let _ = mf::attr_set_u64(in_mt, &MF_MT_FRAME_RATE, mf::pack_u64(60, 1));
            let _ = mf::attr_set_u64(in_mt, &MF_MT_PIXEL_ASPECT_RATIO, mf::pack_u64(1, 1));

            let set_in: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> i32 =
                std::mem::transmute(vtable_fn(mft, 15));
            let hr_in = set_in(mft, 0, in_mt, 0);
            com_release(in_mt);
            if hr_in != S_OK {
                com_release(mft);
                return None;
            }

            if !Self::select_nv12_output_type(mft) {
                com_release(mft);
                return None;
            }

            let (provides, out_sz) = Self::query_output_stream_info(mft);
            let _ = proc_msg(mft, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
            let _ = proc_msg(mft, MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);

            Some((mft, hw_accel, provides, out_sz))
        }
    }

    unsafe fn select_nv12_output_type(mft: *mut c_void) -> bool {
        unsafe {
            let get_avail: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(mft, 14));
            let set_out: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> i32 =
                std::mem::transmute(vtable_fn(mft, 16));

            for idx in 0..32u32 {
                let mut mt: *mut c_void = null_mut();
                if get_avail(mft, 0, idx, &mut mt) != S_OK || mt.is_null() {
                    break;
                }
                let is_nv12 = mf::attr_get_guid(mt, &MF_MT_SUBTYPE) == Some(MF_VIDEO_FORMAT_NV12);
                if is_nv12 {
                    let ok = set_out(mft, 0, mt, 0) == S_OK;
                    com_release(mt);
                    if ok {
                        return true;
                    }
                } else {
                    com_release(mt);
                }
            }
            false
        }
    }

    unsafe fn query_output_stream_info(mft: *mut c_void) -> (bool, u32) {
        unsafe {
            let get_out_info: unsafe extern "system" fn(
                *mut c_void,
                u32,
                *mut MftOutputStreamInfo,
            ) -> i32 = std::mem::transmute(vtable_fn(mft, 7));
            let mut osi = MftOutputStreamInfo {
                flags: 0,
                cb_size: 0,
                cb_alignment: 0,
            };
            let _ = get_out_info(mft, 0, &mut osi);
            let provides = (osi.flags
                & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES))
                != 0;
            let out_sz = osi.cb_size.max(3840 * 2176 * 3 / 2);
            (provides, out_sz)
        }
    }

    unsafe fn ensure_vp_and_backbuffer(&mut self, in_w: u32, in_h: u32) -> bool {
        if self.swap_chain.is_null() {
            return true;
        }
        unsafe {
            let need_vp = match &self.vp {
                Some(vp) => vp.dims() != (in_w, in_h, self.win_w, self.win_h),
                None => true,
            };
            if need_vp {
                com_release(self.backbuffer_ov);
                self.backbuffer_ov = null_mut();
                self.vp = GpuVideoProcessor::new(
                    self.device,
                    self.context,
                    in_w,
                    in_h,
                    self.win_w.max(1),
                    self.win_h.max(1),
                );
            }
            let Some(ref vp) = self.vp else {
                return false;
            };
            if self.backbuffer_ov.is_null() {
                let get_buf: unsafe extern "system" fn(
                    *mut c_void,
                    u32,
                    *const mf::Guid,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(vtable_fn(self.swap_chain, 9));
                let mut bb: *mut c_void = null_mut();
                if get_buf(self.swap_chain, 0, &IID_ID3D11_TEXTURE2D, &mut bb) != S_OK || bb.is_null()
                {
                    return false;
                }
                self.backbuffer_ov = vp.create_output_view(bb).unwrap_or(null_mut());
                com_release(bb);
            }
            !self.backbuffer_ov.is_null()
        }
    }

    unsafe fn resize_buffers_only(&mut self, w: u32, h: u32) -> bool {
        if self.swap_chain.is_null() || w == 0 || h == 0 {
            return true;
        }
        unsafe {
            com_release(self.backbuffer_ov);
            self.backbuffer_ov = null_mut();
            self.vp = None;
            com_release(self.sharp_backbuffer_ov);
            self.sharp_backbuffer_ov = null_mut();
            self.sharp_vp = None;
            // Microsoft D3D11/DXGI contract: clear bound state + flush deferred command buffer
            // before ResizeBuffers so zero driver references to backbuffer textures remain!
            mf::d3d11_context_clear_state(self.context);
            mf::d3d11_context_flush(self.context);

            let resize_bufs: unsafe extern "system" fn(
                *mut c_void,
                u32,
                u32,
                u32,
                u32,
                u32,
            ) -> i32 = std::mem::transmute(vtable_fn(self.swap_chain, 13));
            let hr = resize_bufs(
                self.swap_chain,
                0,
                w,
                h,
                DXGI_FORMAT_B8G8R8A8_UNORM,
                self.sc_flags,
            );
            if hr == S_OK {
                self.win_w = w;
                self.win_h = h;
                return true;
            }
            crate::server::log_viewer_telemetry(format!(
                "[Viewer] ResizeBuffers({w}x{h}) FAILED hr=0x{:08X} — recreating SwapChain",
                hr as u32
            ));
            // Never stay stuck at stale SwapChain dimensions: recreate SwapChain cleanly!
            if self.frame_waitable != 0 {
                let _ = CloseHandle(self.frame_waitable);
                self.frame_waitable = 0;
            }
            com_release(self.swap_chain);
            self.swap_chain = null_mut();
            self.sc_flags = 0;
            if self.hwnd != 0
                && let Some((sc, flags, wait_h, tearing)) =
                    Self::create_swap_chain(self.device, self.hwnd, w, h)
            {
                self.swap_chain = sc;
                self.sc_flags = flags;
                self.frame_waitable = wait_h;
                self.allow_tearing = tearing;
                self.win_w = w;
                self.win_h = h;
                true
            } else {
                false
            }
        }
    }

    /// Resize the SwapChain cleanly on `WM_SIZE` / `WM_DPICHANGED` and immediately re-present the cached frame.
    /// Returns `false` only on unrecoverable SwapChain/device loss (caller should recreate `HwH264Presenter`).
    pub fn resize(&mut self, w: u32, h: u32) -> bool {
        if self.swap_chain.is_null() || w == 0 || h == 0 {
            return true;
        }
        if self.win_w == w && self.win_h == h {
            let _ = self.present_cached();
            return true;
        }
        let ok = unsafe { self.resize_buffers_only(w, h) };
        if ok {
            let _ = self.present_cached();
        }
        ok
    }

    /// Re-present the most recently shown GPU frame (lossless 4:4:4 sharp surface if active,
    /// otherwise last decoded H.264 sample) on `WM_PAINT` / window resize.
    pub fn present_cached(&mut self) -> bool {
        if self.swap_chain.is_null() {
            return false;
        }
        if self.sharp_active
            && !self.sharp_tex.is_null()
            && self.sharp_dims.0 > 0
            && self.sharp_dims.1 > 0
        {
            return unsafe { self.present_sharp_tex() };
        }
        if self.last_sample.is_null() {
            return false;
        }
        unsafe { self.present_sample(self.last_sample) }
    }

    #[cfg(test)]
    pub fn is_sharp_active(&self) -> bool {
        self.sharp_active
    }

    unsafe fn ensure_sharp_tex(&mut self, w: u32, h: u32) -> bool {
        if !self.sharp_tex.is_null() && self.sharp_dims == (w, h) {
            return true;
        }
        unsafe {
            com_release(self.sharp_tex);
            self.sharp_tex = null_mut();
            com_release(self.sharp_backbuffer_ov);
            self.sharp_backbuffer_ov = null_mut();
            self.sharp_vp = None;
            self.sharp_dims = (0, 0);
            self.sharp_has_full = false;

            let create_tex: unsafe extern "system" fn(
                *mut c_void,
                *const D3d11Texture2dDesc,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(self.device, 5));
            let tdesc = D3d11Texture2dDesc {
                width: w,
                height: h,
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                sample_count: 1,
                sample_quality: 0,
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            let mut t: *mut c_void = null_mut();
            if create_tex(self.device, &tdesc, null(), &mut t) != S_OK || t.is_null() {
                return false;
            }
            self.sharp_tex = t;
            self.sharp_dims = (w, h);
            true
        }
    }

    unsafe fn ensure_sharp_vp_and_backbuffer(&mut self, in_w: u32, in_h: u32) -> bool {
        if self.swap_chain.is_null() {
            return true;
        }
        unsafe {
            let need_vp = match &self.sharp_vp {
                Some(vp) => vp.dims() != (in_w, in_h, self.win_w, self.win_h),
                None => true,
            };
            if need_vp {
                com_release(self.sharp_backbuffer_ov);
                self.sharp_backbuffer_ov = null_mut();
                self.sharp_vp = GpuVideoProcessor::new(
                    self.device,
                    self.context,
                    in_w,
                    in_h,
                    self.win_w.max(1),
                    self.win_h.max(1),
                );
            }
            let Some(ref vp) = self.sharp_vp else {
                return false;
            };
            if self.sharp_backbuffer_ov.is_null() {
                let get_buf: unsafe extern "system" fn(
                    *mut c_void,
                    u32,
                    *const mf::Guid,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(vtable_fn(self.swap_chain, 9));
                let mut bb: *mut c_void = null_mut();
                if get_buf(self.swap_chain, 0, &IID_ID3D11_TEXTURE2D, &mut bb) != S_OK || bb.is_null()
                {
                    return false;
                }
                self.sharp_backbuffer_ov = vp.create_output_view(bb).unwrap_or(null_mut());
                com_release(bb);
            }
            !self.sharp_backbuffer_ov.is_null()
        }
    }

    /// Present the native 4:4:4 lossless BGRA texture onto the existing SwapChain.
    /// Uses bit-exact `CopyResource` when native 1:1 (e.g. 4K fullscreen), or GPU `VideoProcessorBlt`
    /// with aspect-ratio fitting when windowed/scaled.
    unsafe fn present_sharp_tex(&mut self) -> bool {
        if self.swap_chain.is_null() || self.sharp_tex.is_null() {
            return false;
        }
        let (sw, sh) = self.sharp_dims;
        if sw == 0 || sh == 0 {
            return false;
        }
        unsafe {
            if self.hwnd != 0 {
                let cr = win32::get_client_rect(self.hwnd);
                let cw = (cr.right - cr.left).max(0) as u32;
                let ch = (cr.bottom - cr.top).max(0) as u32;
                if cw > 0
                    && ch > 0
                    && (cw != self.win_w || ch != self.win_h)
                    && !self.resize_buffers_only(cw, ch)
                {
                    return false;
                }
            }

            if self.frame_waitable != 0 {
                let _ = WaitForSingleObject(self.frame_waitable, 0);
            }

            let copied = if sw == self.win_w && sh == self.win_h {
                // Exact 1:1 native match -> bit-exact VRAM copy directly into SwapChain backbuffer!
                let get_buf: unsafe extern "system" fn(
                    *mut c_void,
                    u32,
                    *const mf::Guid,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(vtable_fn(self.swap_chain, 9));
                let mut bb: *mut c_void = null_mut();
                if get_buf(self.swap_chain, 0, &IID_ID3D11_TEXTURE2D, &mut bb) == S_OK
                    && !bb.is_null()
                {
                    let copy_res: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) =
                        std::mem::transmute(vtable_fn(self.context, 47));
                    copy_res(self.context, bb, self.sharp_tex);
                    com_release(bb);
                    true
                } else {
                    false
                }
            } else {
                if !self.ensure_sharp_vp_and_backbuffer(sw, sh) {
                    return false;
                }
                let Some(ref vp) = self.sharp_vp else {
                    return false;
                };
                let Some(iv) = vp.create_input_view(self.sharp_tex, 0) else {
                    return false;
                };
                let src_rc = RECT {
                    left: 0,
                    top: 0,
                    right: sw as i32,
                    bottom: sh as i32,
                };
                let (dx, dy, dw, dh) =
                    win32::fit_rect(self.win_w as i32, self.win_h as i32, sw as i32, sh as i32);
                let dst_rc = RECT {
                    left: dx,
                    top: dy,
                    right: dx + dw,
                    bottom: dy + dh,
                };
                let black = D3d11VideoColorRgba {
                    r: 0.0,
                    g: 0.0,
                    b: 0.0,
                    a: 1.0,
                };
                let ok = vp.blt(iv, self.sharp_backbuffer_ov, Some(src_rc), Some(dst_rc), Some(black));
                com_release(iv);
                ok
            };

            if !copied {
                return false;
            }

            let present: unsafe extern "system" fn(*mut c_void, u32, u32) -> i32 =
                std::mem::transmute(vtable_fn(self.swap_chain, 8));
            let hr = present(self.swap_chain, 0, 0);
            hr >= 0 && self.hwnd != 0
        }
    }

    /// Decode a `VIDEO_CODEC_LOSSLESS_TILES` static 4:4:4 refinement packet, upload ONLY the dirty
    /// bounding box to `sharp_tex`, and present it directly on the existing H.264 SwapChain.
    /// Never resets or flushes the hardware H.264 decoder, so motion resumes on the next P-frame!
    pub fn present_lossless_tiles(
        &mut self,
        width: u16,
        height: u16,
        keyframe: bool,
        payload: &[u8],
    ) -> Result<bool, &'static str> {
        let w = width as u32;
        let h = height as u32;
        if w < 64 || h < 64 || payload.is_empty() {
            return Ok(false);
        }
        if !keyframe && (!self.sharp_has_full || self.sharp_dims != (w, h)) {
            return Ok(false);
        }

        let t0 = std::time::Instant::now();
        let prep = crate::screen::prepare_frame(payload, &mut self.sharp_scratch)
            .map_err(|_| "lossless tile decompress failed")?;

        if !keyframe && prep.is_empty() {
            // Unchanged static frame: re-present already-cached lossless texture with 0 GPU upload!
            self.pace_queue.clear();
            self.pace_backlog_ticks = 0;
            self.sharp_active = true;
            let ok = if self.swap_chain.is_null() {
                true
            } else {
                unsafe { self.present_sharp_tex() }
            };
            self.last_present_us = t0.elapsed().as_micros() as u64;
            return Ok(ok);
        }

        let bounds = self
            .sharp_decoder
            .apply_prepared(width, height, keyframe, prep)
            .map_err(|_| "lossless tile apply failed")?;

        let need_full_upload =
            keyframe || !self.sharp_has_full || self.sharp_dims != (w, h) || self.sharp_tex.is_null();
        if !unsafe { self.ensure_sharp_tex(w, h) } {
            return Err("sharp BGRA texture alloc failed");
        }

        let stride = (w as usize) * 4;
        unsafe {
            let upd: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                u32,
                *const SharpD3d11Box,
                *const c_void,
                u32,
                u32,
            ) = std::mem::transmute(vtable_fn(self.context, 48));
            if need_full_upload {
                upd(
                    self.context,
                    self.sharp_tex,
                    0,
                    null(),
                    self.sharp_decoder.bgra.as_ptr().cast::<c_void>(),
                    stride as u32,
                    (stride * h as usize) as u32,
                );
            } else {
                let l = bounds.left.min(w);
                let t = bounds.top.min(h);
                let r = bounds.right.min(w);
                let b = bounds.bottom.min(h);
                if r > l && b > t {
                    let bx = SharpD3d11Box {
                        left: l,
                        top: t,
                        front: 0,
                        right: r,
                        bottom: b,
                        back: 1,
                    };
                    let src_ptr = self
                        .sharp_decoder
                        .bgra
                        .as_ptr()
                        .add((t as usize) * stride + (l as usize) * 4);
                    upd(
                        self.context,
                        self.sharp_tex,
                        0,
                        &bx,
                        src_ptr.cast::<c_void>(),
                        stride as u32,
                        0,
                    );
                }
            }
        }

        self.sharp_has_full = true;
        self.sharp_active = true;
        self.pace_queue.clear();
        self.pace_backlog_ticks = 0;

        let ok = if self.swap_chain.is_null() {
            true
        } else {
            unsafe { self.present_sharp_tex() }
        };
        self.last_present_us = t0.elapsed().as_micros() as u64;
        Ok(ok)
    }

    unsafe fn present_sample(&mut self, sample: *mut c_void) -> bool {
        self.sharp_active = false;
        unsafe {
            if self.swap_chain.is_null() {
                let get_buf: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                    std::mem::transmute(vtable_fn(sample, 40));
                let mut mbuf: *mut c_void = null_mut();
                if get_buf(sample, 0, &mut mbuf) != S_OK || mbuf.is_null() {
                    return false;
                }
                if let Some(dxgi_buf) = com_qi(mbuf, &IID_IMF_DXGI_BUFFER) {
                    self.last_decoded_gpu = true;
                    com_release(dxgi_buf);
                } else {
                    self.last_decoded_gpu = false;
                }
                com_release(mbuf);
                return true;
            }
            let Some((tex, sub_idx, tex_w, tex_h, owns_tex)) = self.sample_texture(sample) else {
                return false;
            };
            let ok = self.blit_present(tex, sub_idx, tex_w, tex_h);
            if owns_tex {
                com_release(tex);
            }
            ok
        }
    }

    /// Resolve a decoded `IMFSample` to its GPU NV12 texture (+ array slice and surface size).
    /// Returns `owns_tex = true` when the caller must `Release` the texture.
    unsafe fn sample_texture(&mut self, sample: *mut c_void) -> Option<(*mut c_void, u32, u32, u32, bool)> {
        unsafe {
            let get_buf: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(sample, 40));
            let mut mbuf: *mut c_void = null_mut();
            if get_buf(sample, 0, &mut mbuf) != S_OK || mbuf.is_null() {
                return None;
            }

            let mut tex: *mut c_void = null_mut();
            let mut sub_idx: u32 = 0;
            let mut tex_w = self.vid_w;
            let mut tex_h = self.vid_h;
            let mut owns_tex = false;

            if let Some(dxgi_buf) = com_qi(mbuf, &IID_IMF_DXGI_BUFFER) {
                self.last_decoded_gpu = true;
                // ZERO-COPY GPU PATH: NV12 texture is ALREADY inside RTX VRAM!
                let get_res: unsafe extern "system" fn(
                    *mut c_void,
                    *const mf::Guid,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(vtable_fn(dxgi_buf, 3));
                let get_sub: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
                    std::mem::transmute(vtable_fn(dxgi_buf, 4));
                if get_res(dxgi_buf, &IID_ID3D11_TEXTURE2D, &mut tex) == S_OK && !tex.is_null() {
                    let _ = get_sub(dxgi_buf, &mut sub_idx);
                    owns_tex = true;
                    let get_desc: unsafe extern "system" fn(*mut c_void, *mut D3d11Texture2dDesc) =
                        std::mem::transmute(vtable_fn(tex, 10));
                    let mut desc: D3d11Texture2dDesc = zeroed();
                    get_desc(tex, &mut desc);
                    if desc.width > 0 && desc.height > 0 {
                        tex_w = desc.width;
                        tex_h = desc.height;
                    }
                }
                com_release(dxgi_buf);
            } else {
                self.last_decoded_gpu = false;
                // Software-decode fallback: upload NV12 system memory once to our GPU NV12 texture
                let aligned_h = (self.vid_h + 15) & !15;
                if self.sw_nv12_tex.is_null()
                    || self.sw_nv12_w != self.vid_w
                    || self.sw_nv12_h != aligned_h
                {
                    com_release(self.sw_nv12_tex);
                    self.sw_nv12_tex = null_mut();
                    let create_tex: unsafe extern "system" fn(
                        *mut c_void,
                        *const D3d11Texture2dDesc,
                        *const c_void,
                        *mut *mut c_void,
                    ) -> i32 = std::mem::transmute(vtable_fn(self.device, 5));
                    let tdesc = D3d11Texture2dDesc {
                        width: self.vid_w,
                        height: aligned_h,
                        mip_levels: 1,
                        array_size: 1,
                        format: DXGI_FORMAT_NV12,
                        sample_count: 1,
                        sample_quality: 0,
                        usage: D3D11_USAGE_DEFAULT,
                        bind_flags: D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET,
                        cpu_access_flags: 0,
                        misc_flags: 0,
                    };
                    let mut t: *mut c_void = null_mut();
                    if create_tex(self.device, &tdesc, null(), &mut t) == S_OK && !t.is_null() {
                        self.sw_nv12_tex = t;
                        self.sw_nv12_w = self.vid_w;
                        self.sw_nv12_h = aligned_h;
                    }
                }
                if !self.sw_nv12_tex.is_null() {
                    let lock_fn: unsafe extern "system" fn(
                        *mut c_void,
                        *mut *mut u8,
                        *mut u32,
                        *mut u32,
                    ) -> i32 = std::mem::transmute(vtable_fn(mbuf, 3));
                    let unlock_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                        std::mem::transmute(vtable_fn(mbuf, 4));
                    let mut ptr: *mut u8 = null_mut();
                    let mut max_l: u32 = 0;
                    let mut cur_l: u32 = 0;
                    if lock_fn(mbuf, &mut ptr, &mut max_l, &mut cur_l) == S_OK && !ptr.is_null() {
                        let upd: unsafe extern "system" fn(
                            *mut c_void,
                            *mut c_void,
                            u32,
                            *const c_void,
                            *const c_void,
                            u32,
                            u32,
                        ) = std::mem::transmute(vtable_fn(self.context, 48));
                        upd(
                            self.context,
                            self.sw_nv12_tex,
                            0,
                            null(),
                            ptr.cast::<c_void>(),
                            self.vid_w,
                            self.vid_w * aligned_h,
                        );
                        let _ = unlock_fn(mbuf);
                        tex = self.sw_nv12_tex;
                        tex_w = self.vid_w;
                        tex_h = aligned_h;
                    }
                }
            }
            com_release(mbuf);

            if tex.is_null() {
                return None;
            }
            Some((tex, sub_idx, tex_w, tex_h, owns_tex))
        }
    }

    /// `VideoProcessorBlt` an NV12 texture (slice `sub_idx`) into the SwapChain backbuffer and Present.
    /// Never releases `tex` (owned by the caller).
    unsafe fn blit_present(&mut self, tex: *mut c_void, sub_idx: u32, tex_w: u32, tex_h: u32) -> bool {
        unsafe {
            // Always self-heal any SwapChain <-> child HWND dimension drift (e.g. mixed-DPI monitor
            // move or maximize race) right before blitting so video NEVER clips or offsets!
            if self.hwnd != 0 {
                let cr = win32::get_client_rect(self.hwnd);
                let cw = (cr.right - cr.left).max(0) as u32;
                let ch = (cr.bottom - cr.top).max(0) as u32;
                if cw > 0 && ch > 0 && (cw != self.win_w || ch != self.win_h) && !self.resize_buffers_only(cw, ch) {
                    return false;
                }
            }

            if !self.ensure_vp_and_backbuffer(tex_w, tex_h) {
                return false;
            }

            let Some(ref vp) = self.vp else {
                return false;
            };

            let Some(iv) = vp.create_input_view(tex, sub_idx) else {
                return false;
            };

            // Crop exact active 4K region (e.g. 3840x2160 inside 3840x2176 H.264 macroblock surface)
            let src_rc = RECT {
                left: 0,
                top: 0,
                right: self.vid_w.min(tex_w) as i32,
                bottom: self.vid_h.min(tex_h) as i32,
            };
            let (dx, dy, dw, dh) = win32::fit_rect(
                self.win_w as i32,
                self.win_h as i32,
                self.vid_w as i32,
                self.vid_h as i32,
            );
            let dst_rc = RECT {
                left: dx,
                top: dy,
                right: dx + dw,
                bottom: dy + dh,
            };
            let slate = D3d11VideoColorRgba {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 1.0,
            };

            if self.frame_waitable != 0 {
                // Non-blocking drain keeps DXGI's waitable frame-latency semaphore balanced
                // while preserving 0.2ms Mailbox Present(0, 0) on cross-adapter monitors!
                let _ = WaitForSingleObject(self.frame_waitable, 0);
            }

            let ok = vp.blt(iv, self.backbuffer_ov, Some(src_rc), Some(dst_rc), Some(slate));
            com_release(iv);
            if !ok {
                return false;
            }

            // Tear-free Mailbox Flip: Present(0, 0) WITHOUT ALLOW_TEARING never tears mid-scanout
            // and instructs DWM to discard superseded frames and scan out ONLY complete frames at VBlank!
            let present: unsafe extern "system" fn(*mut c_void, u32, u32) -> i32 =
                std::mem::transmute(vtable_fn(self.swap_chain, 8));
            let hr = present(self.swap_chain, 0, 0);
            if hr < 0 {
                crate::server::log_viewer_telemetry(format!(
                    "[Viewer] SwapChain::Present FAILED hr=0x{:08X} ({}x{})",
                    hr as u32, self.win_w, self.win_h
                ));
            }
            hr >= 0 && self.hwnd != 0
        }
    }

    /// Enable / disable vsync-paced presentation. Disabling drops any queued (not yet shown) frames.
    pub fn set_paced(&mut self, on: bool) {
        if self.pace_mode != on {
            self.pace_mode = on;
            self.pace_queue.clear();
            self.pace_backlog_ticks = 0;
        }
    }

    pub fn is_paced(&self) -> bool {
        self.pace_mode
    }

    /// Take (and reset) the vsync-pacing counters for telemetry.
    pub fn take_pace_stats(&mut self) -> PaceStats {
        std::mem::take(&mut self.pace_stats)
    }

    unsafe fn ensure_pace_ring(&mut self, w: u32, h: u32) -> bool {
        if self.pace_ring_dims == (w, h) && self.pace_ring.iter().all(|t| !t.is_null()) {
            return true;
        }
        unsafe {
            for t in self.pace_ring.iter_mut() {
                com_release(*t);
                *t = null_mut();
            }
            self.pace_queue.clear();
            self.pace_shown = None;
            self.pace_ring_dims = (0, 0);
            let create_tex: unsafe extern "system" fn(
                *mut c_void,
                *const D3d11Texture2dDesc,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(self.device, 5));
            let tdesc = D3d11Texture2dDesc {
                width: w,
                height: h,
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_NV12,
                sample_count: 1,
                sample_quality: 0,
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            for i in 0..PACE_RING_LEN {
                let mut t: *mut c_void = null_mut();
                if create_tex(self.device, &tdesc, null(), &mut t) != S_OK || t.is_null() {
                    for j in 0..i {
                        com_release(self.pace_ring[j]);
                        self.pace_ring[j] = null_mut();
                    }
                    return false;
                }
                self.pace_ring[i] = t;
            }
            self.pace_ring_dims = (w, h);
            true
        }
    }

    /// Copy a freshly decoded frame into a free NV12 pace-ring slot and queue it (FIFO, max
    /// `PACE_QUEUE_MAX`). Decoder surfaces are released immediately, so holding frames for vsync
    /// never starves the H.264 decoder's surface pool.
    unsafe fn pace_enqueue_sample(&mut self, sample: *mut c_void) -> bool {
        unsafe {
            let Some((tex, sub_idx, tex_w, tex_h, owns_tex)) = self.sample_texture(sample) else {
                return false;
            };
            let ok = self.ensure_pace_ring(tex_w, tex_h);
            let slot = if ok {
                (0..PACE_RING_LEN)
                    .map(|k| (self.pace_next + k) % PACE_RING_LEN)
                    .find(|s| Some(*s) != self.pace_shown && !self.pace_queue.contains(s))
            } else {
                None
            };
            if let Some(slot) = slot {
                // ID3D11DeviceContext::CopySubresourceRegion = slot 46
                let copy_sub: unsafe extern "system" fn(
                    *mut c_void,
                    *mut c_void,
                    u32,
                    u32,
                    u32,
                    u32,
                    *mut c_void,
                    u32,
                    *const c_void,
                ) = std::mem::transmute(vtable_fn(self.context, 46));
                copy_sub(self.context, self.pace_ring[slot], 0, 0, 0, 0, tex, sub_idx, null());
                self.pace_next = (slot + 1) % PACE_RING_LEN;
                self.pace_queue.push_back(slot);
                while self.pace_queue.len() > PACE_QUEUE_MAX {
                    self.pace_queue.pop_front();
                    self.pace_stats.dropped += 1;
                }
                self.pace_stats.max_queue = self.pace_stats.max_queue.max(self.pace_queue.len() as u32);
                self.pace_last_enqueue = Some(std::time::Instant::now());
            }
            if owns_tex {
                com_release(tex);
            }
            slot.is_some()
        }
    }

    /// One display refresh tick: present exactly one queued frame (oldest first). A transient
    /// 2-frame burst is spread over two refreshes instead of dropping one; a persistent backlog
    /// (sender slightly faster than the display, e.g. 60.00 vs 59.94 Hz) is trimmed after
    /// `PACE_BACKLOG_TICKS` consecutive ticks so latency stays bounded.
    pub fn present_paced_tick(&mut self) -> bool {
        if !self.pace_mode || self.swap_chain.is_null() {
            return false;
        }
        let Some(mut slot) = self.pace_queue.pop_front() else {
            if self
                .pace_last_enqueue
                .is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(50))
            {
                self.pace_stats.repeats += 1;
            }
            return false;
        };
        // Absorb transient 1-2 tick jitter bursts (0 drops!), but if >=1 extra frame persists
        // across `PACE_BACKLOG_TICKS` consecutive refreshes (sender slightly faster than display),
        // skip 1 frame so steady-state queue latency stays at 0 extra frames instead of +17..34ms!
        if self.pace_queue.is_empty() {
            self.pace_backlog_ticks = 0;
        } else {
            self.pace_backlog_ticks += 1;
            if self.pace_backlog_ticks >= PACE_BACKLOG_TICKS {
                if let Some(newer) = self.pace_queue.pop_front() {
                    slot = newer;
                    self.pace_stats.dropped += 1;
                }
                self.pace_backlog_ticks = 0;
            }
        }
        let tex = self.pace_ring[slot];
        let (w, h) = self.pace_ring_dims;
        self.sharp_active = false;
        let t_p = std::time::Instant::now();
        let ok = unsafe { self.blit_present(tex, 0, w, h) };
        self.last_present_us = t_p.elapsed().as_micros() as u64;
        self.pace_shown = Some(slot);
        self.pace_stats.presented += 1;
        ok
    }

    /// Decode one Annex-B H.264 packet on GPU hardware and present directly to SwapChain.
    /// Returns `Ok(decoded_frame_count)` (usually 1 on every low-latency packet!).
    #[cfg(test)]
    pub fn decode_and_present(
        &mut self,
        width: u32,
        height: u32,
        keyframe: bool,
        h264_data: &[u8],
    ) -> Result<u32, &'static str> {
        self.decode_packet(width, height, keyframe, h264_data, true)
    }

    /// Decode one Annex-B H.264 packet on GPU hardware, updating `last_sample`.
    /// When `present_now` is `false` (for intermediate packets in a burst), skips redundant
    /// `VideoProcessorBlt` + `Present` so SwapChain never backs up with stale intermediate frames!
    pub fn decode_packet(
        &mut self,
        width: u32,
        height: u32,
        keyframe: bool,
        h264_data: &[u8],
        present_now: bool,
    ) -> Result<u32, &'static str> {
        if h264_data.is_empty() {
            return Ok(0);
        }
        // Never feed orphan P-frames into a brand-new or flushed MFT decoder: CLSID_CMSH264DecoderMFT
        // silently returns MF_E_TRANSFORM_NEED_MORE_INPUT (Ok(0)) forever without an initial IDR!
        if !self.fed_keyframe && !keyframe {
            return Err("awaiting initial IDR keyframe");
        }
        self.vid_w = width;
        self.vid_h = height;

        unsafe {
            // Wrap H.264 Annex-B packet into an IMFSample
            let mut mbuf: *mut c_void = null_mut();
            if mf::MFCreateMemoryBuffer(h264_data.len() as u32, &mut mbuf) != S_OK || mbuf.is_null()
            {
                return Err("MFCreateMemoryBuffer failed");
            }
            let lock_fn: unsafe extern "system" fn(*mut c_void, *mut *mut u8, *mut u32, *mut u32) -> i32 =
                std::mem::transmute(vtable_fn(mbuf, 3));
            let unlock_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(mbuf, 4));
            let set_len: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
                std::mem::transmute(vtable_fn(mbuf, 6));

            let mut dst: *mut u8 = null_mut();
            let mut max_l: u32 = 0;
            let mut cur_l: u32 = 0;
            if lock_fn(mbuf, &mut dst, &mut max_l, &mut cur_l) != S_OK || dst.is_null() {
                com_release(mbuf);
                return Err("buffer lock failed");
            }
            std::ptr::copy_nonoverlapping(h264_data.as_ptr(), dst, h264_data.len());
            let _ = unlock_fn(mbuf);
            let _ = set_len(mbuf, h264_data.len() as u32);

            let mut sample: *mut c_void = null_mut();
            if mf::MFCreateSample(&mut sample) != S_OK || sample.is_null() {
                com_release(mbuf);
                return Err("MFCreateSample failed");
            }
            let add_buf: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(sample, 42));
            let _ = add_buf(sample, mbuf);
            com_release(mbuf);

            let dur: i64 = 166_667; // 60 fps nominal 100ns units
            let pts: i64 = (self.frame_idx as i64).saturating_mul(dur);
            self.frame_idx = self.frame_idx.wrapping_add(1);
            let set_time: unsafe extern "system" fn(*mut c_void, i64) -> i32 =
                std::mem::transmute(vtable_fn(sample, 36));
            let set_dur: unsafe extern "system" fn(*mut c_void, i64) -> i32 =
                std::mem::transmute(vtable_fn(sample, 38));
            let _ = set_time(sample, pts);
            let _ = set_dur(sample, dur);

            if keyframe {
                let _ = mf::attr_set_u32(sample, &MF_SAMPLE_EXTENSION_CLEAN_POINT, 1);
            }

            let proc_in: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> i32 =
                std::mem::transmute(vtable_fn(self.mft, 24));
            let hr_in = proc_in(self.mft, 0, sample, 0);
            com_release(sample);
            if hr_in != S_OK {
                // Flush and wait for next IDR keyframe
                self.fed_keyframe = false;
                let proc_msg: unsafe extern "system" fn(*mut c_void, u32, usize) -> i32 =
                    std::mem::transmute(vtable_fn(self.mft, 23));
                let _ = proc_msg(self.mft, MFT_MESSAGE_COMMAND_FLUSH, 0);
                return Err("decoder ProcessInput rejected");
            }
            if keyframe {
                self.fed_keyframe = true;
            }

            let proc_out: unsafe extern "system" fn(
                *mut c_void,
                u32,
                u32,
                *mut MftOutputDataBuffer,
                *mut u32,
            ) -> i32 = std::mem::transmute(vtable_fn(self.mft, 25));

            self.last_present_us = 0;
            let mut decoded: u32 = 0;
            for _ in 0..8 {
                let mut out_sample: *mut c_void = null_mut();
                if !self.mft_provides_samples {
                    if mf::MFCreateSample(&mut out_sample) != S_OK || out_sample.is_null() {
                        break;
                    }
                    let mut obuf: *mut c_void = null_mut();
                    if mf::MFCreateMemoryBuffer(self.output_buf_size, &mut obuf) != S_OK
                        || obuf.is_null()
                    {
                        com_release(out_sample);
                        break;
                    }
                    let add_b: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 =
                        std::mem::transmute(vtable_fn(out_sample, 42));
                    let _ = add_b(out_sample, obuf);
                    com_release(obuf);
                }

                let mut odb = MftOutputDataBuffer {
                    stream_id: 0,
                    sample: out_sample,
                    status: 0,
                    events: null_mut(),
                };
                let mut status: u32 = 0;
                let hr = proc_out(self.mft, 0, 1, &mut odb, &mut status);
                com_release(odb.events);

                if hr == MF_E_TRANSFORM_STREAM_CHANGE {
                    com_release(odb.sample);
                    if !Self::select_nv12_output_type(self.mft) {
                        return Err("stream change NV12 negotiate failed");
                    }
                    let (provides, out_sz) = Self::query_output_stream_info(self.mft);
                    self.mft_provides_samples = provides;
                    self.output_buf_size = out_sz;
                    continue;
                }
                if hr == MF_E_TRANSFORM_NEED_MORE_INPUT {
                    com_release(odb.sample);
                    break;
                }
                if hr != S_OK || odb.sample.is_null() {
                    com_release(odb.sample);
                    break;
                }

                // Cache latest GPU sample (AddRef kept by owning odb.sample)
                com_release(self.last_sample);
                self.last_sample = odb.sample;
                decoded += 1;
                if self.pace_mode && !self.swap_chain.is_null() {
                    // Zero-latency cold start: single clicks, typing, or the very first frame of a
                    // drag after >=60ms idle present immediately; continuous motion queues FIFO.
                    let cold_start = self.pace_queue.is_empty()
                        && self
                            .pace_last_enqueue
                            .is_none_or(|t| t.elapsed() >= std::time::Duration::from_millis(60));
                    if cold_start {
                        let t_p = std::time::Instant::now();
                        let _ = self.present_sample(odb.sample);
                        self.last_present_us = t_p.elapsed().as_micros() as u64;
                        self.pace_last_enqueue = Some(std::time::Instant::now());
                        self.pace_stats.presented += 1;
                    } else if !self.pace_enqueue_sample(odb.sample) {
                        // Could not queue (e.g. ring allocation failed): show it immediately instead.
                        let t_p = std::time::Instant::now();
                        let _ = self.present_sample(odb.sample);
                        self.last_present_us = t_p.elapsed().as_micros() as u64;
                    }
                }
            }
            if present_now && !self.pace_mode && decoded > 0 && !self.last_sample.is_null() {
                let t_p = std::time::Instant::now();
                let _ = self.present_sample(self.last_sample);
                self.last_present_us = t_p.elapsed().as_micros() as u64;
            }
            Ok(decoded)
        }
    }
}

impl Drop for HwH264Presenter {
    fn drop(&mut self) {
        unsafe {
            for t in self.pace_ring {
                com_release(t);
            }
            com_release(self.last_sample);
            if !self.mft.is_null() {
                let proc_msg: unsafe extern "system" fn(*mut c_void, u32, usize) -> i32 =
                    std::mem::transmute(vtable_fn(self.mft, 23));
                let _ = proc_msg(self.mft, MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
            }
            com_release(self.mft);
            com_release(self.sw_nv12_tex);
            com_release(self.sharp_backbuffer_ov);
            self.sharp_vp = None;
            com_release(self.sharp_tex);
            com_release(self.backbuffer_ov);
            self.vp = None;
            if self.frame_waitable != 0 {
                let _ = CloseHandle(self.frame_waitable);
                self.frame_waitable = 0;
            }
            com_release(self.swap_chain);
            com_release(self.dev_mgr);
            com_release(self.context);
            com_release(self.device);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hw_enc::HwH264EncoderCore;
    use std::time::Instant;

    #[test]
    fn test_hw_h264_gpu_encode_and_decode_roundtrip() {
        assert!(mf::ensure_mf_started());
        unsafe {
            // Create a real D3D11 hardware device on this machine's GPU
            let mut dev: *mut c_void = null_mut();
            let mut ctx: *mut c_void = null_mut();
            let mut fl: u32 = 0;
            let hr = mf::D3D11CreateDevice(
                null_mut(),
                D3D_DRIVER_TYPE_HARDWARE,
                0,
                D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                null(),
                0,
                D3D11_SDK_VERSION,
                &mut dev,
                &mut fl,
                &mut ctx,
            );
            assert_eq!(hr, S_OK, "D3D11CreateDevice hardware must succeed");

            for &(w, h) in &[(1920u32, 1080u32), (3840u32, 2160u32)] {
                let mut enc = HwH264EncoderCore::new(dev, ctx, w, h, 60)
                    .expect("Hardware H.264 encoder MFT must initialize on GPU");
                let mut dec = HwH264Presenter::new(0, w, h)
                    .expect("Hardware H.264 decoder MFT must initialize on GPU");

                let create_tex: unsafe extern "system" fn(
                    *mut c_void,
                    *const D3d11Texture2dDesc,
                    *const c_void,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(vtable_fn(dev, 5));
                let tdesc = D3d11Texture2dDesc {
                    width: w,
                    height: h,
                    mip_levels: 1,
                    array_size: 1,
                    format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    sample_count: 1,
                    sample_quality: 0,
                    usage: D3D11_USAGE_DEFAULT,
                    bind_flags: D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET,
                    cpu_access_flags: 0,
                    misc_flags: 0,
                };
                let mut bgra_tex: *mut c_void = null_mut();
                assert_eq!(create_tex(dev, &tdesc, null(), &mut bgra_tex), S_OK);

                let mut total_encoded = 0usize;
                let mut total_decoded = 0u32;
                let mut total_bytes = 0usize;
                let mut per_frame_dec = Vec::with_capacity(10);
                let t0 = Instant::now();
                for i in 0..10 {
                    if let Some(pkt) = enc.encode_bgra_texture(bgra_tex, i == 0) {
                        assert!(!pkt.data.is_empty());
                        total_encoded += 1;
                        total_bytes += pkt.data.len();
                        let n = dec
                            .decode_and_present(w, h, pkt.keyframe, &pkt.data)
                            .expect("HW H.264 decode must succeed");
                        per_frame_dec.push(n);
                        total_decoded += n;
                    }
                }
                let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
                eprintln!(
                    "[HW H.264 GPU Test {}x{}] encoder='{}' hw_dec={} gpu_surface={} encoded={} decoded={} per_frame={:?} avg_kb={:.1} total={:.2}ms ({:.2}ms/frame)",
                    w,
                    h,
                    enc.encoder_name,
                    dec.hw_accelerated,
                    dec.last_decoded_gpu,
                    total_encoded,
                    total_decoded,
                    per_frame_dec,
                    (total_bytes as f64) / (total_encoded.max(1) as f64 * 1024.0),
                    elapsed_ms,
                    elapsed_ms / 10.0
                );
                assert_eq!(total_encoded, 10, "expected strict 1-in-1-out encode at {w}x{h}");
                assert_eq!(total_decoded, 10, "expected strict 1-in-1-out decode at {w}x{h}");
                assert!(
                    per_frame_dec.iter().all(|&n| n >= 1),
                    "decoder buffered frames instead of 0-frame low-latency output at {w}x{h}: {per_frame_dec:?}"
                );

                com_release(bgra_tex);
                drop(enc);
                drop(dec);
            }
            com_release(ctx);
            com_release(dev);
        }
    }

    #[test]
    fn test_hw_h264_all_adapters_diag() {
        assert!(mf::ensure_mf_started());
        unsafe {
            let mut factory: *mut c_void = null_mut();
            assert_eq!(mf::CreateDXGIFactory1(&IID_IDXGI_FACTORY1, &mut factory), S_OK);
            let enum_adapters1: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(factory, 12));

            for ai in 0..8u32 {
                let mut adapter: *mut c_void = null_mut();
                if enum_adapters1(factory, ai, &mut adapter) != S_OK || adapter.is_null() {
                    break;
                }
                #[repr(C)]
                struct Desc {
                    description: [u16; 128],
                    vendor_id: u32,
                    pad: [u8; 44],
                }
                let get_desc: unsafe extern "system" fn(*mut c_void, *mut Desc) -> i32 =
                    std::mem::transmute(vtable_fn(adapter, 8));
                let mut d: Desc = zeroed();
                let _ = get_desc(adapter, &mut d);
                let end = d.description.iter().position(|&c| c == 0).unwrap_or(128);
                let name = String::from_utf16_lossy(&d.description[..end]);

                let mut dev: *mut c_void = null_mut();
                let mut ctx: *mut c_void = null_mut();
                let mut fl: u32 = 0;
                let hr = mf::D3D11CreateDevice(
                    adapter,
                    mf::D3D_DRIVER_TYPE_UNKNOWN,
                    0,
                    D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    null(),
                    0,
                    D3D11_SDK_VERSION,
                    &mut dev,
                    &mut fl,
                    &mut ctx,
                );
                com_release(adapter);
                if hr != S_OK || dev.is_null() || ctx.is_null() {
                    eprintln!("[Adapter #{ai}] '{name}' (0x{:04X}): D3D11CreateDevice failed hr=0x{hr:08X}", d.vendor_id);
                    continue;
                }
                let (w, h) = (3840u32, 2160u32);
                match HwH264EncoderCore::new(dev, ctx, w, h, 60) {
                    Some(mut enc) => {
                        let create_tex: unsafe extern "system" fn(
                            *mut c_void,
                            *const D3d11Texture2dDesc,
                            *const c_void,
                            *mut *mut c_void,
                        ) -> i32 = std::mem::transmute(vtable_fn(dev, 5));
                        let tdesc = D3d11Texture2dDesc {
                            width: w,
                            height: h,
                            mip_levels: 1,
                            array_size: 1,
                            format: DXGI_FORMAT_B8G8R8A8_UNORM,
                            sample_count: 1,
                            sample_quality: 0,
                            usage: D3D11_USAGE_DEFAULT,
                            bind_flags: D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET,
                            cpu_access_flags: 0,
                            misc_flags: 0,
                        };
                        let mut bgra: *mut c_void = null_mut();
                        assert_eq!(create_tex(dev, &tdesc, null(), &mut bgra), S_OK);
                        let mut dec = HwH264Presenter::new(0, w, h);
                        let mut enc_n = 0usize;
                        let mut kf_n = 0usize;
                        let mut dec_n = 0u32;
                        let mut bytes = 0usize;
                        let t0 = Instant::now();
                        for i in 0..10 {
                            if let Some(pkt) = enc.encode_bgra_texture(bgra, i == 0) {
                                enc_n += 1;
                                if pkt.keyframe {
                                    kf_n += 1;
                                }
                                bytes += pkt.data.len();
                                if let Some(ref mut dc) = dec {
                                    if let Ok(n) = dc.decode_and_present(w, h, pkt.keyframe, &pkt.data) {
                                        dec_n += n;
                                    }
                                }
                            }
                        }
                        let ms = t0.elapsed().as_secs_f64() * 1000.0;
                        eprintln!(
                            "[Adapter #{ai}] '{name}' (0x{:04X}) -> encoder='{}' encoded={enc_n}/10 kf={kf_n} decoded={dec_n} bytes={bytes} total={ms:.1}ms ({:.2}ms/f)",
                            d.vendor_id,
                            enc.encoder_name,
                            ms / 10.0
                        );
                        com_release(bgra);
                    }
                    None => {
                        eprintln!("[Adapter #{ai}] '{name}' (0x{:04X}) -> HwH264EncoderCore::new returned None", d.vendor_id);
                    }
                }
                com_release(ctx);
                com_release(dev);
            }
            com_release(factory);
        }
    }

    #[test]
    fn test_hw_h264_real_hwnd_swapchain_present() {
        unsafe extern "system" fn test_wnd_proc(
            hwnd: isize,
            msg: u32,
            wp: usize,
            lp: isize,
        ) -> isize {
            win32::default_wnd_proc(hwnd, msg, wp, lp)
        }
        assert!(mf::ensure_mf_started());
        // Create a real Win32 parent + WS_CHILD video HWND (exact match to viewer.rs!)
        // to measure SwapChain + VideoProcessorBlt(NV12->BGRA) + Present(0, ALLOW_TEARING) + Resize!
        let cls = "RustKvmHwDecTestWnd";
        let child_cls = "RustKvmHwDecTestChild";
        let bg = win32::create_solid_brush(win32::rgb(15, 23, 42));
        let _ = win32::register_main_window_class(cls, test_wnd_proc, bg);
        let parent = win32::create_resizable_window(cls, "HW H264 Test", 1280, 720)
            .expect("test window must create");
        let child = win32::create_video_child_window_at(parent, child_cls, test_wnd_proc, bg, 36)
            .expect("test child video window must create");

        unsafe {
            let mut dev: *mut c_void = null_mut();
            let mut ctx: *mut c_void = null_mut();
            let mut fl: u32 = 0;
            assert_eq!(
                mf::D3D11CreateDevice(
                    null_mut(),
                    D3D_DRIVER_TYPE_HARDWARE,
                    0,
                    D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    null(),
                    0,
                    D3D11_SDK_VERSION,
                    &mut dev,
                    &mut fl,
                    &mut ctx,
                ),
                S_OK
            );

            let (w, h) = (2560u32, 1440u32);
            let mut enc = HwH264EncoderCore::new(dev, ctx, w, h, 120)
                .expect("HW H.264 encoder must init");
            let mut pres = HwH264Presenter::new(child, w, h)
                .expect("HW H.264 SwapChain presenter must init on real WS_CHILD HWND");

            let create_tex: unsafe extern "system" fn(
                *mut c_void,
                *const D3d11Texture2dDesc,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(dev, 5));
            let tdesc = D3d11Texture2dDesc {
                width: w,
                height: h,
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                sample_count: 1,
                sample_quality: 0,
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            let mut bgra: *mut c_void = null_mut();
            assert_eq!(create_tex(dev, &tdesc, null(), &mut bgra), S_OK);

            // Pre-encode 30 packets so we time PURE decode + WS_CHILD SwapChain Present!
            let mut pkts = Vec::with_capacity(30);
            for i in 0..30 {
                if let Some(pkt) = enc.encode_bgra_texture(bgra, i == 0) {
                    pkts.push(pkt);
                }
            }
            let init_tearing = pres.allow_tearing();
            let mut presented = 0u32;
            let mut sum_dec_us = 0u64;
            let mut sum_pres_us = 0u64;
            let mut max_pres_us = 0u64;
            let t_all = Instant::now();
            for pkt in &pkts {
                let t0 = Instant::now();
                let n = pres
                    .decode_and_present(w, h, pkt.keyframe, &pkt.data)
                    .expect("decode_and_present on real WS_CHILD HWND must succeed");
                let tot = t0.elapsed().as_micros() as u64;
                let p_us = pres.last_present_us();
                sum_dec_us += tot.saturating_sub(p_us);
                sum_pres_us += p_us;
                if p_us > max_pres_us {
                    max_pres_us = p_us;
                }
                presented += n;
            }
            let all_ms = t_all.elapsed().as_secs_f64() * 1000.0;
            eprintln!(
                "[WS_CHILD-PRESENT-TEST] {w}x{h} -> {:?} | presented={presented}/{} ({:.1} fps) | init_tearing={init_tearing} final_tearing={} | dec={:.2}ms pres={:.2}ms (max {:.2}ms)",
                pres.win_dims(),
                pkts.len(),
                presented as f64 * 1000.0 / all_ms.max(0.1),
                pres.allow_tearing(),
                sum_dec_us as f64 / (presented.max(1) as f64 * 1000.0),
                sum_pres_us as f64 / (presented.max(1) as f64 * 1000.0),
                max_pres_us as f64 / 1000.0,
            );
            assert!(presented >= 25, "expected >=25 2K frames presented to WS_CHILD SwapChain, got {presented}");
            assert!(pres.hw_accelerated, "expected RTX hardware decode");
            assert!(pres.last_decoded_gpu, "expected zero-copy GPU NV12 surface");

            // Verify SwapChain resize + cached frame re-present works without error!
            assert!(pres.resize(1920, 1080), "resize must succeed");
            assert!(pres.present_cached(), "present_cached after resize must succeed");

            drop(pres);
            drop(enc);
            com_release(bgra);
            com_release(ctx);
            com_release(dev);
        }

        win32::destroy_window(child);
        win32::destroy_window(parent);
        win32::delete_gdi_object(bg);
    }

    #[test]
    fn test_hw_h264_gpu_downscale_4k_to_2k_and_1k() {
        assert!(mf::ensure_mf_started());
        unsafe {
            let mut dev: *mut c_void = null_mut();
            let mut ctx: *mut c_void = null_mut();
            let mut fl: u32 = 0;
            assert_eq!(
                mf::D3D11CreateDevice(
                    null_mut(),
                    D3D_DRIVER_TYPE_HARDWARE,
                    0,
                    D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    null(),
                    0,
                    D3D11_SDK_VERSION,
                    &mut dev,
                    &mut fl,
                    &mut ctx,
                ),
                S_OK
            );

            let create_tex: unsafe extern "system" fn(
                *mut c_void,
                *const D3d11Texture2dDesc,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(dev, 5));
            let tdesc = D3d11Texture2dDesc {
                width: 3840,
                height: 2160,
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                sample_count: 1,
                sample_quality: 0,
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            let mut bgra_4k: *mut c_void = null_mut();
            assert_eq!(create_tex(dev, &tdesc, null(), &mut bgra_4k), S_OK);

            for &(tw, th) in &[(2560u32, 1440u32), (1920u32, 1080u32)] {
                let mut enc = HwH264EncoderCore::new_scaled(dev, ctx, 3840, 2160, tw, th, 60)
                    .expect("GPU 4K->scaled HW H.264 encoder must init");
                let mut dec = HwH264Presenter::new(0, tw, th)
                    .expect("HW H.264 decoder must init for scaled target");
                let mut decoded = 0u32;
                for i in 0..6 {
                    if let Some(pkt) = enc.encode_bgra_texture(bgra_4k, i == 0) {
                        assert_eq!((pkt.width as u32, pkt.height as u32), (tw, th));
                        decoded += dec
                            .decode_and_present(tw, th, pkt.keyframe, &pkt.data)
                            .expect("scaled H.264 decode must succeed");
                    }
                }
                assert!(decoded >= 4, "expected >=4 decoded frames for 4K->{tw}x{th}, got {decoded}");
                drop(enc);
                drop(dec);
            }

            com_release(bgra_4k);
            com_release(ctx);
            com_release(dev);
        }
    }

    #[test]
    fn test_hw_h264_multimon_maximize_and_autosync_resize() {
        use crate::titlebar;
        unsafe extern "system" fn parent_proc(
            hwnd: isize,
            msg: u32,
            wp: usize,
            lp: isize,
        ) -> isize {
            match msg {
                titlebar::WM_NCCALCSIZE => {
                    if let Some(r) = titlebar::handle_nccalcsize(hwnd, wp, lp, false) {
                        return r;
                    }
                    win32::default_wnd_proc(hwnd, msg, wp, lp)
                }
                win32::WM_ERASEBKGND => 1,
                _ => win32::default_wnd_proc(hwnd, msg, wp, lp),
            }
        }
        unsafe extern "system" fn child_proc(
            hwnd: isize,
            msg: u32,
            wp: usize,
            lp: isize,
        ) -> isize {
            match msg {
                win32::WM_NCHITTEST => win32::HTTRANSPARENT,
                win32::WM_ERASEBKGND => 1,
                win32::WM_PAINT => {
                    win32::validate_window(hwnd);
                    0
                }
                _ => win32::default_wnd_proc(hwnd, msg, wp, lp),
            }
        }
        assert!(mf::ensure_mf_started());
        let bg = win32::create_solid_brush(win32::rgb(0, 0, 0));
        let cls = "RustKvmAutoSyncParent";
        let ccls = "RustKvmAutoSyncChild";
        let _ = win32::register_main_window_class(cls, parent_proc, bg);
        let parent = win32::create_resizable_window(cls, "AutoSyncTest", 1280, 720).unwrap();
        titlebar::extend_dwm_frame(parent);
        let top1 = titlebar::bar_height(parent, false);
        let child = win32::create_video_child_window_at(parent, ccls, child_proc, bg, top1).unwrap();

        unsafe {
            let mut dev: *mut c_void = null_mut();
            let mut ctx: *mut c_void = null_mut();
            let mut fl: u32 = 0;
            assert_eq!(
                mf::D3D11CreateDevice(
                    null_mut(),
                    D3D_DRIVER_TYPE_HARDWARE,
                    0,
                    D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    null(),
                    0,
                    D3D11_SDK_VERSION,
                    &mut dev,
                    &mut fl,
                    &mut ctx,
                ),
                S_OK
            );
            let (w, h) = (2560u32, 1440u32);
            let mut enc = HwH264EncoderCore::new(dev, ctx, w, h, 60).unwrap();
            let mut pres = HwH264Presenter::new(child, w, h).unwrap();

            let create_tex: unsafe extern "system" fn(
                *mut c_void,
                *const D3d11Texture2dDesc,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(dev, 5));
            let tdesc = D3d11Texture2dDesc {
                width: w,
                height: h,
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                sample_count: 1,
                sample_quality: 0,
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            let mut bgra: *mut c_void = null_mut();
            assert_eq!(create_tex(dev, &tdesc, null(), &mut bgra), S_OK);

            let mut pkts = Vec::new();
            for i in 0..8 {
                if let Some(p) = enc.encode_bgra_texture(bgra, i == 0) {
                    pkts.push(p);
                }
            }

            // 0. Brand-new decoder MUST reject orphan P-frames immediately (triggering IDR request)
            // instead of silently returning Ok(0) forever!
            assert!(
                pres.decode_and_present(w, h, false, &pkts[1].data).is_err(),
                "fresh HwH264Presenter must reject non-keyframe before initial IDR"
            );

            // 1. Initial present (starting from IDR)
            for p in &pkts[..3] {
                assert!(pres.decode_and_present(w, h, p.keyframe, &p.data).unwrap() >= 1);
            }

            // 2. Resize child HWND directly WITHOUT calling pres.resize() (simulating missed WM_DPICHANGED / maximize race!)
            win32::position_child_window(child, 0, top1, 1800, 990);
            let cr = win32::get_client_rect(child);
            let exp_w = (cr.right - cr.left) as u32;
            let exp_h = (cr.bottom - cr.top) as u32;
            assert_eq!((exp_w, exp_h), (1800, 990));

            // Next decode_and_present MUST automatically self-heal SwapChain dimensions to match child HWND!
            for p in &pkts[3..6] {
                assert!(pres.decode_and_present(w, h, p.keyframe, &p.data).unwrap() >= 1);
            }
            assert_eq!(pres.win_dims(), (1800, 990), "present_sample must auto-sync SwapChain to child HWND");

            // 3. Explicit maximize-scale resize with ClearState+Flush
            win32::position_child_window(child, 0, top1, 3840, 1950);
            assert!(pres.resize(3840, 1950), "explicit 3840x1950 ResizeBuffers must succeed");
            for p in &pkts[6..8] {
                assert!(pres.decode_and_present(w, h, p.keyframe, &p.data).unwrap() >= 1);
            }
            let get_desc: unsafe extern "system" fn(*mut c_void, *mut DxgiSwapChainDesc) -> i32 =
                std::mem::transmute(vtable_fn(pres.swap_chain, 12));
            let mut scd: DxgiSwapChainDesc = zeroed();
            assert_eq!(get_desc(pres.swap_chain, &mut scd), S_OK);
            assert_eq!((scd.buffer_desc.width, scd.buffer_desc.height), (3840, 1950));
            assert_eq!(scd.buffer_count, 3);
            assert_eq!(scd.swap_effect, DXGI_SWAP_EFFECT_FLIP_DISCARD);
            assert_eq!(
                scd.flags,
                DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT,
                "Waitable Mailbox FLIP_DISCARD flag must survive ResizeBuffers"
            );
            assert_ne!(pres.frame_waitable, 0, "IDXGISwapChain2 waitable handle must be active");
            eprintln!(
                "[AUTO-SYNC-RESIZE-TEST] OK: Waitable 3-buf FLIP_DISCARD auto-healed to 1800x990 & resized to 3840x1950 (last pres={}us)",
                pres.last_present_us()
            );

            drop(pres);
            drop(enc);
            com_release(bgra);
            com_release(ctx);
            com_release(dev);
        }
        win32::destroy_window(child);
        win32::destroy_window(parent);
        win32::delete_gdi_object(bg);
    }

    #[test]
    fn test_nvenc_no_vbv_starvation_idr_flash() {
        use crate::nvenc::NvEncDirect;
        assert!(mf::ensure_mf_started());
        unsafe {
            let mut dev: *mut c_void = null_mut();
            let mut ctx: *mut c_void = null_mut();
            let mut fl: u32 = 0;
            if mf::D3D11CreateDevice(
                null_mut(),
                D3D_DRIVER_TYPE_HARDWARE,
                0,
                D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                null(),
                0,
                D3D11_SDK_VERSION,
                &mut dev,
                &mut fl,
                &mut ctx,
            ) != S_OK
                || dev.is_null()
            {
                return;
            }
            let (w, h) = (2560u32, 1440u32);
            let Ok(mut enc) = NvEncDirect::new(dev, w, h, 120) else {
                com_release(ctx);
                com_release(dev);
                return;
            };
            let mut dec = HwH264Presenter::new(0, w, h).expect("headless HW decoder must init");

            let upd_fn: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                u32,
                *const c_void,
                *const c_void,
                u32,
                u32,
            ) = std::mem::transmute(vtable_fn(ctx, 48));

            // High-contrast detailed UI pattern (text stripes + textured wallpaper)
            let mut nv12 = vec![128u8; (w * h * 3 / 2) as usize];
            for y in 0..h as usize {
                for x in 0..w as usize {
                    let hash = ((x.wrapping_mul(2654435761) ^ y.wrapping_mul(2246822519)) >> 24) as u8;
                    let in_win = (200..2200).contains(&x) && (160..1200).contains(&y);
                    nv12[y * w as usize + x] = if in_win {
                        if (y % 24) < 10 && (x % 14) < 9 && ((x * 7 + y * 13) & 3) == 0 {
                            28
                        } else {
                            235
                        }
                    } else {
                        84u8.wrapping_add(hash & 31)
                    };
                }
            }

            // Encode initial IDR + 15 moving P-frames + forced IDR (verifying 250ms VBV allows crisp IDRs > 64KB!)
            let mut idr_sizes = Vec::new();
            for fi in 0..17usize {
                let slot = fi % 4;
                upd_fn(ctx, enc.nv12_textures[slot], 0, null(), nv12.as_ptr().cast(), w, w * h);
                mf::d3d11_context_flush(ctx);
                let pkt = enc.encode_slot(slot, fi == 0 || fi == 16).expect("NVENC packet");
                if fi == 0 || fi == 16 {
                    assert!(pkt.keyframe);
                    idr_sizes.push(pkt.data.len());
                }
                let n = dec
                    .decode_and_present(w, h, pkt.keyframe, &pkt.data)
                    .expect("HW decode must succeed");
                assert_eq!(n, 1);
            }
            eprintln!(
                "[NVENC-VBV-TEST] 2560x1440 IDR sizes = {:?} bytes (zero 32KB CBR starvation!)",
                idr_sizes
            );
            assert!(
                idr_sizes.iter().all(|&sz| sz >= 64 * 1024),
                "250ms VBV + 24Mbps/60fps must allow >=64KB detailed 2K IDRs (got {:?})",
                idr_sizes
            );

            drop(dec);
            drop(enc);
            com_release(ctx);
            com_release(dev);
        }
    }

    #[test]
    fn test_vsync_pacer_vblank_and_paced_fifo_queue() {
        unsafe extern "system" fn test_wnd_proc(
            hwnd: isize,
            msg: u32,
            wp: usize,
            lp: isize,
        ) -> isize {
            win32::default_wnd_proc(hwnd, msg, wp, lp)
        }
        assert!(mf::ensure_mf_started());

        // 1) Verify real IDXGIOutput::WaitForVBlank across EVERY attached monitor (including cross-adapter
        //    AMD DISPLAY5 @ 59.94Hz as well as NVIDIA DISPLAY1/DISPLAY2 @ 144/160Hz!)
        let hmon = win32::monitor_handle_for_window(0);
        assert_ne!(hmon, 0, "primary HMONITOR must be non-zero");
        unsafe {
            #[repr(C)]
            struct DxgiOutputDesc {
                device_name: [u16; 32],
                desktop: RECT,
                attached: i32,
                rotation: u32,
                monitor: isize,
            }
            let mut factory: *mut c_void = null_mut();
            assert_eq!(mf::CreateDXGIFactory1(&IID_IDXGI_FACTORY1, &mut factory), S_OK);
            let enum_adapters1: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(factory, 12));
            let mut checked = 0u32;
            for ai in 0..8u32 {
                let mut adapter: *mut c_void = null_mut();
                if enum_adapters1(factory, ai, &mut adapter) != S_OK || adapter.is_null() {
                    break;
                }
                let enum_outputs: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                    std::mem::transmute(vtable_fn(adapter, 7));
                for oi in 0..8u32 {
                    let mut output: *mut c_void = null_mut();
                    if enum_outputs(adapter, oi, &mut output) != S_OK || output.is_null() {
                        break;
                    }
                    let get_desc: unsafe extern "system" fn(*mut c_void, *mut DxgiOutputDesc) -> i32 =
                        std::mem::transmute(vtable_fn(output, 7));
                    let mut d: DxgiOutputDesc = zeroed();
                    if get_desc(output, &mut d) == S_OK && d.attached != 0 && d.monitor != 0 {
                        let end = d.device_name.iter().position(|&c| c == 0).unwrap_or(32);
                        let name = String::from_utf16_lossy(&d.device_name[..end]);
                        let waiter = VblankWaiter::for_monitor(d.monitor)
                            .expect("VblankWaiter must find attached monitor");
                        assert!(waiter.wait(), "first WaitForVBlank on {name} must succeed");
                        let t0 = Instant::now();
                        assert!(waiter.wait(), "second WaitForVBlank on {name} must succeed");
                        let vb_ms = t0.elapsed().as_secs_f64() * 1000.0;
                        eprintln!("[VSYNC-PACE-TEST] {name} (adapter #{ai}) WaitForVBlank = {vb_ms:.2}ms");
                        assert!(
                            (2.0..=50.0).contains(&vb_ms),
                            "{name} vblank interval out of range: {vb_ms:.2}ms"
                        );
                        checked += 1;
                    }
                    com_release(output);
                }
                com_release(adapter);
            }
            com_release(factory);
            assert!(checked >= 1, "must verify WaitForVBlank on at least 1 attached monitor");
        }

        // 2) Verify paced NV12 ring CopySubresourceRegion + 1-frame jitter cushion + backlog trim
        let cls = "RustKvmPaceTestParent";
        let child_cls = "RustKvmPaceTestChild";
        let bg = win32::create_solid_brush(win32::rgb(0, 0, 0));
        let _ = win32::register_main_window_class(cls, test_wnd_proc, bg);
        let parent = win32::create_resizable_window(cls, "Pace Test", 1280, 720)
            .expect("pace parent window");
        let child = win32::create_video_child_window_at(parent, child_cls, test_wnd_proc, bg, 36)
            .expect("pace child window");

        unsafe {
            let mut dev: *mut c_void = null_mut();
            let mut ctx: *mut c_void = null_mut();
            let mut fl: u32 = 0;
            assert_eq!(
                mf::D3D11CreateDevice(
                    null_mut(),
                    D3D_DRIVER_TYPE_HARDWARE,
                    0,
                    D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    null(),
                    0,
                    D3D11_SDK_VERSION,
                    &mut dev,
                    &mut fl,
                    &mut ctx,
                ),
                S_OK
            );
            let (w, h) = (1920u32, 1080u32);
            let mut enc = HwH264EncoderCore::new(dev, ctx, w, h, 60).expect("enc");
            let mut pres = HwH264Presenter::new(child, w, h).expect("pres");
            pres.set_paced(true);
            assert!(pres.is_paced());

            let create_tex: unsafe extern "system" fn(
                *mut c_void,
                *const D3d11Texture2dDesc,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(dev, 5));
            let tdesc = D3d11Texture2dDesc {
                width: w,
                height: h,
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                sample_count: 1,
                sample_quality: 0,
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            let mut bgra: *mut c_void = null_mut();
            assert_eq!(create_tex(dev, &tdesc, null(), &mut bgra), S_OK);
            let upd: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                u32,
                *const c_void,
                *const c_void,
                u32,
                u32,
            ) = std::mem::transmute(vtable_fn(ctx, 48));

            // Encode 12 bright, distinct-luma frames so we also prove CopySubresourceRegion from
            // D3D11_BIND_DECODER NV12 array slices into `pace_ring` preserves real pixel data!
            let mut buf = vec![0u8; (w * h * 4) as usize];
            let mut pkts = Vec::with_capacity(12);
            for i in 0..12u8 {
                let lum = if i % 2 == 0 { 220u8 } else { 140u8 };
                for px in buf.chunks_exact_mut(4) {
                    px[0] = lum;
                    px[1] = lum;
                    px[2] = lum;
                    px[3] = 255;
                }
                upd(ctx, bgra, 0, null(), buf.as_ptr().cast(), w * 4, 0);
                mf::d3d11_context_flush(ctx);
                if let Some(p) = enc.encode_bgra_texture(bgra, i == 0) {
                    pkts.push(p);
                }
            }
            assert!(pkts.len() >= 10);

            // Frame 0 (cold start): presents immediately with 0 queue delay
            assert_eq!(pres.decode_packet(w, h, pkts[0].keyframe, &pkts[0].data, true).unwrap(), 1);
            assert_eq!(pres.pace_queue.len(), 0);
            assert_eq!(pres.pace_stats.presented, 1);

            // Frames 1 & 2 (jitter burst): both queued FIFO without dropping
            assert_eq!(pres.decode_packet(w, h, pkts[1].keyframe, &pkts[1].data, true).unwrap(), 1);
            assert_eq!(pres.decode_packet(w, h, pkts[2].keyframe, &pkts[2].data, true).unwrap(), 1);
            assert_eq!(pres.pace_queue.len(), 2);

            // Pixel proof: read back both queued NV12 pace_ring slots on the presenter's GPU device
            // to confirm CopySubresourceRegion copied distinct bright luma (~140 vs ~220, NOT black!)
            let (pw, ph) = pres.pace_ring_dims;
            let stg_desc = D3d11Texture2dDesc {
                width: pw,
                height: ph,
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_NV12,
                sample_count: 1,
                sample_quality: 0,
                usage: 3, // D3D11_USAGE_STAGING
                bind_flags: 0,
                cpu_access_flags: 0x20000, // D3D11_CPU_ACCESS_READ
                misc_flags: 0,
            };
            let create_p_tex: unsafe extern "system" fn(
                *mut c_void,
                *const D3d11Texture2dDesc,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(pres.device, 5));
            let copy_p: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) =
                std::mem::transmute(vtable_fn(pres.context, 47));
            #[repr(C)]
            struct MappedSubres {
                data: *mut u8,
                row_pitch: u32,
                depth_pitch: u32,
            }
            let map_p: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                u32,
                u32,
                u32,
                *mut MappedSubres,
            ) -> i32 = std::mem::transmute(vtable_fn(pres.context, 14));
            let unmap_p: unsafe extern "system" fn(*mut c_void, *mut c_void, u32) =
                std::mem::transmute(vtable_fn(pres.context, 15));
            let mut stg: *mut c_void = null_mut();
            assert_eq!(create_p_tex(pres.device, &stg_desc, null(), &mut stg), S_OK);
            let mut slot_y = Vec::new();
            for &slot in &pres.pace_queue {
                copy_p(pres.context, stg, pres.pace_ring[slot]);
                mf::d3d11_context_flush(pres.context);
                let mut m: MappedSubres = zeroed();
                assert_eq!(map_p(pres.context, stg, 0, 1, 0, &mut m), S_OK);
                let center_y = *m.data.add((ph as usize / 2) * m.row_pitch as usize + pw as usize / 2);
                unmap_p(pres.context, stg, 0);
                slot_y.push(center_y);
            }
            com_release(stg);
            eprintln!("[VSYNC-PACE-TEST] queued pace_ring center-Y pixels = {slot_y:?} (expected ~135 & ~204)");
            assert!(slot_y[0] >= 100 && slot_y[0] <= 170, "frame 1 pace_ring luma mismatch: {slot_y:?}");
            assert!(slot_y[1] >= 175 && slot_y[1] <= 240, "frame 2 pace_ring luma mismatch: {slot_y:?}");
            assert!(slot_y[1] > slot_y[0] + 40, "FIFO slots must preserve distinct frames: {slot_y:?}");

            // Tick 1 presents Frame 1 (leaves 1-frame cushion -> backlog_ticks=1); Frame 3 arrives;
            // Tick 2 presents Frame 2 (backlog_ticks=2); Tick 3 drains Frame 3 -> 0 drops across transient burst!
            assert!(pres.present_paced_tick());
            assert_eq!(pres.pace_queue.len(), 1);
            assert_eq!(pres.decode_packet(w, h, pkts[3].keyframe, &pkts[3].data, true).unwrap(), 1);
            assert!(pres.present_paced_tick());
            assert_eq!(pres.pace_queue.len(), 1);
            // Tick 3 drains Frame 3 -> 0 drops across the entire jitter cushion!
            assert!(pres.present_paced_tick());
            assert_eq!(pres.pace_queue.len(), 0);
            let s1 = pres.take_pace_stats();
            assert_eq!(s1.presented, 4);
            assert_eq!(s1.dropped, 0, "transient 1-frame jitter cushion must not drop frames: {s1:?}");

            // Persistent >=1-frame backlog across PACE_BACKLOG_TICKS (3) trims 1 frame back to 0 extra latency!
            assert_eq!(pres.decode_packet(w, h, pkts[4].keyframe, &pkts[4].data, true).unwrap(), 1);
            assert_eq!(pres.decode_packet(w, h, pkts[5].keyframe, &pkts[5].data, true).unwrap(), 1);
            assert_eq!(pres.pace_queue.len(), 2);
            assert!(pres.present_paced_tick()); // leaves 1 -> backlog_ticks=1
            assert_eq!(pres.decode_packet(w, h, pkts[6].keyframe, &pkts[6].data, true).unwrap(), 1);
            assert!(pres.present_paced_tick()); // leaves 1 -> backlog_ticks=2
            assert_eq!(pres.decode_packet(w, h, pkts[7].keyframe, &pkts[7].data, true).unwrap(), 1);
            assert!(pres.present_paced_tick()); // leaves 1 -> backlog_ticks=3 -> trims 1 back to 0!
            let s2 = pres.take_pace_stats();
            eprintln!("[VSYNC-PACE-TEST] phase1={s1:?} phase2(backlog-trim)={s2:?}");
            assert_eq!(s2.dropped, 1, "persistent >=1-frame backlog must trim 1 frame: {s2:?}");
            assert_eq!(pres.pace_queue.len(), 0);

            drop(pres);
            drop(enc);
            com_release(bgra);
            com_release(ctx);
            com_release(dev);
        }
        win32::destroy_window(child);
        win32::destroy_window(parent);
        win32::delete_gdi_object(bg);
    }

    #[test]
    fn test_hw_h264_and_lossless_sharp_tiles_on_same_swapchain() {
        use crate::screen::TileEncoder;

        unsafe extern "system" fn sharp_wnd_proc(
            hwnd: isize,
            msg: u32,
            wp: usize,
            lp: isize,
        ) -> isize {
            win32::default_wnd_proc(hwnd, msg, wp, lp)
        }
        assert!(mf::ensure_mf_started());
        let cls = "RustKvmSharpTestWnd";
        let child_cls = "RustKvmSharpTestChild";
        let bg = win32::create_solid_brush(win32::rgb(15, 23, 42));
        let _ = win32::register_main_window_class(cls, sharp_wnd_proc, bg);
        let parent = win32::create_resizable_window(cls, "Sharp 4:4:4 Test", 1280, 720)
            .expect("test window must create");
        let child = win32::create_video_child_window_at(parent, child_cls, sharp_wnd_proc, bg, 36)
            .expect("test child video window must create");

        unsafe {
            let mut dev: *mut c_void = null_mut();
            let mut ctx: *mut c_void = null_mut();
            let mut fl: u32 = 0;
            assert_eq!(
                mf::D3D11CreateDevice(
                    null_mut(),
                    D3D_DRIVER_TYPE_HARDWARE,
                    0,
                    D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    null(),
                    0,
                    D3D11_SDK_VERSION,
                    &mut dev,
                    &mut fl,
                    &mut ctx,
                ),
                S_OK
            );

            // H.264 stream at 1920x1080 while static lossless refinement upgrades to native 2560x1440!
            let (vw, vh) = (1920u32, 1080u32);
            let mut enc = HwH264EncoderCore::new(dev, ctx, vw, vh, 60)
                .expect("HW H.264 encoder must init");
            let mut pres = HwH264Presenter::new(child, vw, vh)
                .expect("HW H.264 SwapChain presenter must init");

            let create_tex: unsafe extern "system" fn(
                *mut c_void,
                *const D3d11Texture2dDesc,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(dev, 5));
            let tdesc = D3d11Texture2dDesc {
                width: vw,
                height: vh,
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                sample_count: 1,
                sample_quality: 0,
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            let mut bgra_h264: *mut c_void = null_mut();
            assert_eq!(create_tex(dev, &tdesc, null(), &mut bgra_h264), S_OK);

            // 1. Decode H.264 IDR + P-frame
            let p0 = enc.encode_bgra_texture(bgra_h264, true).expect("IDR");
            let p1 = enc.encode_bgra_texture(bgra_h264, false).expect("P1");
            assert_eq!(pres.decode_packet(vw, vh, p0.keyframe, &p0.data, true).unwrap(), 1);
            assert_eq!(pres.decode_packet(vw, vh, p1.keyframe, &p1.data, true).unwrap(), 1);
            assert!(!pres.is_sharp_active());

            // 2. Static lossless 4:4:4 upgrade at HIGHER native resolution (2560x1440) on SAME SwapChain
            let (sw, sh) = (1280usize, 720usize);
            let mut sharp_buf = vec![0u8; sw * sh * 4];
            for y in 0..sh {
                for x in 0..sw {
                    let off = (y * sw + x) * 4;
                    sharp_buf[off] = ((x * 5) & 0xFF) as u8;
                    sharp_buf[off + 1] = ((y * 3) & 0xFF) as u8;
                    sharp_buf[off + 2] = 0xCC;
                    sharp_buf[off + 3] = 0xFF;
                }
            }
            let mut tile_enc = TileEncoder::new();
            let (f_full, t_full) = tile_enc
                .encode_lossless_diff(&sharp_buf, sw * 4, sw, sh, None, true, true)
                .expect("sharp keyframe");
            assert!(t_full > 0);
            assert!(
                pres.present_lossless_tiles(f_full.width, f_full.height, f_full.keyframe, &f_full.data)
                    .unwrap()
            );
            assert!(pres.is_sharp_active(), "sharp_active must turn on after lossless present");

            // 3. Incremental 1-tile blinking-caret patch -> dirty-box UpdateSubresource + stays sharp
            for y in 130..160 {
                let off = (y * sw + 200) * 4;
                sharp_buf[off] = 0xFF;
                sharp_buf[off + 1] = 0xFF;
                sharp_buf[off + 2] = 0xFF;
            }
            let (f_caret, t_caret) = tile_enc
                .encode_lossless_diff(&sharp_buf, sw * 4, sw, sh, Some(&[(198, 128, 204, 162)]), false, false)
                .expect("caret patch");
            assert_eq!(t_caret, 1);
            assert!(
                pres.present_lossless_tiles(f_caret.width, f_caret.height, f_caret.keyframe, &f_caret.data)
                    .unwrap()
            );
            assert!(pres.is_sharp_active());
            assert!(pres.present_cached(), "WM_PAINT while static must re-present sharp_tex");

            // 4. Resize SwapChain to exact 1:1 native match -> exercises direct CopyResource fast path!
            assert!(pres.resize(sw as u32, sh as u32));
            assert!(pres.is_sharp_active());

            // 5. Resume H.264 P-frame WITHOUT needing an IDR (NVDEC DPB stayed intact!)
            let p2 = enc.encode_bgra_texture(bgra_h264, false).expect("P2");
            assert!(!p2.keyframe, "must resume directly with a P-frame, no IDR stall");
            assert_eq!(pres.decode_packet(vw, vh, p2.keyframe, &p2.data, true).unwrap(), 1);
            assert!(!pres.is_sharp_active(), "motion P-frame must switch back from sharp_active");

            // 6. Unchanged 4-byte re-present signal switches back to cached sharp_tex with 0 GPU upload
            let (f_unch, t_unch) = tile_enc
                .encode_lossless_diff(&sharp_buf, sw * 4, sw, sh, None, false, true)
                .expect("unchanged re-present signal");
            assert_eq!(t_unch, 0);
            assert!(
                pres.present_lossless_tiles(f_unch.width, f_unch.height, f_unch.keyframe, &f_unch.data)
                    .unwrap()
            );
            assert!(pres.is_sharp_active(), "0-tile signal must restore sharp_tex");

            drop(pres);
            drop(enc);
            com_release(bgra_h264);
            com_release(ctx);
            com_release(dev);
        }
        win32::destroy_window(child);
        win32::destroy_window(parent);
        win32::delete_gdi_object(bg);
    }
}
