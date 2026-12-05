//! Pure-GPU Zero-Copy Hardware H.264 Video Encoder (DXGI 1.2 -> D3D11 VideoProcessor -> Intel QSV / NVENC MFT).
//!
//! Zero CPU pixel readback:
//!   DWM Desktop Texture (VRAM BGRA)
//!     -> ID3D11VideoProcessor::VideoProcessorBlt (VRAM NV12, ~0.25 ms)
//!     -> MFCreateDXGISurfaceBuffer (zero-copy handle)
//!     -> Hardware H.264 MFT (Intel QuickSync / NVIDIA NVENC, Low-Latency, 0 B-frames, ~2 ms)
//!     -> Compact Annex-B H.264 NAL packet (~15-50 KB even at 4K 60fps!)

#![cfg(windows)]

use std::collections::VecDeque;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::mf::{
    self, CODECAPI_AV_LOW_LATENCY_MODE, CODECAPI_AVENC_COMMON_BUFFER_SIZE,
    CODECAPI_AVENC_COMMON_LOW_LATENCY, CODECAPI_AVENC_COMMON_MAX_BITRATE,
    CODECAPI_AVENC_COMMON_MEAN_BITRATE, CODECAPI_AVENC_COMMON_QUALITY_VS_SPEED,
    CODECAPI_AVENC_COMMON_RATE_CONTROL_MODE, CODECAPI_AVENC_H264_CABAC_ENABLE,
    CODECAPI_AVENC_MPV_DEFAULT_B_PICTURE_COUNT, CODECAPI_AVENC_MPV_GOP_SIZE,
    CODECAPI_AVENC_VIDEO_FORCE_KEY_FRAME, CODECAPI_AVENC_VIDEO_MAX_KEY_FRAME_DISTANCE,
    CODECAPI_AVENC_VIDEO_MAX_NUM_REF_FRAME, D3D_DRIVER_TYPE_UNKNOWN, D3D11_BIND_RENDER_TARGET,
    D3D11_BIND_SHADER_RESOURCE, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
    D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION, D3D11_USAGE_DEFAULT, DXGI_FORMAT_NV12,
    D3d11Texture2dDesc, E_AVENC_H264_PROFILE_HIGH, E_AVENC_H264_PROFILE_MAIN, E_AVENC_RC_CBR,
    GpuVideoProcessor, IID_ID3D11_TEXTURE2D, IID_IDXGI_DEVICE, IID_IDXGI_FACTORY1,
    IID_IDXGI_OUTPUT1, IID_IMF_MEDIA_EVENT_GENERATOR, IID_IMF_TRANSFORM, ME_TRANSFORM_HAVE_OUTPUT,
    ME_TRANSFORM_NEED_INPUT, MF_E_NO_EVENTS_AVAILABLE, MF_E_TRANSFORM_NEED_MORE_INPUT,
    MF_E_TRANSFORM_STREAM_CHANGE, MF_EVENT_FLAG_NO_WAIT, MF_MEDIA_TYPE_VIDEO, MF_MT_AVG_BITRATE,
    MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE,
    MF_MT_MPEG2_PROFILE, MF_MT_PIXEL_ASPECT_RATIO, MF_MT_SUBTYPE, MF_SAMPLE_EXTENSION_CLEAN_POINT,
    MF_TRANSFORM_ASYNC, MF_TRANSFORM_ASYNC_UNLOCK, MF_VIDEO_FORMAT_H264, MF_VIDEO_FORMAT_NV12,
    MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_SORTANDFILTER,
    MFT_FRIENDLY_NAME_ATTRIBUTE, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
    MFT_MESSAGE_NOTIFY_END_STREAMING, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
    MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES,
    MFT_OUTPUT_STREAM_PROVIDES_SAMPLES, MftOutputDataBuffer, MftOutputStreamInfo,
    MftRegisterTypeInfo, S_OK, com_qi, com_release, vtable_fn,
};
use crate::screen::TileEncoder;
use crate::win32::{POINT, RECT};

const DXGI_ERROR_ACCESS_LOST: i32 = 0x887A_0026u32 as i32;
const DXGI_ERROR_WAIT_TIMEOUT: i32 = 0x887A_0027u32 as i32;
const E_ACCESSDENIED: i32 = 0x8007_0005u32 as i32;
const SHARP_USAGE_STAGING: u32 = 3;
const SHARP_CPU_ACCESS_READ: u32 = 0x0002_0000;
const SHARP_MAP_READ: u32 = 1;
const DXGI_FORMAT_B8G8R8A8_UNORM_FMT: u32 = 87;
const DXGI_FORMAT_B8G8R8A8_UNORM_SRGB_FMT: u32 = 91;
/// Stillness window before refining a static H.264 screen to 100% lossless 4:4:4 RGB text.
const SHARP_SETTLE_DELAY: Duration = Duration::from_millis(450);
/// Skip per-frame 33 MB 4K VRAM `CopyResource` during active motion (>12.5 fps);
/// when fast motion stops, `poll_static_refinement` grabs a single 1-shot static snapshot
/// after `SHARP_SETTLE_DELAY` so active 60-120 fps motion pays 0.000 ms sharpening overhead!
const SHARP_MOTION_SKIP_COPY: Duration = Duration::from_millis(80);
/// Max dirty area (256x128 = ~0.4% of 4K) that stays in lossless sharp mode on static updates
/// (blinking text caret, typing, taskbar clock) instead of snapping the screen back to 4:2:0 H.264.
const SHARP_TINY_MAX_AREA: u64 = 256 * 128;
/// Minimum interval between tiny sharp patches (fast >28Hz animations immediately hand back to H.264).
const SHARP_TINY_MIN_GAP: Duration = Duration::from_millis(35);
/// Hard safety cap for a single lossless refinement payload (well within 16 MiB wire limit).
const MAX_SHARP_PACKET_BYTES: usize = 12 * 1024 * 1024;
/// 4-surface NV12 VRAM ring guarantees a free slot is ALWAYS available for the 120Hz DXGI blitter
/// without colliding with (1) the slot currently in hardware encode, (2) the latest-frame mailbox slot,
/// and (3) the last committed slot kept for instant keyframe re-encode.
const NV12_RING_LEN: usize = 4;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DxgiOutduplMoveRect {
    source_point: POINT,
    destination_rect: RECT,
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

#[repr(C)]
#[derive(Clone, Copy)]
struct SharpMappedSubresource {
    p_data: *const u8,
    row_pitch: u32,
    depth_pitch: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DxgiOutduplPointerPosition {
    position: POINT,
    visible: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DxgiOutduplFrameInfo {
    last_present_time: i64,
    last_mouse_update_time: i64,
    accumulated_frames: u32,
    rects_coalesced: i32,
    protected_content_masked_out: i32,
    pointer_position: DxgiOutduplPointerPosition,
    total_metadata_buffer_size: u32,
    pointer_shape_buffer_size: u32,
}

/// Inspect the leading bytes of an H.264 Annex-B access unit for an IDR slice (NAL type 5) or SPS (NAL type 7).
/// Protects against hardware MFT drivers (e.g. Intel QSV) that occasionally omit `MF_SAMPLE_EXTENSION_CLEAN_POINT`.
fn is_h264_annexb_keyframe(data: &[u8]) -> bool {
    let scan_len = data.len().min(512);
    let bytes = &data[..scan_len];
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let nal_pos = if bytes[i] == 0 && bytes[i + 1] == 0 {
            if bytes[i + 2] == 1 {
                Some(i + 3)
            } else if i + 4 < bytes.len() && bytes[i + 2] == 0 && bytes[i + 3] == 1 {
                Some(i + 4)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(p) = nal_pos
            && p < bytes.len()
        {
            let nal_type = bytes[p] & 0x1F;
            if nal_type == 5 || nal_type == 7 {
                return true;
            }
            i = p + 1;
        } else {
            i += 1;
        }
    }
    false
}

pub struct EncodedVideoPacket {
    pub width: u16,
    pub height: u16,
    pub keyframe: bool,
    pub data: Vec<u8>,
}

pub enum HwCaptureStep {
    /// Desktop frame blitted in 0.3ms VRAM and handed off to the overlapped GPU encode thread.
    Submitted,
    /// Tiny localized update while lossless 4:4:4 is active (blinking caret / typing / clock tick):
    /// sent directly as lossless BGR24 tiles without breaking sharp mode or touching H.264 DPB.
    SharpPatch {
        pkt: EncodedVideoPacket,
        tiles: usize,
        enc_us: u64,
    },
    Timeout,
    NoPixelChange,
    /// Encoder stalled (produced 0 packets across 16+ submitted frames — triggers clean tile fallback).
    NoOutput,
    AccessLost,
}

/// Shared immutable ring of GPU NV12 `ID3D11Texture2D` surfaces owned via `Arc` by both
/// the DXGI blitter thread and the dedicated hardware MFT encode worker thread.
struct Nv12TextureRing {
    textures: [*mut c_void; NV12_RING_LEN],
}

unsafe impl Send for Nv12TextureRing {}
unsafe impl Sync for Nv12TextureRing {}

impl Drop for Nv12TextureRing {
    fn drop(&mut self) {
        unsafe {
            for t in self.textures {
                com_release(t);
            }
        }
    }
}

/// Stage 1 GPU BGRA->NV12 blitter (runs exclusively on the DXGI capture thread).
struct GpuNv12Blitter {
    context: *mut c_void, // AddRef'd
    vp: GpuVideoProcessor,
    _nv12_ring: Arc<Nv12TextureRing>,
    nv12_ov_ring: [*mut c_void; NV12_RING_LEN],
    ring_idx: usize,
    has_nv12_frame: bool,
}

unsafe impl Send for GpuNv12Blitter {}

impl GpuNv12Blitter {
    /// Stage 1 (~0.5 ms in VRAM): Color-convert DXGI BGRA desktop surface -> explicit NV12 ring slot,
    /// then immediately `Flush()` the D3D11 command buffer so hardware video encode starts right away.
    unsafe fn blit_bgra_to_slot(&mut self, bgra_tex: *mut c_void, slot: usize) -> bool {
        unsafe {
            let slot = slot % NV12_RING_LEN;
            let Some(iv) = self.vp.create_input_view(bgra_tex, 0) else {
                return false;
            };
            let blt_ok = self.vp.blt(iv, self.nv12_ov_ring[slot], None, None, None);
            com_release(iv);
            if !blt_ok {
                return false;
            }
            mf::d3d11_context_flush(self.context);
            self.has_nv12_frame = true;
            true
        }
    }

    unsafe fn blit_bgra_to_ring(&mut self, bgra_tex: *mut c_void) -> Option<usize> {
        unsafe {
            let slot = self.ring_idx % NV12_RING_LEN;
            if self.blit_bgra_to_slot(bgra_tex, slot) {
                self.ring_idx = self.ring_idx.wrapping_add(1);
                Some(slot)
            } else {
                None
            }
        }
    }
}

impl Drop for GpuNv12Blitter {
    fn drop(&mut self) {
        unsafe {
            for ov in self.nv12_ov_ring {
                com_release(ov);
            }
            com_release(self.context);
        }
    }
}

/// Stage 2 Hardware H.264 MFT owner (exclusively owned by one thread — zero COM multi-thread hazards!).
struct HwMftAsyncEncoder {
    device: *mut c_void, // AddRef'd
    dev_mgr: *mut c_void,
    mft: *mut c_void,
    event_gen: *mut c_void, // non-null for Async HW MFTs (Intel QSV / NVENC)
    is_async: bool,
    mft_provides_samples: bool,
    output_buf_size: u32,
    nv12_ring: Arc<Nv12TextureRing>,
    width: u32,
    height: u32,
    fps: u32,
    frame_idx: u64,
    last_submit_at: Option<Instant>,
    last_pts: i64,
    need_input_tokens: usize,
    in_flight_frames: usize,
    pending_outputs: VecDeque<EncodedVideoPacket>,
}

unsafe impl Send for HwMftAsyncEncoder {}

impl Drop for HwMftAsyncEncoder {
    fn drop(&mut self) {
        unsafe {
            if !self.mft.is_null() {
                let proc_msg: unsafe extern "system" fn(*mut c_void, u32, usize) -> i32 =
                    std::mem::transmute(vtable_fn(self.mft, 23));
                let _ = proc_msg(self.mft, MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
            }
            com_release(self.event_gen);
            com_release(self.mft);
            com_release(self.dev_mgr);
            com_release(self.device);
        }
    }
}

/// Core GPU Hardware H.264 encoder bound to an existing `ID3D11Device` + `ID3D11DeviceContext`.
/// Reusable both for live 2-thread overlapped DXGI streaming and direct GPU unit tests!
pub struct HwH264EncoderCore {
    blitter: GpuNv12Blitter,
    mft: HwMftAsyncEncoder,
    pub encoder_name: String,
}

unsafe fn query_device_vendor_and_luid(device: *mut c_void) -> (Option<&'static str>, Option<[u8; 8]>) {
    #[repr(C)]
    struct DxgiAdapterDesc {
        description: [u16; 128],
        vendor_id: u32,
        device_id: u32,
        sub_sys_id: u32,
        revision: u32,
        dedicated_video_memory: usize,
        dedicated_system_memory: usize,
        shared_system_memory: usize,
        adapter_luid_lo: u32,
        adapter_luid_hi: i32,
    }
    unsafe {
        let Some(dxgi_dev) = com_qi(device, &IID_IDXGI_DEVICE) else {
            return (None, None);
        };
        let get_adapter: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
            std::mem::transmute(vtable_fn(dxgi_dev, 7));
        let mut adapter: *mut c_void = null_mut();
        let hr_a = get_adapter(dxgi_dev, &mut adapter);
        com_release(dxgi_dev);
        if hr_a != S_OK || adapter.is_null() {
            return (None, None);
        }
        let get_desc: unsafe extern "system" fn(*mut c_void, *mut DxgiAdapterDesc) -> i32 =
            std::mem::transmute(vtable_fn(adapter, 8));
        let mut desc: DxgiAdapterDesc = zeroed();
        let hr_d = get_desc(adapter, &mut desc);
        com_release(adapter);
        if hr_d != S_OK {
            return (None, None);
        }
        let vendor = match desc.vendor_id {
            0x8086 => Some("intel"),
            0x10DE => Some("nvidia"),
            0x1002 => Some("amd"),
            _ => None,
        };
        let mut luid = [0u8; 8];
        luid[0..4].copy_from_slice(&desc.adapter_luid_lo.to_le_bytes());
        luid[4..8].copy_from_slice(&desc.adapter_luid_hi.to_le_bytes());
        (vendor, Some(luid))
    }
}

unsafe fn query_device_vendor_hint(device: *mut c_void) -> Option<&'static str> {
    unsafe { query_device_vendor_and_luid(device).0 }
}

/// Enumerate hardware H.264 encoder MFTs bound to the specific GPU adapter LUID via `MFTEnum2`
/// (`MFT_ENUM_ADAPTER_LUID`), preventing `E_UNEXPECTED (0x8000FFFF)` when targeting a secondary
/// discrete GPU (e.g. NVIDIA RTX 3070 Ti at Adapter #1 under `NT AUTHORITY\SYSTEM`!).
unsafe fn enum_hw_h264_mfts_for_luid(
    adapter_luid: Option<[u8; 8]>,
) -> (i32, *mut *mut c_void, u32) {
    unsafe {
        let out_info = MftRegisterTypeInfo {
            major_type: MF_MEDIA_TYPE_VIDEO,
            subtype: MF_VIDEO_FORMAT_H264,
        };
        let mut activates: *mut *mut c_void = null_mut();
        let mut count: u32 = 0;

        if let Some(luid_bytes) = adapter_luid {
            let mut enum_attrs: *mut c_void = null_mut();
            if mf::MFCreateAttributes(&mut enum_attrs, 1) == S_OK && !enum_attrs.is_null() {
                let _ = mf::attr_set_blob(enum_attrs, &mf::MFT_ENUM_ADAPTER_LUID, &luid_bytes);
                let hr2 = mf::MFTEnum2(
                    MFT_CATEGORY_VIDEO_ENCODER,
                    MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                    null(),
                    &out_info,
                    enum_attrs,
                    &mut activates,
                    &mut count,
                );
                com_release(enum_attrs);
                if hr2 == S_OK && !activates.is_null() && count > 0 {
                    return (hr2, activates, count);
                }
                if !activates.is_null() {
                    for i in 0..(count as usize) {
                        com_release(*activates.add(i));
                    }
                    mf::CoTaskMemFree(activates.cast::<c_void>());
                    activates = null_mut();
                    count = 0;
                }
            }
        }

        let hr = mf::MFTEnumEx(
            MFT_CATEGORY_VIDEO_ENCODER,
            MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
            null(),
            &out_info,
            &mut activates,
            &mut count,
        );
        (hr, activates, count)
    }
}

unsafe impl Send for HwH264EncoderCore {}

impl HwH264EncoderCore {
    /// Create a pure-GPU Hardware H.264 encoder on `device`/`context`.
    /// Converts `src_w x src_h` BGRA -> `enc_w x enc_h` NV12 in a single 0.25 ms GPU VideoProcessorBlt pass
    /// (supports native 4K or hardware-scaled 2K/1K with zero CPU cost!).
    #[cfg(test)]
    pub unsafe fn new_scaled(
        device: *mut c_void,
        context: *mut c_void,
        src_w: u32,
        src_h: u32,
        enc_w: u32,
        enc_h: u32,
        fps: u32,
    ) -> Option<Self> {
        unsafe { Self::new_scaled_with_bitrate(device, context, src_w, src_h, enc_w, enc_h, fps, None) }
    }

    #[allow(clippy::too_many_arguments)]
    pub unsafe fn new_scaled_with_bitrate(
        device: *mut c_void,
        context: *mut c_void,
        src_w: u32,
        src_h: u32,
        enc_w: u32,
        enc_h: u32,
        fps: u32,
        bitrate_override: Option<u32>,
    ) -> Option<Self> {
        if !mf::ensure_mf_started()
            || device.is_null()
            || context.is_null()
            || src_w < 64
            || src_h < 64
            || enc_w < 64
            || enc_h < 64
        {
            return None;
        }
        let fps = fps.clamp(15, 120);
        // Even dimensions required for NV12 4:2:0
        let enc_w = enc_w & !1;
        let enc_h = enc_h & !1;

        unsafe {
            mf::enable_d3d11_multithread(device);
            let dev_mgr = mf::create_dxgi_device_manager(device)?;
            let Some(vp) = GpuVideoProcessor::new(device, context, src_w, src_h, enc_w, enc_h) else {
                com_release(dev_mgr);
                return None;
            };

            // Allocate 4-surface NV12 VRAM ring (zero CPU readback!)
            let create_tex2d: unsafe extern "system" fn(
                *mut c_void,
                *const D3d11Texture2dDesc,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(device, 5));
            let nv12_desc = D3d11Texture2dDesc {
                width: enc_w,
                height: enc_h,
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_NV12,
                sample_count: 1,
                sample_quality: 0,
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE,
                cpu_access_flags: 0,
                misc_flags: 0,
            };

            let mut nv12_ring = [null_mut(); NV12_RING_LEN];
            let mut nv12_ov_ring = [null_mut(); NV12_RING_LEN];
            for i in 0..NV12_RING_LEN {
                let mut tex: *mut c_void = null_mut();
                if create_tex2d(device, &nv12_desc, null(), &mut tex) != S_OK || tex.is_null() {
                    for j in 0..i {
                        com_release(nv12_ov_ring[j]);
                        com_release(nv12_ring[j]);
                    }
                    com_release(dev_mgr);
                    return None;
                }
                let Some(ov) = vp.create_output_view(tex) else {
                    com_release(tex);
                    for j in 0..i {
                        com_release(nv12_ov_ring[j]);
                        com_release(nv12_ring[j]);
                    }
                    com_release(dev_mgr);
                    return None;
                };
                nv12_ring[i] = tex;
                nv12_ov_ring[i] = ov;
            }

            // Enumerate hardware H.264 MFTs bound to this exact D3D11 adapter LUID via MFTEnum2
            let (vendor_hint, adapter_luid) = query_device_vendor_and_luid(device);
            let (hr, activates, count) = enum_hw_h264_mfts_for_luid(adapter_luid);
            if hr != S_OK || activates.is_null() || count == 0 {
                for i in 0..NV12_RING_LEN {
                    com_release(nv12_ov_ring[i]);
                    com_release(nv12_ring[i]);
                }
                com_release(dev_mgr);
                return None;
            }

            let bitrate: u32 = bitrate_override.unwrap_or_else(|| {
                if enc_w >= 3200 {
                    36_000_000 // 36 Mbps CBR: razor-sharp 4K text with zero motion smearing
                } else if enc_w >= 2400 {
                    24_000_000 // 24 Mbps CBR: crisp 2K UI & smooth fast window dragging
                } else {
                    16_000_000 // 16 Mbps CBR: razor-sharp 1K UI over Wi-Fi/Gigabit LAN
                }
            });

            // Order enumerated MFTs so the encoder matching the active D3D11 display adapter's
            // GPU vendor (Intel QSV on Optimus iGPU, NVENC on RTX desktop) is tried first!
            let mut candidates: Vec<(usize, String, bool)> = Vec::with_capacity(count as usize);
            for i in 0..(count as usize) {
                let act = *activates.add(i);
                if act.is_null() {
                    continue;
                }
                let friendly = mf::attr_get_string(act, &MFT_FRIENDLY_NAME_ATTRIBUTE)
                    .unwrap_or_else(|| format!("HW H.264 MFT #{i}"));
                let matches_vendor = vendor_hint
                    .map(|v| friendly.to_ascii_lowercase().contains(v))
                    .unwrap_or(false);
                candidates.push((i, friendly, matches_vendor));
            }
            candidates.sort_by_key(|(_, _, matched)| !*matched);

            let mut chosen: Option<(*mut c_void, *mut c_void, bool, bool, u32, String)> = None;

            for (idx, friendly, _) in candidates {
                let act = *activates.add(idx);
                let activate_fn: unsafe extern "system" fn(
                    *mut c_void,
                    *const mf::Guid,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(vtable_fn(act, 33));
                let mut mft: *mut c_void = null_mut();
                if activate_fn(act, &IID_IMF_TRANSFORM, &mut mft) != S_OK || mft.is_null() {
                    continue;
                }

                if let Ok((ev_gen, is_async, provides, out_sz)) =
                    Self::configure_mft(mft, dev_mgr, enc_w, enc_h, fps, bitrate)
                {
                    chosen = Some((mft, ev_gen, is_async, provides, out_sz, friendly));
                    break;
                } else {
                    com_release(mft);
                }
            }

            for i in 0..(count as usize) {
                let act = *activates.add(i);
                com_release(act);
            }
            mf::CoTaskMemFree(activates.cast::<c_void>());

            let Some((mft, event_gen, is_async, mft_provides_samples, output_buf_size, encoder_name)) =
                chosen
            else {
                for i in 0..NV12_RING_LEN {
                    com_release(nv12_ov_ring[i]);
                    com_release(nv12_ring[i]);
                }
                com_release(dev_mgr);
                return None;
            };

            // AddRef borrowed device & context so we stay valid even if caller drops its copy
            let addref_d: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(vtable_fn(device, 1));
            let addref_c: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(vtable_fn(context, 1));
            addref_d(device);
            addref_c(context);

            let ring_arc = Arc::new(Nv12TextureRing {
                textures: nv12_ring,
            });
            let blitter = GpuNv12Blitter {
                context,
                vp,
                _nv12_ring: Arc::clone(&ring_arc),
                nv12_ov_ring,
                ring_idx: 0,
                has_nv12_frame: false,
            };
            let mft_enc = HwMftAsyncEncoder {
                device,
                dev_mgr,
                mft,
                event_gen,
                is_async,
                mft_provides_samples,
                output_buf_size,
                nv12_ring: ring_arc,
                width: enc_w,
                height: enc_h,
                fps,
                frame_idx: 0,
                last_submit_at: None,
                last_pts: 0,
                need_input_tokens: if is_async { 0 } else { 1 },
                in_flight_frames: 0,
                pending_outputs: VecDeque::new(),
            };

            Some(Self {
                blitter,
                mft: mft_enc,
                encoder_name,
            })
        }
    }

    /// Convenience constructor when input and output dimensions match.
    #[cfg(test)]
    pub unsafe fn new(
        device: *mut c_void,
        context: *mut c_void,
        width: u32,
        height: u32,
        fps: u32,
    ) -> Option<Self> {
        unsafe { Self::new_scaled(device, context, width, height, width, height, fps) }
    }

    /// Initialize a standalone NV12-input hardware H.264 MFT directly on `device` (no VideoProcessor
    /// needed — used by `HybridDgpuPipeline` so discrete GPU offload has minimal init & zero extra deps).
    unsafe fn new_mft_nv12_only(
        device: *mut c_void,
        enc_w: u32,
        enc_h: u32,
        fps: u32,
        bitrate_override: Option<u32>,
    ) -> Result<(HwMftAsyncEncoder, String), String> {
        if !mf::ensure_mf_started() || device.is_null() || enc_w < 64 || enc_h < 64 {
            return Err("invalid args or MFStartup failed".into());
        }
        let fps = fps.clamp(15, 120);
        let enc_w = enc_w & !1;
        let enc_h = enc_h & !1;

        unsafe {
            mf::enable_d3d11_multithread(device);
            let Some(dev_mgr) = mf::create_dxgi_device_manager(device) else {
                return Err("create_dxgi_device_manager failed".into());
            };

            let create_tex2d: unsafe extern "system" fn(
                *mut c_void,
                *const D3d11Texture2dDesc,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(device, 5));
            let nv12_desc = D3d11Texture2dDesc {
                width: enc_w,
                height: enc_h,
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_NV12,
                sample_count: 1,
                sample_quality: 0,
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            let mut nv12_ring = [null_mut(); NV12_RING_LEN];
            for i in 0..NV12_RING_LEN {
                let mut tex: *mut c_void = null_mut();
                let hr_t = create_tex2d(device, &nv12_desc, null(), &mut tex);
                if hr_t != S_OK || tex.is_null() {
                    for j in 0..i {
                        com_release(nv12_ring[j]);
                    }
                    com_release(dev_mgr);
                    return Err(format!("CreateTexture2D(NV12) failed hr=0x{:08X}", hr_t as u32));
                }
                nv12_ring[i] = tex;
            }

            let (vendor_hint, adapter_luid) = query_device_vendor_and_luid(device);
            let (hr, activates, count) = enum_hw_h264_mfts_for_luid(adapter_luid);
            if hr != S_OK || activates.is_null() || count == 0 {
                for tex in nv12_ring {
                    com_release(tex);
                }
                com_release(dev_mgr);
                return Err(format!("MFTEnum2/Ex failed hr=0x{:08X} count={count}", hr as u32));
            }

            let bitrate: u32 = bitrate_override.unwrap_or_else(|| {
                if enc_w >= 3200 {
                    36_000_000
                } else if enc_w >= 2400 {
                    24_000_000
                } else {
                    16_000_000
                }
            });

            let mut candidates: Vec<(usize, String, bool)> = Vec::with_capacity(count as usize);
            for i in 0..(count as usize) {
                let act = *activates.add(i);
                if act.is_null() {
                    continue;
                }
                let friendly = mf::attr_get_string(act, &MFT_FRIENDLY_NAME_ATTRIBUTE)
                    .unwrap_or_else(|| format!("HW H.264 MFT #{i}"));
                let matches_vendor = vendor_hint
                    .map(|v| friendly.to_ascii_lowercase().contains(v))
                    .unwrap_or(false);
                candidates.push((i, friendly, matches_vendor));
            }
            candidates.sort_by_key(|(_, _, matched)| !*matched);

            let mut chosen: Option<(*mut c_void, *mut c_void, bool, bool, u32, String)> = None;
            let mut errs: Vec<String> = Vec::new();
            for (idx, friendly, matched) in candidates {
                // Only accept an encoder matching the discrete GPU vendor (never accidentally bind Intel QSV on RTX!)
                if vendor_hint.is_some() && !matched {
                    errs.push(format!("{friendly}: skipped(vendor_mismatch)"));
                    continue;
                }
                let act = *activates.add(idx);
                let activate_fn: unsafe extern "system" fn(
                    *mut c_void,
                    *const mf::Guid,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(vtable_fn(act, 33));
                let mut mft: *mut c_void = null_mut();
                let hr_act = activate_fn(act, &IID_IMF_TRANSFORM, &mut mft);
                if hr_act != S_OK || mft.is_null() {
                    errs.push(format!("{friendly}: activate=0x{:08X}", hr_act as u32));
                    continue;
                }
                match Self::configure_mft(mft, dev_mgr, enc_w, enc_h, fps, bitrate) {
                    Ok((ev_gen, is_async, provides, out_sz)) => {
                        chosen = Some((mft, ev_gen, is_async, provides, out_sz, friendly));
                        break;
                    }
                    Err(reason) => {
                        errs.push(format!("{friendly}: {reason}"));
                        com_release(mft);
                    }
                }
            }

            for i in 0..(count as usize) {
                com_release(*activates.add(i));
            }
            mf::CoTaskMemFree(activates.cast::<c_void>());

            let Some((mft, event_gen, is_async, mft_provides_samples, output_buf_size, encoder_name)) =
                chosen
            else {
                for tex in nv12_ring {
                    com_release(tex);
                }
                com_release(dev_mgr);
                return Err(format!(
                    "no matching dGPU MFT (hint={vendor_hint:?}, count={count}): {}",
                    errs.join("; ")
                ));
            };

            let addref_d: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(vtable_fn(device, 1));
            addref_d(device);

            Ok((
                HwMftAsyncEncoder {
                    device,
                    dev_mgr,
                    mft,
                    event_gen,
                    is_async,
                    mft_provides_samples,
                    output_buf_size,
                    nv12_ring: Arc::new(Nv12TextureRing {
                        textures: nv12_ring,
                    }),
                    width: enc_w,
                    height: enc_h,
                    fps,
                    frame_idx: 0,
                    last_submit_at: None,
                    last_pts: 0,
                    need_input_tokens: if is_async { 0 } else { 1 },
                    in_flight_frames: 0,
                    pending_outputs: VecDeque::new(),
                },
                encoder_name,
            ))
        }
    }

    unsafe fn apply_low_latency_codec_api(mft: *mut c_void, width: u32, bitrate: u32, mft_fps: u32) {
        unsafe {
            // Ultra-low-latency zero-B-frame max-speed VDEnc/NVENC configuration.
            // Applied both BEFORE SetOutputType and AFTER SetInputType because Intel QSV MFT
            // resets certain CodecAPI properties during media-type negotiation!
            let gop = mft_fps.saturating_mul(4).max(120);
            let max_bitrate = ((bitrate as u64) * 5 / 4).min(u32::MAX as u64) as u32;
            // Generous 500ms VBV prevents Intel QSV CBR rate control from silently dropping frames
            // during sudden full-screen high-contrast flashes (e.g. Chrome window open/close)!
            let vbv_bytes = (bitrate / 2).max(600_000);
            let _ = mf::codec_api_set_bool(mft, &CODECAPI_AV_LOW_LATENCY_MODE, true);
            let _ = mf::codec_api_set_bool(mft, &CODECAPI_AVENC_COMMON_LOW_LATENCY, true);
            let _ = mf::codec_api_set_u32(mft, &CODECAPI_AVENC_MPV_DEFAULT_B_PICTURE_COUNT, 0);
            let _ = mf::codec_api_set_u32(mft, &CODECAPI_AVENC_VIDEO_MAX_NUM_REF_FRAME, 1);
            let _ = mf::codec_api_set_u32(mft, &CODECAPI_AVENC_COMMON_RATE_CONTROL_MODE, E_AVENC_RC_CBR);
            let _ = mf::codec_api_set_u32(mft, &CODECAPI_AVENC_COMMON_MEAN_BITRATE, bitrate);
            let _ = mf::codec_api_set_u32(mft, &CODECAPI_AVENC_COMMON_MAX_BITRATE, max_bitrate);
            let _ = mf::codec_api_set_u32(mft, &CODECAPI_AVENC_COMMON_BUFFER_SIZE, vbv_bytes);
            let _ = mf::codec_api_set_u32(mft, &CODECAPI_AVENC_COMMON_QUALITY_VS_SPEED, 0);
            let _ = mf::codec_api_set_u32(mft, &CODECAPI_AVENC_MPV_GOP_SIZE, gop);
            let _ = mf::codec_api_set_u32(mft, &CODECAPI_AVENC_VIDEO_MAX_KEY_FRAME_DISTANCE, gop);
            // At 1K (1920x1080), CAVLC cuts worst-case Intel QSV flash latency from 29.4ms -> 11.2ms
            // and increases 4K->1K throughput by ~20% with zero frame drops over gigabit/Wi-Fi 7 LAN!
            if width <= 1920 {
                let _ = mf::codec_api_set_bool(mft, &CODECAPI_AVENC_H264_CABAC_ENABLE, false);
            }
        }
    }

    unsafe fn configure_mft(
        mft: *mut c_void,
        dev_mgr: *mut c_void,
        width: u32,
        height: u32,
        fps: u32,
        bitrate: u32,
    ) -> Result<(*mut c_void, bool, bool, u32), String> {
        unsafe {
            // 1. Unlock Async MFT if required (Intel QuickSync & NVIDIA NVENC are Async MFTs!)
            let get_attrs: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(mft, 8));
            let mut attrs: *mut c_void = null_mut();
            let mut is_async = false;
            if get_attrs(mft, &mut attrs) == S_OK && !attrs.is_null() {
                if mf::attr_get_u32(attrs, &MF_TRANSFORM_ASYNC).unwrap_or(0) != 0 {
                    is_async = true;
                    let _ = mf::attr_set_u32(attrs, &MF_TRANSFORM_ASYNC_UNLOCK, 1);
                }
                com_release(attrs);
            }

            let event_gen = if is_async {
                let Some(eg) = com_qi(mft, &IID_IMF_MEDIA_EVENT_GENERATOR) else {
                    return Err("QI(IMFMediaEventGenerator) failed".into());
                };
                eg
            } else {
                null_mut()
            };

            // 2. Bind our D3D11 Device Manager (ensures encoder runs on the EXACT same GPU as DXGI!)
            let proc_msg: unsafe extern "system" fn(*mut c_void, u32, usize) -> i32 =
                std::mem::transmute(vtable_fn(mft, 23));
            let hr_mgr = proc_msg(mft, MFT_MESSAGE_SET_D3D_MANAGER, dev_mgr as usize);
            if hr_mgr != S_OK {
                com_release(event_gen);
                return Err(format!("SET_D3D_MANAGER=0x{:08X}", hr_mgr as u32));
            }

            // 3. Configure ultra-low-latency zero-B-frame max-speed encoding via ICodecAPI
            // Use native 120fps nominal rate at 1K/2K so CBR budgets per-frame bits accurately during
            // 120Hz window animations; cap 4K to 60fps for H.264 Level 5.2 compatibility.
            let fps_candidates: &[u32] = if width <= 2560 && fps > 60 {
                &[fps.min(120), 60]
            } else {
                &[fps.min(60)]
            };
            Self::apply_low_latency_codec_api(mft, width, bitrate, fps_candidates[0]);

            // 4. Set OUTPUT media type (H.264 Annex-B) FIRST.
            let set_out: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> i32 =
                std::mem::transmute(vtable_fn(mft, 16));
            let profiles: [Option<u32>; 3] = [
                Some(E_AVENC_H264_PROFILE_HIGH),
                Some(E_AVENC_H264_PROFILE_MAIN),
                None,
            ];
            let mut chosen_fps = fps_candidates[0];
            let mut out_ok = false;
            let mut last_hr_out: i32 = 0;
            'fps_loop: for &cand_fps in fps_candidates {
                for prof in profiles {
                    let mut out_mt: *mut c_void = null_mut();
                    if mf::MFCreateMediaType(&mut out_mt) != S_OK || out_mt.is_null() {
                        continue;
                    }
                    let _ = mf::attr_set_guid(out_mt, &MF_MT_MAJOR_TYPE, &MF_MEDIA_TYPE_VIDEO);
                    let _ = mf::attr_set_guid(out_mt, &MF_MT_SUBTYPE, &MF_VIDEO_FORMAT_H264);
                    let _ = mf::attr_set_u32(out_mt, &MF_MT_AVG_BITRATE, bitrate);
                    let _ = mf::attr_set_u32(out_mt, &MF_MT_INTERLACE_MODE, 2); // Progressive
                    let _ = mf::attr_set_u64(out_mt, &MF_MT_FRAME_SIZE, mf::pack_u64(width, height));
                    let _ = mf::attr_set_u64(out_mt, &MF_MT_FRAME_RATE, mf::pack_u64(cand_fps, 1));
                    let _ = mf::attr_set_u64(out_mt, &MF_MT_PIXEL_ASPECT_RATIO, mf::pack_u64(1, 1));
                    if let Some(p) = prof {
                        let _ = mf::attr_set_u32(out_mt, &MF_MT_MPEG2_PROFILE, p);
                    }
                    let hr_out = set_out(mft, 0, out_mt, 0);
                    com_release(out_mt);
                    last_hr_out = hr_out;
                    if hr_out == S_OK {
                        chosen_fps = cand_fps;
                        out_ok = true;
                        break 'fps_loop;
                    }
                }
            }
            if !out_ok {
                com_release(event_gen);
                return Err(format!("SetOutputType=0x{:08X}", last_hr_out as u32));
            }

            // 5. Set INPUT media type (NV12)
            let mut in_mt: *mut c_void = null_mut();
            if mf::MFCreateMediaType(&mut in_mt) != S_OK || in_mt.is_null() {
                com_release(event_gen);
                return Err("MFCreateMediaType(in) failed".into());
            }
            let _ = mf::attr_set_guid(in_mt, &MF_MT_MAJOR_TYPE, &MF_MEDIA_TYPE_VIDEO);
            let _ = mf::attr_set_guid(in_mt, &MF_MT_SUBTYPE, &MF_VIDEO_FORMAT_NV12);
            let _ = mf::attr_set_u32(in_mt, &MF_MT_INTERLACE_MODE, 2);
            let _ = mf::attr_set_u64(in_mt, &MF_MT_FRAME_SIZE, mf::pack_u64(width, height));
            let _ = mf::attr_set_u64(in_mt, &MF_MT_FRAME_RATE, mf::pack_u64(chosen_fps, 1));
            let _ = mf::attr_set_u64(in_mt, &MF_MT_PIXEL_ASPECT_RATIO, mf::pack_u64(1, 1));

            let set_in: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> i32 =
                std::mem::transmute(vtable_fn(mft, 15));
            let hr_in = set_in(mft, 0, in_mt, 0);
            com_release(in_mt);
            if hr_in != S_OK {
                com_release(event_gen);
                return Err(format!("SetInputType=0x{:08X}", hr_in as u32));
            }

            // Re-apply ICodecAPI low-latency settings AFTER SetInputType so Intel QSV locks them in!
            Self::apply_low_latency_codec_api(mft, width, bitrate, chosen_fps);

            // 6. Query output stream allocation flags
            let get_out_info: unsafe extern "system" fn(*mut c_void, u32, *mut MftOutputStreamInfo) -> i32 =
                std::mem::transmute(vtable_fn(mft, 7));
            let mut osi = MftOutputStreamInfo {
                flags: 0,
                cb_size: 0,
                cb_alignment: 0,
            };
            let _ = get_out_info(mft, 0, &mut osi);
            let provides = (osi.flags
                & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES))
                != 0;
            let out_sz = osi.cb_size.max(1024 * 1024);

            // 7. Start streaming
            let _ = proc_msg(mft, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
            let _ = proc_msg(mft, MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);

            Ok((event_gen, is_async, provides, out_sz))
        }
    }

    /// Drain any encoded packet that finished asynchronously (used by unit tests / benchmarks).
    #[cfg(test)]
    pub unsafe fn poll_pending_output(&mut self, wait_ms: u64) -> Option<EncodedVideoPacket> {
        unsafe { self.mft.poll_pending_output(wait_ms) }
    }

    /// Stage 1 (0.3 ms in VRAM): Color-convert DXGI BGRA surface -> NV12 ring slot.
    #[cfg(test)]
    pub unsafe fn blit_bgra_to_ring(&mut self, bgra_tex: *mut c_void) -> Option<usize> {
        unsafe { self.blitter.blit_bgra_to_ring(bgra_tex) }
    }

    /// Stage 2: Feed an already-blitted NV12 ring slot to QSV/NVENC.
    #[cfg(test)]
    pub unsafe fn submit_nv12_slot(
        &mut self,
        slot: usize,
        force_keyframe: bool,
        wait_output: bool,
    ) -> Option<EncodedVideoPacket> {
        unsafe { self.mft.submit_nv12_slot(slot, force_keyframe, wait_output) }
    }

    /// Encode one GPU BGRA `ID3D11Texture2D` directly in VRAM (synchronous helper for unit tests).
    #[cfg(test)]
    pub unsafe fn encode_bgra_texture(
        &mut self,
        bgra_tex: *mut c_void,
        force_keyframe: bool,
    ) -> Option<EncodedVideoPacket> {
        unsafe {
            let slot = self.blitter.blit_bgra_to_ring(bgra_tex)?;
            self.mft.submit_nv12_slot(slot, force_keyframe, true)
        }
    }
}

enum OutputPull {
    Packet(EncodedVideoPacket),
    SkippedEmpty,
    None,
}

impl HwMftAsyncEncoder {
    unsafe fn pull_one_output(&mut self) -> OutputPull {
        unsafe {
            let proc_out: unsafe extern "system" fn(
                *mut c_void,
                u32,
                u32,
                *mut MftOutputDataBuffer,
                *mut u32,
            ) -> i32 = std::mem::transmute(vtable_fn(self.mft, 25));

            // Loop up to 3 times to handle MF_E_TRANSFORM_STREAM_CHANGE (emitted by Intel QuickSync
            // on Frame 0 when it publishes SPS/PPS header metadata on the output stream!).
            for _ in 0..3 {
                let mut sample: *mut c_void = null_mut();
                if !self.mft_provides_samples {
                    if mf::MFCreateSample(&mut sample) != S_OK || sample.is_null() {
                        return OutputPull::None;
                    }
                    let mut buf: *mut c_void = null_mut();
                    if mf::MFCreateMemoryBuffer(self.output_buf_size, &mut buf) != S_OK
                        || buf.is_null()
                    {
                        com_release(sample);
                        return OutputPull::None;
                    }
                    let add_buf: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 =
                        std::mem::transmute(vtable_fn(sample, 42));
                    let _ = add_buf(sample, buf);
                    com_release(buf);
                }

                let mut out_buf = MftOutputDataBuffer {
                    stream_id: 0,
                    sample,
                    status: 0,
                    events: null_mut(),
                };
                let mut status: u32 = 0;
                let hr = proc_out(self.mft, 0, 1, &mut out_buf, &mut status);
                com_release(out_buf.events);

                if hr == MF_E_TRANSFORM_STREAM_CHANGE {
                    com_release(out_buf.sample);
                    // Re-negotiate output type as requested by Intel QuickSync H.264 MFT
                    let get_avail: unsafe extern "system" fn(
                        *mut c_void,
                        u32,
                        u32,
                        *mut *mut c_void,
                    ) -> i32 = std::mem::transmute(vtable_fn(self.mft, 14));
                    let set_out: unsafe extern "system" fn(
                        *mut c_void,
                        u32,
                        *mut c_void,
                        u32,
                    ) -> i32 = std::mem::transmute(vtable_fn(self.mft, 16));
                    let mut new_mt: *mut c_void = null_mut();
                    if get_avail(self.mft, 0, 0, &mut new_mt) == S_OK && !new_mt.is_null() {
                        let _ = set_out(self.mft, 0, new_mt, 0);
                        com_release(new_mt);
                    }
                    let get_out_info: unsafe extern "system" fn(
                        *mut c_void,
                        u32,
                        *mut MftOutputStreamInfo,
                    ) -> i32 = std::mem::transmute(vtable_fn(self.mft, 7));
                    let mut osi = MftOutputStreamInfo {
                        flags: 0,
                        cb_size: 0,
                        cb_alignment: 0,
                    };
                    let _ = get_out_info(self.mft, 0, &mut osi);
                    self.mft_provides_samples = (osi.flags
                        & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES
                            | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES))
                        != 0;
                    self.output_buf_size = osi.cb_size.max(1024 * 1024);
                    continue;
                }

                if hr == S_OK && !out_buf.sample.is_null() {
                    let clean_pt = mf::attr_get_u32(out_buf.sample, &MF_SAMPLE_EXTENSION_CLEAN_POINT)
                        .unwrap_or(0)
                        != 0;
                    let data = mf::sample_to_bytes(out_buf.sample);
                    com_release(out_buf.sample);
                    self.in_flight_frames = self.in_flight_frames.saturating_sub(1);
                    return match data {
                        Some(d) => {
                            let keyframe = clean_pt || is_h264_annexb_keyframe(&d);
                            OutputPull::Packet(EncodedVideoPacket {
                                width: self.width as u16,
                                height: self.height as u16,
                                keyframe,
                                data: d,
                            })
                        }
                        None => OutputPull::SkippedEmpty,
                    };
                } else {
                    com_release(out_buf.sample);
                    return OutputPull::None;
                }
            }
            OutputPull::None
        }
    }

    unsafe fn pump_async_events(&mut self, wait_ms: u64, wait_for_output: bool) {
        if !self.is_async || self.event_gen.is_null() {
            return;
        }
        unsafe {
            let get_event: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(self.event_gen, 3));
            let start = std::time::Instant::now();
            let deadline = start + std::time::Duration::from_millis(wait_ms);
            let spin_limit = std::time::Duration::from_micros(400);

            loop {
                for _ in 0..16 {
                    let mut ev: *mut c_void = null_mut();
                    // NEVER call blocking GetEvent(0) — always MF_EVENT_FLAG_NO_WAIT so no GPU driver can deadlock us!
                    let hr = get_event(self.event_gen, MF_EVENT_FLAG_NO_WAIT, &mut ev);
                    if hr == MF_E_NO_EVENTS_AVAILABLE || hr != S_OK || ev.is_null() {
                        break;
                    }
                    let get_type: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
                        std::mem::transmute(vtable_fn(ev, 33));
                    let mut ev_type: u32 = 0;
                    let _ = get_type(ev, &mut ev_type);
                    com_release(ev);

                    if ev_type == ME_TRANSFORM_NEED_INPUT {
                        self.need_input_tokens += 1;
                    } else if ev_type == ME_TRANSFORM_HAVE_OUTPUT {
                        match self.pull_one_output() {
                            OutputPull::Packet(pkt) => self.pending_outputs.push_back(pkt),
                            OutputPull::SkippedEmpty | OutputPull::None => {}
                        }
                    }
                }
                let done = if wait_for_output {
                    !self.pending_outputs.is_empty() || self.in_flight_frames == 0
                } else {
                    self.need_input_tokens > 0
                };
                if wait_ms == 0 || done || std::time::Instant::now() >= deadline {
                    break;
                }
                if start.elapsed() < spin_limit {
                    std::thread::yield_now();
                } else {
                    crate::win32::sleep_half_ms();
                }
            }
        }
    }

    /// Drain any encoded packet that finished asynchronously while desktop was idle.
    #[cfg(test)]
    unsafe fn poll_pending_output(&mut self, wait_ms: u64) -> Option<EncodedVideoPacket> {
        unsafe {
            if self.is_async && self.pending_outputs.is_empty() {
                let effective_wait = if self.in_flight_frames > 0 { wait_ms } else { 0 };
                self.pump_async_events(effective_wait, true);
            }
            self.pending_outputs.pop_front()
        }
    }

    /// Stage 2 (Async zero-stall submit): Feed an already-blitted NV12 ring slot to QSV/NVENC.
    #[cfg(test)]
    unsafe fn submit_nv12_slot(
        &mut self,
        slot: usize,
        force_keyframe: bool,
        wait_output: bool,
    ) -> Option<EncodedVideoPacket> {
        unsafe {
            if self.is_async {
                self.pump_async_events(0, false);
                if self.need_input_tokens == 0 {
                    self.pump_async_events(20, false);
                }
                if self.need_input_tokens == 0 {
                    return self.pending_outputs.pop_front();
                }
            }
            self.encode_nv12_slot(slot, force_keyframe, wait_output)
        }
    }

    /// Non-blocking ProcessInput submission used by the dedicated overlapped `client-hw-enc` worker.
    /// Returns `true` if `ProcessInput` accepted the frame (sync MFTs push output into `pending_outputs`).
    unsafe fn submit_slot_nowait(&mut self, slot: usize, force_keyframe: bool) -> bool {
        unsafe {
            let mut dxgi_buf: *mut c_void = null_mut();
            if mf::MFCreateDXGISurfaceBuffer(
                &IID_ID3D11_TEXTURE2D,
                self.nv12_ring.textures[slot],
                0,
                0,
                &mut dxgi_buf,
            ) != S_OK
                || dxgi_buf.is_null()
            {
                return false;
            }
            // CRITICAL for Intel QuickSync H.264 MFT: MFCreateDXGISurfaceBuffer leaves CurrentLength=0!
            let set_len: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
                std::mem::transmute(vtable_fn(dxgi_buf, 6));
            let nv12_bytes = self.width.saturating_mul(self.height).saturating_mul(3) / 2;
            let _ = set_len(dxgi_buf, nv12_bytes);

            let mut sample: *mut c_void = null_mut();
            if mf::MFCreateSample(&mut sample) != S_OK || sample.is_null() {
                com_release(dxgi_buf);
                return false;
            }
            let add_buf: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(sample, 42));
            let _ = add_buf(sample, dxgi_buf);
            com_release(dxgi_buf);

            let nominal_dur: i64 = (10_000_000i64 / self.fps.clamp(30, 120) as i64).max(83_333);
            let now = Instant::now();
            let dur: i64 = if let Some(prev) = self.last_submit_at {
                let elapsed_100ns = (now.saturating_duration_since(prev).as_nanos() / 100) as i64;
                elapsed_100ns.clamp(83_333, 333_333) // 8.33ms (120Hz) .. 33.3ms (30Hz)
            } else {
                nominal_dur
            };
            self.last_submit_at = Some(now);
            let pts: i64 = if self.frame_idx == 0 {
                0
            } else {
                self.last_pts.saturating_add(dur)
            };
            self.last_pts = pts;
            self.frame_idx = self.frame_idx.wrapping_add(1);

            let set_time: unsafe extern "system" fn(*mut c_void, i64) -> i32 =
                std::mem::transmute(vtable_fn(sample, 36));
            let set_dur: unsafe extern "system" fn(*mut c_void, i64) -> i32 =
                std::mem::transmute(vtable_fn(sample, 38));
            let _ = set_time(sample, pts);
            let _ = set_dur(sample, dur);

            if force_keyframe {
                let _ = mf::codec_api_set_u32(self.mft, &CODECAPI_AVENC_VIDEO_FORCE_KEY_FRAME, 1);
            }

            let proc_in: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> i32 =
                std::mem::transmute(vtable_fn(self.mft, 24));
            let hr_in = proc_in(self.mft, 0, sample, 0);
            com_release(sample);
            if hr_in != S_OK {
                return false;
            }
            self.in_flight_frames = self.in_flight_frames.saturating_add(1);
            if self.is_async {
                self.need_input_tokens = self.need_input_tokens.saturating_sub(1);
                self.pump_async_events(0, false);
            } else {
                match self.pull_one_output() {
                    OutputPull::Packet(pkt) => self.pending_outputs.push_back(pkt),
                    OutputPull::SkippedEmpty | OutputPull::None => {
                        let _ = MF_E_TRANSFORM_NEED_MORE_INPUT;
                    }
                }
            }
            true
        }
    }

    /// Synchronous low-latency encode of an already-blitted NV12 ring slot, draining ALL ready
    /// outputs in strict H.264 DPB order and waiting until `in_flight_frames == 0`.
    ///
    /// Draining pre-existing late outputs BEFORE `submit_slot_nowait` and waiting for
    /// `in_flight_frames == 0` guarantees Intel QSV can NEVER slip permanently 1 frame behind
    /// (which previously showed up as `enc 0.9ms` while adding +16.7ms lag and stranding the final
    /// resting frame inside the MFT!).
    unsafe fn encode_nv12_slot_drain(
        &mut self,
        slot: usize,
        force_keyframe: bool,
        wait_output: bool,
        out: &mut Vec<EncodedVideoPacket>,
    ) {
        out.clear();
        unsafe {
            if self.is_async {
                self.pump_async_events(0, false);
                while let Some(pkt) = self.pending_outputs.pop_front() {
                    out.push(pkt);
                }
                if self.need_input_tokens == 0 {
                    self.pump_async_events(40, false);
                    while let Some(pkt) = self.pending_outputs.pop_front() {
                        out.push(pkt);
                    }
                }
                if self.need_input_tokens == 0 {
                    return;
                }
            }
            if !self.submit_slot_nowait(slot, force_keyframe) {
                while let Some(pkt) = self.pending_outputs.pop_front() {
                    out.push(pkt);
                }
                return;
            }
            if self.is_async {
                if self.in_flight_frames > 0 && (wait_output || force_keyframe) {
                    // Generous 120ms cap guarantees even a cold RC6 wakeup frame finishes cleanly
                    // while draining any earlier late frame so in_flight_frames always returns to 0!
                    let deadline = Instant::now() + Duration::from_millis(120);
                    while self.in_flight_frames > 0 {
                        while let Some(pkt) = self.pending_outputs.pop_front() {
                            out.push(pkt);
                        }
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        self.pump_async_events(rem.as_millis().max(1) as u64, true);
                        while let Some(pkt) = self.pending_outputs.pop_front() {
                            out.push(pkt);
                        }
                        if self.in_flight_frames > 0 && Instant::now() >= deadline {
                            break;
                        }
                    }
                } else {
                    self.pump_async_events(0, true);
                }
            }
            while let Some(pkt) = self.pending_outputs.pop_front() {
                out.push(pkt);
            }
        }
    }

    /// Single-packet convenience wrapper for `DgpuEnc::Mft` and tests.
    unsafe fn encode_nv12_slot(
        &mut self,
        slot: usize,
        force_keyframe: bool,
        wait_output: bool,
    ) -> Option<EncodedVideoPacket> {
        let mut out = Vec::with_capacity(2);
        unsafe { self.encode_nv12_slot_drain(slot, force_keyframe, wait_output, &mut out) };
        out.pop()
    }
}

type PacketCallback = Arc<dyn Fn(EncodedVideoPacket, u64) + Send + Sync>;

/// Find a secondary discrete GPU adapter (NVIDIA preferred, then AMD) different from the
/// integrated display adapter (`display_vendor`, e.g. Intel 0x8086 on Optimus laptops).
unsafe fn find_discrete_gpu_adapter_index(display_vendor: Option<&str>) -> Option<(u32, String)> {
    // Only offload when the display is driven by an integrated Intel GPU and a discrete GPU exists.
    if display_vendor != Some("intel") {
        return None;
    }
    unsafe {
        let mut factory: *mut c_void = null_mut();
        if mf::CreateDXGIFactory1(&IID_IDXGI_FACTORY1, &mut factory) != S_OK || factory.is_null() {
            return None;
        }
        let enum_adapters1: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(vtable_fn(factory, 12));

        #[repr(C)]
        struct DxgiAdapterDesc {
            description: [u16; 128],
            vendor_id: u32,
            device_id: u32,
            sub_sys_id: u32,
            revision: u32,
            dedicated_video_memory: usize,
            dedicated_system_memory: usize,
            shared_system_memory: usize,
            adapter_luid_lo: u32,
            adapter_luid_hi: i32,
        }

        let mut best: Option<(u32, u32, String)> = None; // (priority, adapter_idx, name)
        for ai in 0..8u32 {
            let mut adapter: *mut c_void = null_mut();
            if enum_adapters1(factory, ai, &mut adapter) != S_OK || adapter.is_null() {
                break;
            }
            let get_desc: unsafe extern "system" fn(*mut c_void, *mut DxgiAdapterDesc) -> i32 =
                std::mem::transmute(vtable_fn(adapter, 8));
            let mut d: DxgiAdapterDesc = zeroed();
            let hr = get_desc(adapter, &mut d);
            com_release(adapter);
            if hr != S_OK {
                continue;
            }
            let end = d.description.iter().position(|&c| c == 0).unwrap_or(128);
            let name = String::from_utf16_lossy(&d.description[..end]);
            // Prefer NVIDIA RTX/GTX NVENC (priority 2), then discrete AMD AMF with >=1GB VRAM (priority 1)
            let prio = if d.vendor_id == 0x10DE {
                2
            } else if d.vendor_id == 0x1002 && d.dedicated_video_memory >= 1024 * 1024 * 1024 {
                1
            } else {
                0
            };
            if prio > 0 && best.as_ref().map(|b| prio > b.0).unwrap_or(true) {
                best = Some((prio, ai, name));
            }
        }
        com_release(factory);
        best.map(|(_, idx, name)| (idx, name))
    }
}

struct MappedWriteSlot {
    idx: usize,
    ptr: *mut u8,
    row_pitch: u32,
}

unsafe impl Send for MappedWriteSlot {}

enum HybridJob {
    Frame {
        w_idx: usize,
        force_keyframe: bool,
        captured_at: Instant,
    },
    ReencodeLastKeyframe {
        requested_at: Instant,
    },
}

struct HybridStageStats {
    frames: AtomicU64,
    cs_us: AtomicU64,
    map_us: AtomicU64,
    txw_us: AtomicU64,
    up_us: AtomicU64,
    nv_us: AtomicU64,
}

impl HybridStageStats {
    fn new() -> Self {
        Self {
            frames: AtomicU64::new(0),
            cs_us: AtomicU64::new(0),
            map_us: AtomicU64::new(0),
            txw_us: AtomicU64::new(0),
            up_us: AtomicU64::new(0),
            nv_us: AtomicU64::new(0),
        }
    }

    fn take(&self) -> (u64, u64, u64, u64, u64, u64) {
        (
            self.frames.swap(0, Ordering::Relaxed),
            self.cs_us.swap(0, Ordering::Relaxed),
            self.map_us.swap(0, Ordering::Relaxed),
            self.txw_us.swap(0, Ordering::Relaxed),
            self.up_us.swap(0, Ordering::Relaxed),
            self.nv_us.swap(0, Ordering::Relaxed),
        )
    }
}

const CS_BGRA_TO_NV12_DXBC: &[u8] = include_bytes!("cs_bgra_to_nv12.dxbc");

/// Stage 1 iGPU BGRA -> compact NV12 downscaler + staging bridge.
/// Prefers our 96-EU 3D Compute Shader (`1.01ms @ 1K`, `2.43ms @ 2K`, bypassing Intel VEBOX's 13.5ms stall!)
/// and falls back cleanly to `GpuVideoProcessor` if `enc_w % 4 != 0` or CS creation fails.
enum IgpuStage1 {
    ComputeShader {
        dev: *mut c_void, // AddRef'd
        ctx: *mut c_void, // AddRef'd
        cs: *mut c_void,
        samp: *mut c_void,
        cb: *mut c_void,
        uav_buf: [*mut c_void; 2],
        uav: [*mut c_void; 2],
        stg_r: [*mut c_void; 2],
        gx: u32,
        gy: u32,
        enc_w: u32,
        enc_h: u32,
        nv_bytes: usize,
    },
    VideoProc {
        ctx: *mut c_void, // AddRef'd
        vp: GpuVideoProcessor,
        nv_i: [*mut c_void; 2],
        ov_i: [*mut c_void; 2],
        stg_r: [*mut c_void; 2],
        enc_w: u32,
        enc_h: u32,
        nv_bytes: usize,
    },
}

unsafe impl Send for IgpuStage1 {}

impl IgpuStage1 {
    unsafe fn new(
        igpu_dev: *mut c_void,
        igpu_ctx: *mut c_void,
        src_w: u32,
        src_h: u32,
        enc_w: u32,
        enc_h: u32,
        nv_bytes: usize,
    ) -> Result<(Self, &'static str), String> {
        unsafe {
            if enc_w.is_multiple_of(4)
                && enc_h.is_multiple_of(2)
                && let Some(cs_stage) = Self::new_compute(igpu_dev, igpu_ctx, enc_w, enc_h, nv_bytes)
            {
                return Ok((cs_stage, "3D-CS"));
            }
            let vp_stage = Self::new_videoproc(igpu_dev, igpu_ctx, src_w, src_h, enc_w, enc_h, nv_bytes)?;
            Ok((vp_stage, "VP"))
        }
    }

    unsafe fn new_compute(
        igpu_dev: *mut c_void,
        igpu_ctx: *mut c_void,
        enc_w: u32,
        enc_h: u32,
        nv_bytes: usize,
    ) -> Option<Self> {
        const D3D11_USAGE_STAGING: u32 = 3;
        const D3D11_CPU_ACCESS_READ: u32 = 0x20000;
        const D3D11_BIND_CONSTANT_BUFFER: u32 = 0x04;
        const D3D11_BIND_UNORDERED_ACCESS: u32 = 0x80;
        const D3D11_RESOURCE_MISC_BUFFER_ALLOW_RAW_VIEWS: u32 = 0x20;
        const DXGI_FORMAT_R32_TYPELESS: u32 = 39;

        #[repr(C)]
        struct BufDesc {
            byte_width: u32,
            usage: u32,
            bind_flags: u32,
            cpu_access: u32,
            misc_flags: u32,
            stride: u32,
        }
        #[repr(C)]
        struct UavDesc {
            format: u32,
            dim: u32,
            first_elem: u32,
            num_elems: u32,
            flags: u32,
        }
        #[repr(C)]
        struct SamplerDesc {
            filter: u32,
            addr_u: u32,
            addr_v: u32,
            addr_w: u32,
            mip_bias: f32,
            max_aniso: u32,
            cmp_fn: u32,
            border: [f32; 4],
            min_lod: f32,
            max_lod: f32,
        }
        #[repr(C)]
        struct CsParams {
            out_w: u32,
            out_h: u32,
            inv_w: f32,
            inv_h: f32,
        }
        #[repr(C)]
        struct SubresData {
            sys_mem: *const c_void,
            sys_mem_pitch: u32,
            sys_mem_slice_pitch: u32,
        }

        unsafe {
            let create_buf: unsafe extern "system" fn(
                *mut c_void,
                *const BufDesc,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(igpu_dev, 3));
            let create_uav: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                *const UavDesc,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(igpu_dev, 8));
            let create_cs: unsafe extern "system" fn(
                *mut c_void,
                *const c_void,
                usize,
                *mut c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(igpu_dev, 18));
            let create_samp: unsafe extern "system" fn(
                *mut c_void,
                *const SamplerDesc,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(igpu_dev, 23));

            let mut cs: *mut c_void = null_mut();
            if create_cs(
                igpu_dev,
                CS_BGRA_TO_NV12_DXBC.as_ptr().cast(),
                CS_BGRA_TO_NV12_DXBC.len(),
                null_mut(),
                &mut cs,
            ) != S_OK
                || cs.is_null()
            {
                return None;
            }

            let sdesc = SamplerDesc {
                filter: 0x15, // MIN_MAG_MIP_LINEAR
                addr_u: 3,    // CLAMP
                addr_v: 3,
                addr_w: 3,
                mip_bias: 0.0,
                max_aniso: 1,
                cmp_fn: 0,
                border: [0.0; 4],
                min_lod: 0.0,
                max_lod: f32::MAX,
            };
            let mut samp: *mut c_void = null_mut();
            if create_samp(igpu_dev, &sdesc, &mut samp) != S_OK || samp.is_null() {
                com_release(cs);
                return None;
            }

            let cb_data = CsParams {
                out_w: enc_w,
                out_h: enc_h,
                inv_w: 1.0 / enc_w as f32,
                inv_h: 1.0 / enc_h as f32,
            };
            let cb_sub = SubresData {
                sys_mem: (&cb_data as *const CsParams).cast(),
                sys_mem_pitch: 0,
                sys_mem_slice_pitch: 0,
            };
            let cb_desc = BufDesc {
                byte_width: 16,
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_CONSTANT_BUFFER,
                cpu_access: 0,
                misc_flags: 0,
                stride: 0,
            };
            let mut cb: *mut c_void = null_mut();
            if create_buf(igpu_dev, &cb_desc, (&cb_sub as *const SubresData).cast(), &mut cb) != S_OK
                || cb.is_null()
            {
                com_release(samp);
                com_release(cs);
                return None;
            }

            let uav_bdesc = BufDesc {
                byte_width: nv_bytes as u32,
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_UNORDERED_ACCESS,
                cpu_access: 0,
                misc_flags: D3D11_RESOURCE_MISC_BUFFER_ALLOW_RAW_VIEWS,
                stride: 0,
            };
            let stg_bdesc = BufDesc {
                byte_width: nv_bytes as u32,
                usage: D3D11_USAGE_STAGING,
                bind_flags: 0,
                cpu_access: D3D11_CPU_ACCESS_READ,
                misc_flags: 0,
                stride: 0,
            };
            let udesc = UavDesc {
                format: DXGI_FORMAT_R32_TYPELESS,
                dim: 1,
                first_elem: 0,
                num_elems: (nv_bytes / 4) as u32,
                flags: 1,
            };

            let mut uav_buf = [null_mut(); 2];
            let mut uav = [null_mut(); 2];
            let mut stg_r = [null_mut(); 2];
            for k in 0..2 {
                if create_buf(igpu_dev, &uav_bdesc, null(), &mut uav_buf[k]) != S_OK
                    || uav_buf[k].is_null()
                    || create_uav(igpu_dev, uav_buf[k], &udesc, &mut uav[k]) != S_OK
                    || uav[k].is_null()
                    || create_buf(igpu_dev, &stg_bdesc, null(), &mut stg_r[k]) != S_OK
                    || stg_r[k].is_null()
                {
                    for j in 0..=k {
                        com_release(stg_r[j]);
                        com_release(uav[j]);
                        com_release(uav_buf[j]);
                    }
                    com_release(cb);
                    com_release(samp);
                    com_release(cs);
                    return None;
                }
            }

            // Pre-warm Intel igc64.dll shader JIT on a tiny 4x4 texture so Frame 0 has 0ms shader compile stall!
            let create_tex2d: unsafe extern "system" fn(
                *mut c_void,
                *const D3d11Texture2dDesc,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(igpu_dev, 5));
            let create_srv: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(igpu_dev, 7));
            let warm_desc = D3d11Texture2dDesc {
                width: 4,
                height: 4,
                mip_levels: 1,
                array_size: 1,
                format: mf::DXGI_FORMAT_B8G8R8A8_UNORM,
                sample_count: 1,
                sample_quality: 0,
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_SHADER_RESOURCE,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            let mut warm_tex: *mut c_void = null_mut();
            if create_tex2d(igpu_dev, &warm_desc, null(), &mut warm_tex) == S_OK && !warm_tex.is_null() {
                let mut warm_srv: *mut c_void = null_mut();
                if create_srv(igpu_dev, warm_tex, null(), &mut warm_srv) == S_OK && !warm_srv.is_null() {
                    let cs_set_srv: unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void) =
                        std::mem::transmute(vtable_fn(igpu_ctx, 67));
                    let cs_set_uav: unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void, *const u32) =
                        std::mem::transmute(vtable_fn(igpu_ctx, 68));
                    let cs_set_sh: unsafe extern "system" fn(*mut c_void, *mut c_void, *const *mut c_void, u32) =
                        std::mem::transmute(vtable_fn(igpu_ctx, 69));
                    let cs_set_samp: unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void) =
                        std::mem::transmute(vtable_fn(igpu_ctx, 70));
                    let cs_set_cb: unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void) =
                        std::mem::transmute(vtable_fn(igpu_ctx, 71));
                    let dispatch: unsafe extern "system" fn(*mut c_void, u32, u32, u32) =
                        std::mem::transmute(vtable_fn(igpu_ctx, 41));
                    let copy_i: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) =
                        std::mem::transmute(vtable_fn(igpu_ctx, 47));
                    #[repr(C)]
                    struct WarmMapped {
                        data: *mut u8,
                        row_pitch: u32,
                        depth_pitch: u32,
                    }
                    let map_i: unsafe extern "system" fn(
                        *mut c_void,
                        *mut c_void,
                        u32,
                        u32,
                        u32,
                        *mut WarmMapped,
                    ) -> i32 = std::mem::transmute(vtable_fn(igpu_ctx, 14));
                    let unmap_i: unsafe extern "system" fn(*mut c_void, *mut c_void, u32) =
                        std::mem::transmute(vtable_fn(igpu_ctx, 15));
                    cs_set_sh(igpu_ctx, cs, null(), 0);
                    cs_set_srv(igpu_ctx, 0, 1, &warm_srv);
                    cs_set_samp(igpu_ctx, 0, 1, &samp);
                    cs_set_cb(igpu_ctx, 0, 1, &cb);
                    cs_set_uav(igpu_ctx, 0, 1, &uav[0], null());
                    dispatch(igpu_ctx, 1, 1, 1);
                    let null_ptr: *mut c_void = null_mut();
                    cs_set_srv(igpu_ctx, 0, 1, &null_ptr);
                    cs_set_uav(igpu_ctx, 0, 1, &null_ptr, null());
                    // Synchronously commit both UAV+staging pairs & wait for igc64.dll JIT compile
                    // during init so Frame 0 NEVER hits a 300-500ms first-frame stall!
                    copy_i(igpu_ctx, stg_r[0], uav_buf[0]);
                    copy_i(igpu_ctx, stg_r[1], uav_buf[1]);
                    mf::d3d11_context_flush(igpu_ctx);
                    let mut wm: WarmMapped = zeroed();
                    if map_i(igpu_ctx, stg_r[1], 0, 1, 0, &mut wm) == S_OK {
                        unmap_i(igpu_ctx, stg_r[1], 0);
                    }
                    com_release(warm_srv);
                }
                com_release(warm_tex);
            }

            let addref_d: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(vtable_fn(igpu_dev, 1));
            let addref_c: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(vtable_fn(igpu_ctx, 1));
            addref_d(igpu_dev);
            addref_c(igpu_ctx);

            Some(Self::ComputeShader {
                dev: igpu_dev,
                ctx: igpu_ctx,
                cs,
                samp,
                cb,
                uav_buf,
                uav,
                stg_r,
                gx: (enc_w / 4).div_ceil(16),
                gy: (enc_h / 2).div_ceil(16),
                enc_w,
                enc_h,
                nv_bytes,
            })
        }
    }

    unsafe fn new_videoproc(
        igpu_dev: *mut c_void,
        igpu_ctx: *mut c_void,
        src_w: u32,
        src_h: u32,
        enc_w: u32,
        enc_h: u32,
        nv_bytes: usize,
    ) -> Result<Self, String> {
        const D3D11_USAGE_STAGING: u32 = 3;
        const D3D11_CPU_ACCESS_READ: u32 = 0x20000;
        unsafe {
            let Some(vp) = GpuVideoProcessor::new(igpu_dev, igpu_ctx, src_w, src_h, enc_w, enc_h)
            else {
                return Err("igpu GpuVideoProcessor::new failed".into());
            };
            let create_i: unsafe extern "system" fn(
                *mut c_void,
                *const D3d11Texture2dDesc,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(igpu_dev, 5));
            let nv_desc = D3d11Texture2dDesc {
                width: enc_w,
                height: enc_h,
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_NV12,
                sample_count: 1,
                sample_quality: 0,
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            let stg_r_desc = D3d11Texture2dDesc {
                width: enc_w,
                height: enc_h,
                mip_levels: 1,
                array_size: 1,
                format: DXGI_FORMAT_NV12,
                sample_count: 1,
                sample_quality: 0,
                usage: D3D11_USAGE_STAGING,
                bind_flags: 0,
                cpu_access_flags: D3D11_CPU_ACCESS_READ,
                misc_flags: 0,
            };
            let mut nv_i = [null_mut(); 2];
            let mut ov_i = [null_mut(); 2];
            let mut stg_r = [null_mut(); 2];
            for k in 0..2 {
                let hr_nv = create_i(igpu_dev, &nv_desc, null(), &mut nv_i[k]);
                if hr_nv != S_OK || nv_i[k].is_null() {
                    for j in 0..k {
                        com_release(stg_r[j]);
                        com_release(ov_i[j]);
                        com_release(nv_i[j]);
                    }
                    return Err(format!("igpu nv_i[{k}] hr=0x{:08X}", hr_nv as u32));
                }
                let Some(ov) = vp.create_output_view(nv_i[k]) else {
                    com_release(nv_i[k]);
                    for j in 0..k {
                        com_release(stg_r[j]);
                        com_release(ov_i[j]);
                        com_release(nv_i[j]);
                    }
                    return Err(format!("igpu ov_i[{k}] failed"));
                };
                ov_i[k] = ov;
                let hr_st = create_i(igpu_dev, &stg_r_desc, null(), &mut stg_r[k]);
                if hr_st != S_OK || stg_r[k].is_null() {
                    com_release(ov_i[k]);
                    com_release(nv_i[k]);
                    for j in 0..k {
                        com_release(stg_r[j]);
                        com_release(ov_i[j]);
                        com_release(nv_i[j]);
                    }
                    return Err(format!("igpu stg_r[{k}] hr=0x{:08X}", hr_st as u32));
                }
            }
            let addref_c: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(vtable_fn(igpu_ctx, 1));
            addref_c(igpu_ctx);
            Ok(Self::VideoProc {
                ctx: igpu_ctx,
                vp,
                nv_i,
                ov_i,
                stg_r,
                enc_w,
                enc_h,
                nv_bytes,
            })
        }
    }

    unsafe fn stage_bgra(&self, bgra_tex: *mut c_void, cur: usize) -> bool {
        unsafe {
            match self {
                Self::ComputeShader {
                    dev,
                    ctx,
                    cs,
                    samp,
                    cb,
                    uav_buf,
                    uav,
                    stg_r,
                    gx,
                    gy,
                    ..
                } => {
                    let create_srv: unsafe extern "system" fn(
                        *mut c_void,
                        *mut c_void,
                        *const c_void,
                        *mut *mut c_void,
                    ) -> i32 = std::mem::transmute(vtable_fn(*dev, 7));
                    let mut srv: *mut c_void = null_mut();
                    if create_srv(*dev, bgra_tex, null(), &mut srv) != S_OK || srv.is_null() {
                        return false;
                    }
                    let cs_set_srv: unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void) =
                        std::mem::transmute(vtable_fn(*ctx, 67));
                    let cs_set_uav: unsafe extern "system" fn(
                        *mut c_void,
                        u32,
                        u32,
                        *const *mut c_void,
                        *const u32,
                    ) = std::mem::transmute(vtable_fn(*ctx, 68));
                    let cs_set_sh: unsafe extern "system" fn(
                        *mut c_void,
                        *mut c_void,
                        *const *mut c_void,
                        u32,
                    ) = std::mem::transmute(vtable_fn(*ctx, 69));
                    let cs_set_samp: unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void) =
                        std::mem::transmute(vtable_fn(*ctx, 70));
                    let cs_set_cb: unsafe extern "system" fn(*mut c_void, u32, u32, *const *mut c_void) =
                        std::mem::transmute(vtable_fn(*ctx, 71));
                    let dispatch: unsafe extern "system" fn(*mut c_void, u32, u32, u32) =
                        std::mem::transmute(vtable_fn(*ctx, 41));
                    let copy_i: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) =
                        std::mem::transmute(vtable_fn(*ctx, 47));

                    cs_set_sh(*ctx, *cs, null(), 0);
                    cs_set_srv(*ctx, 0, 1, &srv);
                    cs_set_samp(*ctx, 0, 1, samp);
                    cs_set_cb(*ctx, 0, 1, cb);
                    cs_set_uav(*ctx, 0, 1, &uav[cur], null());
                    dispatch(*ctx, *gx, *gy, 1);

                    // Unbind SRV & UAV immediately so DXGI texture has 0 dangling pipeline refs!
                    let null_ptr: *mut c_void = null_mut();
                    cs_set_srv(*ctx, 0, 1, &null_ptr);
                    cs_set_uav(*ctx, 0, 1, &null_ptr, null());
                    com_release(srv);

                    copy_i(*ctx, stg_r[cur], uav_buf[cur]);
                    mf::d3d11_context_flush(*ctx);
                    true
                }
                Self::VideoProc {
                    ctx,
                    vp,
                    nv_i,
                    ov_i,
                    stg_r,
                    ..
                } => {
                    let Some(iv) = vp.create_input_view(bgra_tex, 0) else {
                        return false;
                    };
                    let blt_ok = vp.blt(iv, ov_i[cur], None, None, None);
                    com_release(iv);
                    if !blt_ok {
                        return false;
                    }
                    let copy_i: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) =
                        std::mem::transmute(vtable_fn(*ctx, 47));
                    copy_i(*ctx, stg_r[cur], nv_i[cur]);
                    mf::d3d11_context_flush(*ctx);
                    true
                }
            }
        }
    }

    /// Copy compact NV12 bytes directly from Intel `stg_r[cur]` into NVIDIA's pre-mapped
    /// pinned DMA write staging pointer (`dst_ptr` / `dst_pitch`) — single pass, ZERO extra Vec copy!
    unsafe fn copy_nv12_to_ptr(&self, cur: usize, dst_ptr: *mut u8, dst_pitch: u32) -> bool {
        #[repr(C)]
        struct MappedSubres {
            data: *mut u8,
            row_pitch: u32,
            depth_pitch: u32,
        }
        unsafe {
            match self {
                Self::ComputeShader {
                    ctx,
                    stg_r,
                    enc_w,
                    enc_h,
                    nv_bytes,
                    ..
                } => {
                    let map_i: unsafe extern "system" fn(
                        *mut c_void,
                        *mut c_void,
                        u32,
                        u32,
                        u32,
                        *mut MappedSubres,
                    ) -> i32 = std::mem::transmute(vtable_fn(*ctx, 14));
                    let unmap_i: unsafe extern "system" fn(*mut c_void, *mut c_void, u32) =
                        std::mem::transmute(vtable_fn(*ctx, 15));
                    let mut mr: MappedSubres = zeroed();
                    if map_i(*ctx, stg_r[cur], 0, 1, 0, &mut mr) != S_OK || mr.data.is_null() {
                        return false;
                    }
                    if dst_pitch == *enc_w {
                        std::ptr::copy_nonoverlapping(mr.data, dst_ptr, *nv_bytes);
                    } else {
                        let rows = (*enc_h * 3 / 2) as usize;
                        for r in 0..rows {
                            std::ptr::copy_nonoverlapping(
                                mr.data.add(r * *enc_w as usize),
                                dst_ptr.add(r * dst_pitch as usize),
                                *enc_w as usize,
                            );
                        }
                    }
                    unmap_i(*ctx, stg_r[cur], 0);
                    true
                }
                Self::VideoProc {
                    ctx,
                    stg_r,
                    enc_w,
                    enc_h,
                    nv_bytes,
                    ..
                } => {
                    let map_i: unsafe extern "system" fn(
                        *mut c_void,
                        *mut c_void,
                        u32,
                        u32,
                        u32,
                        *mut MappedSubres,
                    ) -> i32 = std::mem::transmute(vtable_fn(*ctx, 14));
                    let unmap_i: unsafe extern "system" fn(*mut c_void, *mut c_void, u32) =
                        std::mem::transmute(vtable_fn(*ctx, 15));
                    let mut mr: MappedSubres = zeroed();
                    if map_i(*ctx, stg_r[cur], 0, 1, 0, &mut mr) != S_OK || mr.data.is_null() {
                        return false;
                    }
                    if mr.row_pitch == *enc_w && dst_pitch == *enc_w {
                        std::ptr::copy_nonoverlapping(mr.data, dst_ptr, *nv_bytes);
                    } else {
                        let rows = (*enc_h * 3 / 2) as usize;
                        for r in 0..rows {
                            std::ptr::copy_nonoverlapping(
                                mr.data.add(r * mr.row_pitch as usize),
                                dst_ptr.add(r * dst_pitch as usize),
                                *enc_w as usize,
                            );
                        }
                    }
                    unmap_i(*ctx, stg_r[cur], 0);
                    true
                }
            }
        }
    }
}

impl Drop for IgpuStage1 {
    fn drop(&mut self) {
        unsafe {
            match self {
                Self::ComputeShader {
                    dev,
                    ctx,
                    cs,
                    samp,
                    cb,
                    uav_buf,
                    uav,
                    stg_r,
                    ..
                } => {
                    for k in 0..2 {
                        com_release(stg_r[k]);
                        com_release(uav[k]);
                        com_release(uav_buf[k]);
                    }
                    com_release(*cb);
                    com_release(*samp);
                    com_release(*cs);
                    com_release(*ctx);
                    com_release(*dev);
                }
                Self::VideoProc {
                    ctx,
                    nv_i,
                    ov_i,
                    stg_r,
                    ..
                } => {
                    for k in 0..2 {
                        com_release(stg_r[k]);
                        com_release(ov_i[k]);
                        com_release(nv_i[k]);
                    }
                    com_release(*ctx);
                }
            }
        }
    }
}

/// Dual-GPU Zero-Queue Hardware Pipeline for Optimus Laptops (e.g. Intel Iris Xe + RTX 3070 Ti):
/// - Stage 1 (Capture Thread, Intel Iris Xe 96-EU 3D Compute Shader): DXGI 4K -> 1K/2K packed NV12
///   in **1.01ms @ 1K (989 FPS)** / **2.43ms @ 2K (411 FPS)** — completely bypassing slow VEBOX!
/// - Stage 2 (Dedicated `client-dgpu-enc` Thread, Separate NVIDIA RTX `ID3D11Device`!):
///   Direct `nvEncodeAPI64.dll` finishes in **2.6ms @ 1K (380 FPS)** / **5.9ms @ 2K (169 FPS)**
///   with zero Chrome/DWM contention and zero 40ms Intel VDBOX RC6 cold-start spikes!
/// - Connected via a 0-buffer rendezvous `sync_channel(0)` -> zero FIFO queue buildup & zero wasted blits!
struct HybridDgpuPipeline {
    stage1: IgpuStage1,
    cur_idx: usize,
    has_frame: bool,
    cached_write_slot: Option<MappedWriteSlot>,
    job_tx: Option<mpsc::SyncSender<HybridJob>>,
    free_rx: mpsc::Receiver<MappedWriteSlot>,
    worker: Option<thread::JoinHandle<()>>,
    submitted_count: Arc<AtomicU64>,
    emitted_count: Arc<AtomicU64>,
    stats: Arc<HybridStageStats>,
}

unsafe impl Send for HybridDgpuPipeline {}

impl HybridDgpuPipeline {
    #[allow(clippy::too_many_arguments)]
    unsafe fn new(
        igpu_dev: *mut c_void,
        igpu_ctx: *mut c_void,
        dgpu_adapter_idx: u32,
        src_w: u32,
        src_h: u32,
        enc_w: u32,
        enc_h: u32,
        fps: u32,
        bitrate_bps: u32,
        on_packet: PacketCallback,
    ) -> Result<(Self, String), String> {
        const D3D11_USAGE_STAGING: u32 = 3;
        const D3D11_CPU_ACCESS_WRITE: u32 = 0x10000;

        let enc_w = enc_w & !1;
        let enc_h = enc_h & !1;
        let nv_bytes = (enc_w as usize).saturating_mul(enc_h as usize).saturating_mul(3) / 2;
        if nv_bytes == 0 {
            return Err("nv_bytes == 0".into());
        }

        unsafe {
            let igpu_prio_ok = mf::set_gpu_thread_priority(igpu_dev, 7);
            let (stage1, stage1_tag) =
                IgpuStage1::new(igpu_dev, igpu_ctx, src_w, src_h, enc_w, enc_h, nv_bytes)?;

            // 0-buffer rendezvous channel + 1 circulating pre-mapped NVIDIA staging slot:
            // eliminates the intermediate 5.5MB Vec<u8> copy while keeping strict 0-queue overlap!
            let (job_tx, job_rx) = mpsc::sync_channel::<HybridJob>(0);
            let (free_tx, free_rx) = mpsc::sync_channel::<MappedWriteSlot>(2);
            let (init_tx, init_rx) = mpsc::sync_channel::<Result<String, String>>(1);
            let submitted_count = Arc::new(AtomicU64::new(0));
            let emitted_count = Arc::new(AtomicU64::new(0));
            let emitted_w = Arc::clone(&emitted_count);
            let stats = Arc::new(HybridStageStats::new());
            let stats_w = Arc::clone(&stats);

            let Ok(worker) = thread::Builder::new()
                .name("client-dgpu-enc".into())
                .spawn(move || {
                    let _ = mf::ensure_mf_started();
                    crate::win32::disable_win11_timer_and_power_throttling();
                    crate::win32::boost_current_thread_priority();

                    let mut factory: *mut c_void = null_mut();
                    let hr_f = mf::CreateDXGIFactory1(&IID_IDXGI_FACTORY1, &mut factory);
                    if hr_f != S_OK || factory.is_null() {
                        let _ = init_tx.send(Err(format!("dgpu CreateDXGIFactory1=0x{:08X}", hr_f as u32)));
                        return;
                    }
                    let enum_adapters1: unsafe extern "system" fn(
                        *mut c_void,
                        u32,
                        *mut *mut c_void,
                    ) -> i32 = std::mem::transmute(vtable_fn(factory, 12));
                    let mut adapter: *mut c_void = null_mut();
                    let hr_ad = enum_adapters1(factory, dgpu_adapter_idx, &mut adapter);
                    com_release(factory);
                    if hr_ad != S_OK || adapter.is_null() {
                        let _ = init_tx.send(Err(format!(
                            "dgpu EnumAdapters1({dgpu_adapter_idx})=0x{:08X}",
                            hr_ad as u32
                        )));
                        return;
                    }

                    let mut dgpu_dev: *mut c_void = null_mut();
                    let mut dgpu_ctx: *mut c_void = null_mut();
                    let mut fl: u32 = 0;
                    let hr_dev = mf::D3D11CreateDevice(
                        adapter,
                        D3D_DRIVER_TYPE_UNKNOWN,
                        0,
                        D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                        null(),
                        0,
                        D3D11_SDK_VERSION,
                        &mut dgpu_dev,
                        &mut fl,
                        &mut dgpu_ctx,
                    );
                    com_release(adapter);
                    if hr_dev != S_OK || dgpu_dev.is_null() || dgpu_ctx.is_null() {
                        let _ = init_tx.send(Err(format!("dgpu D3D11CreateDevice=0x{:08X}", hr_dev as u32)));
                        return;
                    }
                    mf::enable_d3d11_multithread(dgpu_dev);
                    let dgpu_prio_ok = mf::set_gpu_thread_priority(dgpu_dev, 7);

                    let create_n: unsafe extern "system" fn(
                        *mut c_void,
                        *const D3d11Texture2dDesc,
                        *const c_void,
                        *mut *mut c_void,
                    ) -> i32 = std::mem::transmute(vtable_fn(dgpu_dev, 5));
                    let stg_w_desc = D3d11Texture2dDesc {
                        width: enc_w,
                        height: enc_h,
                        mip_levels: 1,
                        array_size: 1,
                        format: DXGI_FORMAT_NV12,
                        sample_count: 1,
                        sample_quality: 0,
                        usage: D3D11_USAGE_STAGING,
                        bind_flags: 0,
                        cpu_access_flags: D3D11_CPU_ACCESS_WRITE,
                        misc_flags: 0,
                    };
                    let mut stg_w = [null_mut(); 2];
                    for k in 0..2 {
                        let hr_sw = create_n(dgpu_dev, &stg_w_desc, null(), &mut stg_w[k]);
                        if hr_sw != S_OK || stg_w[k].is_null() {
                            for j in 0..k {
                                com_release(stg_w[j]);
                            }
                            com_release(dgpu_ctx);
                            com_release(dgpu_dev);
                            let _ = init_tx.send(Err(format!("dgpu stg_w[{k}]=0x{:08X}", hr_sw as u32)));
                            return;
                        }
                    }

                    enum DgpuEnc {
                        DirectNvEnc(crate::nvenc::NvEncDirect),
                        Mft(HwMftAsyncEncoder),
                    }
                    impl DgpuEnc {
                        fn nv12_tex(&self, slot: usize) -> *mut c_void {
                            match self {
                                Self::DirectNvEnc(n) => n.nv12_textures[slot % NV12_RING_LEN],
                                Self::Mft(m) => m.nv12_ring.textures[slot % NV12_RING_LEN],
                            }
                        }
                        unsafe fn encode(&mut self, slot: usize, kf: bool) -> Option<EncodedVideoPacket> {
                            unsafe {
                                match self {
                                    Self::DirectNvEnc(n) => n.encode_slot(slot, kf),
                                    Self::Mft(m) => m.encode_nv12_slot(slot, kf, true),
                                }
                            }
                        }
                    }

                    let (mut dgpu_enc, enc_name) =
                        if query_device_vendor_hint(dgpu_dev) == Some("nvidia") {
                            match crate::nvenc::NvEncDirect::new_with_bitrate(
                                dgpu_dev,
                                enc_w,
                                enc_h,
                                fps,
                                Some(bitrate_bps),
                            ) {
                                Ok(nv) => (DgpuEnc::DirectNvEnc(nv), "NVIDIA NVENC Direct".to_string()),
                                Err(nv_err) => {
                                    match HwH264EncoderCore::new_mft_nv12_only(
                                        dgpu_dev,
                                        enc_w,
                                        enc_h,
                                        fps,
                                        Some(bitrate_bps),
                                    ) {
                                        Ok((m, n)) => (DgpuEnc::Mft(m), n),
                                        Err(m_err) => {
                                            for s in stg_w {
                                                com_release(s);
                                            }
                                            com_release(dgpu_ctx);
                                            com_release(dgpu_dev);
                                            let _ = init_tx.send(Err(format!(
                                                "nvenc_direct=[{nv_err}] | mft=[{m_err}]"
                                            )));
                                            return;
                                        }
                                    }
                                }
                            }
                        } else {
                            match HwH264EncoderCore::new_mft_nv12_only(
                                dgpu_dev,
                                enc_w,
                                enc_h,
                                fps,
                                Some(bitrate_bps),
                            ) {
                                Ok((m, n)) => (DgpuEnc::Mft(m), n),
                                Err(reason) => {
                                    for s in stg_w {
                                        com_release(s);
                                    }
                                    com_release(dgpu_ctx);
                                    com_release(dgpu_dev);
                                    let _ = init_tx.send(Err(reason));
                                    return;
                                }
                            }
                        };

                    #[repr(C)]
                    struct MappedSubres {
                        data: *mut u8,
                        row_pitch: u32,
                        depth_pitch: u32,
                    }
                    let map_n: unsafe extern "system" fn(
                        *mut c_void,
                        *mut c_void,
                        u32,
                        u32,
                        u32,
                        *mut MappedSubres,
                    ) -> i32 = std::mem::transmute(vtable_fn(dgpu_ctx, 14));
                    let unmap_n: unsafe extern "system" fn(*mut c_void, *mut c_void, u32) =
                        std::mem::transmute(vtable_fn(dgpu_ctx, 15));
                    let copy_n: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) =
                        std::mem::transmute(vtable_fn(dgpu_ctx, 47));

                    // Pre-map stg_w[0] so Stage 1 copies straight into NVIDIA's pinned staging buffer!
                    let mut stg_mapped = [false; 2];
                    let mut mw0 = MappedSubres {
                        data: null_mut(),
                        row_pitch: 0,
                        depth_pitch: 0,
                    };
                    if map_n(dgpu_ctx, stg_w[0], 0, 2, 0, &mut mw0) != S_OK || mw0.data.is_null() {
                        drop(dgpu_enc);
                        for s in stg_w {
                            com_release(s);
                        }
                        com_release(dgpu_ctx);
                        com_release(dgpu_dev);
                        let _ = init_tx.send(Err("dgpu initial Map(stg_w[0]) failed".into()));
                        return;
                    }
                    stg_mapped[0] = true;
                    let _ = free_tx.send(MappedWriteSlot {
                        idx: 0,
                        ptr: mw0.data,
                        row_pitch: mw0.row_pitch,
                    });

                    // Lift the Optimus dGPU out of P8 (555 MHz video clock) only while frames flow:
                    // NVENC 11.5ms -> 4.9ms @2K, so every 120Hz DWM frame is encoded (dwm_skip 0)
                    // instead of dropping ~40% of drag frames into ghost-like judder.
                    let clk_boost = if matches!(dgpu_enc, DgpuEnc::DirectNvEnc(_))
                        || query_device_vendor_hint(dgpu_dev) == Some("nvidia")
                    {
                        Some(crate::nvml::GpuClockBoost::start())
                    } else {
                        None
                    };
                    let clk_tag = clk_boost.as_ref().map_or("clk=n/a", |b| b.status.as_str());
                    let prio_tag = format!(
                        "prio=i{}/d{}",
                        if igpu_prio_ok { 7 } else { 0 },
                        if dgpu_prio_ok { 7 } else { 0 }
                    );
                    let name = format!("{enc_name} ({stage1_tag} + Dual-GPU 0-Copy, {prio_tag}, {clk_tag})");
                    let _ = init_tx.send(Ok(name));

                    let mut slot_idx = 0usize;
                    let mut last_slot: Option<usize> = None;

                    while let Ok(job) = job_rx.recv() {
                        match job {
                            HybridJob::Frame {
                                w_idx,
                                force_keyframe,
                                captured_at,
                            } => {
                                if let Some(ref b) = clk_boost {
                                    b.activity();
                                }
                                let t_up = Instant::now();
                                if stg_mapped[w_idx] {
                                    unmap_n(dgpu_ctx, stg_w[w_idx], 0);
                                    stg_mapped[w_idx] = false;
                                }
                                let slot = slot_idx % NV12_RING_LEN;
                                slot_idx = slot_idx.wrapping_add(1);
                                last_slot = Some(slot);
                                copy_n(dgpu_ctx, dgpu_enc.nv12_tex(slot), stg_w[w_idx]);
                                mf::d3d11_context_flush(dgpu_ctx);

                                // Immediately map the idle alternating buffer and hand it to Stage 1
                                // BEFORE calling NVENC so Intel CS + direct copy overlap 100% with RTX NVENC!
                                let next_w = w_idx ^ 1;
                                let mut mw = MappedSubres {
                                    data: null_mut(),
                                    row_pitch: 0,
                                    depth_pitch: 0,
                                };
                                if map_n(dgpu_ctx, stg_w[next_w], 0, 2, 0, &mut mw) == S_OK
                                    && !mw.data.is_null()
                                {
                                    stg_mapped[next_w] = true;
                                    let _ = free_tx.send(MappedWriteSlot {
                                        idx: next_w,
                                        ptr: mw.data,
                                        row_pitch: mw.row_pitch,
                                    });
                                }
                                let up_us = t_up.elapsed().as_micros() as u64;

                                let t_nv = Instant::now();
                                let pkt_opt = dgpu_enc.encode(slot, force_keyframe);
                                let nv_us = t_nv.elapsed().as_micros() as u64;
                                stats_w.up_us.fetch_add(up_us, Ordering::Relaxed);
                                stats_w.nv_us.fetch_add(nv_us, Ordering::Relaxed);
                                stats_w.frames.fetch_add(1, Ordering::Relaxed);

                                if let Some(pkt) = pkt_opt {
                                    let enc_us = captured_at.elapsed().as_micros() as u64;
                                    emitted_w.fetch_add(1, Ordering::Relaxed);
                                    on_packet(pkt, enc_us);
                                }
                            }
                            HybridJob::ReencodeLastKeyframe { requested_at } => {
                                if let Some(slot) = last_slot
                                    && let Some(pkt) = dgpu_enc.encode(slot, true)
                                {
                                    let enc_us = requested_at.elapsed().as_micros() as u64;
                                    emitted_w.fetch_add(1, Ordering::Relaxed);
                                    on_packet(pkt, enc_us);
                                }
                            }
                        }
                    }

                    for k in 0..2 {
                        if stg_mapped[k] {
                            unmap_n(dgpu_ctx, stg_w[k], 0);
                        }
                        com_release(stg_w[k]);
                    }
                    drop(dgpu_enc);
                    com_release(dgpu_ctx);
                    com_release(dgpu_dev);
                })
            else {
                return Err("spawn client-dgpu-enc failed".into());
            };

            let encoder_name = match init_rx.recv() {
                Ok(Ok(n)) => n,
                Ok(Err(reason)) => {
                    drop(job_tx);
                    let _ = worker.join();
                    return Err(reason);
                }
                Err(_) => {
                    drop(job_tx);
                    let _ = worker.join();
                    return Err("client-dgpu-enc exited before init".into());
                }
            };

            Ok((
                Self {
                    stage1,
                    cur_idx: 0,
                    has_frame: false,
                    cached_write_slot: None,
                    job_tx: Some(job_tx),
                    free_rx,
                    worker: Some(worker),
                    submitted_count,
                    emitted_count,
                    stats,
                },
                encoder_name,
            ))
        }
    }

    /// Stage 1a: Downscale 4K DXGI desktop texture -> compact NV12 + GPU copy to staging surface
    /// (runs BEFORE `ReleaseFrame()` so DXGI desktop lock is released in ~0.07-0.46ms!).
    unsafe fn blit_and_stage(&mut self, bgra_tex: *mut c_void) -> Option<usize> {
        unsafe {
            let cur = self.cur_idx & 1;
            let t0 = Instant::now();
            if !self.stage1.stage_bgra(bgra_tex, cur) {
                return None;
            }
            self.stats
                .cs_us
                .fetch_add(t0.elapsed().as_micros() as u64, Ordering::Relaxed);
            self.cur_idx = self.cur_idx.wrapping_add(1);
            Some(cur)
        }
    }

    /// Stage 1b: Map Intel NV12 staging buffer (proving Intel CS finished reading DWM desktop tex!),
    /// copy directly into NVIDIA's pre-mapped DMA staging buffer, invoke `release_dxgi()` right after
    /// GPU read finishes (zero mid-frame tearing!), and hand off via 0-queue rendezvous!
    unsafe fn read_before_release_then_submit<F: FnOnce()>(
        &mut self,
        stg_idx: usize,
        force_keyframe: bool,
        captured_at: Instant,
        release_dxgi: F,
    ) -> HwCaptureStep {
        unsafe {
            if self.cached_write_slot.is_none() {
                let t_wait = Instant::now();
                let Ok(ws) = self.free_rx.recv() else {
                    release_dxgi();
                    return HwCaptureStep::NoOutput;
                };
                self.stats
                    .txw_us
                    .fetch_add(t_wait.elapsed().as_micros() as u64, Ordering::Relaxed);
                self.cached_write_slot = Some(ws);
            }
            let ws = self.cached_write_slot.as_ref().unwrap();
            let t_map = Instant::now();
            let ok = self.stage1.copy_nv12_to_ptr(stg_idx, ws.ptr, ws.row_pitch);
            self.stats
                .map_us
                .fetch_add(t_map.elapsed().as_micros() as u64, Ordering::Relaxed);
            // Intel GPU has now 100% finished reading the DXGI desktop texture — release it cleanly!
            release_dxgi();
            if !ok {
                return HwCaptureStep::NoOutput;
            }
            let ws = self.cached_write_slot.take().unwrap();
            self.has_frame = true;

            let t_tx = Instant::now();
            if let Some(ref tx) = self.job_tx
                && tx
                    .send(HybridJob::Frame {
                        w_idx: ws.idx,
                        force_keyframe,
                        captured_at,
                    })
                    .is_ok()
            {
                self.stats
                    .txw_us
                    .fetch_add(t_tx.elapsed().as_micros() as u64, Ordering::Relaxed);
                let sub = self.submitted_count.fetch_add(1, Ordering::Relaxed) + 1;
                let emit = self.emitted_count.load(Ordering::Relaxed);
                if sub >= 16 && emit == 0 {
                    return HwCaptureStep::NoOutput;
                }
                return HwCaptureStep::Submitted;
            }
            HwCaptureStep::NoOutput
        }
    }

    #[cfg(test)]
    unsafe fn read_and_submit(
        &mut self,
        stg_idx: usize,
        force_keyframe: bool,
        captured_at: Instant,
    ) -> HwCaptureStep {
        unsafe { self.read_before_release_then_submit(stg_idx, force_keyframe, captured_at, || {}) }
    }

    fn take_stage_stats(&self) -> (u64, u64, u64, u64, u64, u64) {
        self.stats.take()
    }

    fn reencode_last_keyframe(&self) -> bool {
        if !self.has_frame {
            return false;
        }
        if let Some(ref tx) = self.job_tx {
            tx.send(HybridJob::ReencodeLastKeyframe {
                requested_at: Instant::now(),
            })
            .is_ok()
        } else {
            false
        }
    }
}

impl Drop for HybridDgpuPipeline {
    fn drop(&mut self) {
        self.cached_write_slot = None;
        self.job_tx = None;
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

/// Clean Single-Thread Zero-Contention Hardware Encoder (for 4K Native or single-GPU machines):
/// Runs DXGI capture + `VideoProcessorBlt` + Hardware H.264 MFT on ONE thread with zero
/// `ID3D10Multithread` lock fighting, zero wasted blits, and strict 1-in-1-out frame delivery!
struct SameGpuSyncEncoder {
    core: HwH264EncoderCore,
    on_packet: PacketCallback,
    last_slot: Option<usize>,
}

impl SameGpuSyncEncoder {
    fn new(core: HwH264EncoderCore, on_packet: PacketCallback) -> (Self, String) {
        let name = core.encoder_name.clone();
        (
            Self {
                core,
                on_packet,
                last_slot: None,
            },
            name,
        )
    }

    unsafe fn blit_frame(&mut self, bgra_tex: *mut c_void) -> Option<usize> {
        unsafe { self.core.blitter.blit_bgra_to_ring(bgra_tex) }
    }

    unsafe fn encode_and_emit(
        &mut self,
        slot: usize,
        force_keyframe: bool,
        captured_at: Instant,
    ) -> HwCaptureStep {
        self.last_slot = Some(slot);
        let mut pkts = Vec::with_capacity(2);
        unsafe {
            self.core.mft.encode_nv12_slot_drain(slot, force_keyframe, true, &mut pkts);
        }
        if pkts.is_empty() {
            HwCaptureStep::NoOutput
        } else {
            let enc_us = captured_at.elapsed().as_micros() as u64;
            for pkt in pkts {
                (self.on_packet)(pkt, enc_us);
            }
            HwCaptureStep::Submitted
        }
    }

    unsafe fn reencode_last_keyframe(&mut self) -> bool {
        let Some(slot) = self.last_slot else {
            return false;
        };
        let requested_at = Instant::now();
        let mut pkts = Vec::with_capacity(2);
        unsafe {
            self.core.mft.encode_nv12_slot_drain(slot, true, true, &mut pkts);
        }
        if pkts.is_empty() {
            false
        } else {
            let enc_us = requested_at.elapsed().as_micros() as u64;
            for pkt in pkts {
                (self.on_packet)(pkt, enc_us);
            }
            true
        }
    }
}

#[derive(Clone, Copy)]
enum OverlapJob {
    Frame {
        slot: usize,
        force_keyframe: bool,
        captured_at: Instant,
    },
    ReencodeLastKeyframe {
        requested_at: Instant,
    },
}

struct OverlapState {
    /// Latest-frame mailbox (a newer frame replaces an un-started one; IDR requests are merged).
    pending: Option<OverlapJob>,
    /// NV12 ring slot currently inside the hardware encoder.
    busy: Option<usize>,
    /// Timestamp when the worker started encoding `busy` (for Just-In-Time capture pacing).
    encode_started_at: Option<Instant>,
    /// Exponential moving average of pure hardware encode time (us) so capture acquires the next
    /// desktop frame just ~3ms before the encoder finishes instead of parking a stale frame in the
    /// mailbox for 15-18ms!
    ema_encode_us: u64,
    /// Last fully encoded slot (kept intact for instant keyframe re-encode).
    committed: Option<usize>,
    stop: bool,
}

/// Same-GPU 2-thread overlapped encoder (4K Native QSV / single-GPU machines).
///
/// Measured on the Iris Xe at 3840x2160: QSV takes ~14.5-16ms per frame. Encoding synchronously on
/// the capture thread meant the next desktop frame could only be acquired after the previous encode
/// finished, leaving almost zero slack in a 60 Hz budget. Here the capture thread only does the
/// 0.3ms `VideoProcessorBlt` into a free NV12 ring slot and posts it into a latest-frame mailbox
/// just ~3ms before the current encode finishes (JIT lead window), combining full 65+ FPS
/// overlapped throughput with minimal (~17ms vs ~36ms) capture-to-emit drag latency!
/// Ring discipline (4 slots): never blit into the `busy`, `pending` or `committed` slot.
struct SameGpuOverlappedEncoder {
    blitter: GpuNv12Blitter,
    shared: Arc<(std::sync::Mutex<OverlapState>, std::sync::Condvar)>,
    worker: Option<thread::JoinHandle<()>>,
    next_slot: usize,
    submitted: u64,
    emitted: Arc<AtomicU64>,
    has_frame: bool,
}

unsafe impl Send for SameGpuOverlappedEncoder {}

impl SameGpuOverlappedEncoder {
    /// Returns the core back on failure so the caller can fall back to `SameGpuSyncEncoder`.
    fn new(
        core: HwH264EncoderCore,
        on_packet: PacketCallback,
    ) -> Result<(Self, String), HwH264EncoderCore> {
        let HwH264EncoderCore {
            blitter,
            mft,
            encoder_name,
        } = core;
        let shared = Arc::new((
            std::sync::Mutex::new(OverlapState {
                pending: None,
                busy: None,
                encode_started_at: None,
                ema_encode_us: 0,
                committed: None,
                stop: false,
            }),
            std::sync::Condvar::new(),
        ));
        let emitted = Arc::new(AtomicU64::new(0));
        let (shared_w, emitted_w) = (Arc::clone(&shared), Arc::clone(&emitted));
        // The MFT travels to the worker through a 1-slot channel so it can be returned on spawn failure.
        let (mft_tx, mft_rx) = mpsc::sync_channel::<HwMftAsyncEncoder>(1);
        let spawned = thread::Builder::new()
            .name("client-qsv-enc".into())
            .spawn(move || {
                let _ = mf::ensure_mf_started();
                crate::win32::disable_win11_timer_and_power_throttling();
                crate::win32::boost_current_thread_priority();
                let Ok(mut mft) = mft_rx.recv() else {
                    return;
                };
                let (lock, cv) = &*shared_w;
                let mut out_pkts = Vec::with_capacity(2);
                loop {
                    let job = {
                        let Ok(mut st) = lock.lock() else {
                            return;
                        };
                        while st.pending.is_none() && !st.stop {
                            st = match cv.wait(st) {
                                Ok(g) => g,
                                Err(_) => return,
                            };
                        }
                        if st.stop {
                            return;
                        }
                        let job = st.pending.take();
                        match job {
                            Some(OverlapJob::Frame { slot, .. }) => st.busy = Some(slot),
                            Some(OverlapJob::ReencodeLastKeyframe { .. }) => st.busy = st.committed,
                            None => {}
                        }
                        st.encode_started_at = Some(Instant::now());
                        // Wake the capture thread: the mailbox is free for the next frame.
                        cv.notify_all();
                        job
                    };
                    let (slot, kf, t0) = match job {
                        Some(OverlapJob::Frame {
                            slot,
                            force_keyframe,
                            captured_at,
                        }) => (Some(slot), force_keyframe, captured_at),
                        Some(OverlapJob::ReencodeLastKeyframe { requested_at }) => {
                            let committed = lock.lock().ok().and_then(|st| st.committed);
                            (committed, true, requested_at)
                        }
                        None => (None, false, Instant::now()),
                    };
                    let t_enc = Instant::now();
                    out_pkts.clear();
                    if let Some(s) = slot {
                        unsafe { mft.encode_nv12_slot_drain(s, kf, true, &mut out_pkts) };
                    }
                    let pure_enc_us = t_enc.elapsed().as_micros() as u64;
                    if let Ok(mut st) = lock.lock() {
                        st.busy = None;
                        st.encode_started_at = None;
                        if !out_pkts.is_empty() {
                            let clamped = pure_enc_us.clamp(3_000, 28_000);
                            st.ema_encode_us = if st.ema_encode_us == 0 {
                                clamped
                            } else {
                                (st.ema_encode_us * 3 + clamped) / 4
                            };
                        }
                        if slot.is_some() {
                            st.committed = slot;
                        }
                        // Immediately wake any capture thread waiting in the JIT lead window!
                        cv.notify_all();
                    }
                    if !out_pkts.is_empty() {
                        let enc_us = t0.elapsed().as_micros() as u64;
                        for p in out_pkts.drain(..) {
                            emitted_w.fetch_add(1, Ordering::Relaxed);
                            on_packet(p, enc_us);
                        }
                    }
                }
            });
        match spawned {
            Ok(handle) => {
                if let Err(mpsc::SendError(mft)) = mft_tx.send(mft) {
                    let _ = handle.join();
                    return Err(HwH264EncoderCore {
                        blitter,
                        mft,
                        encoder_name,
                    });
                }
                let name = format!("{encoder_name} (overlapped)");
                Ok((
                    Self {
                        blitter,
                        shared,
                        worker: Some(handle),
                        next_slot: 0,
                        submitted: 0,
                        emitted,
                        has_frame: false,
                    },
                    name,
                ))
            }
            Err(_) => Err(HwH264EncoderCore {
                blitter,
                mft,
                encoder_name,
            }),
        }
    }

    /// Depth-2 back-pressure + Just-In-Time (JIT) capture lead window:
    /// 1) Wait until the mailbox is empty before acquiring/blitting so redundant VEBOX blits never
    ///    contend with QSV.
    /// 2) While the worker is mid-encode, delay acquiring the next desktop frame until ~3.0ms
    ///    before the encode is expected to finish (waking immediately if it finishes early). This
    ///    keeps the encoder 100% fed (65+ FPS) while slashing mailbox staleness by ~15-18ms!
    fn wait_mailbox_free(&self, max_wait: std::time::Duration) -> bool {
        const JIT_LEAD_US: u64 = 3_000;
        let (lock, cv) = &*self.shared;
        let Ok(st) = lock.lock() else {
            return false;
        };
        let Ok((st, _)) =
            cv.wait_timeout_while(st, max_wait, |s| s.pending.is_some() && !s.stop)
        else {
            return false;
        };
        if st.stop || st.pending.is_some() {
            return false;
        }
        if st.busy.is_some()
            && let Some(started) = st.encode_started_at
            && st.ema_encode_us > JIT_LEAD_US + 500
        {
            let elapsed_us = started.elapsed().as_micros() as u64;
            let wait_us = st
                .ema_encode_us
                .saturating_sub(JIT_LEAD_US)
                .saturating_sub(elapsed_us);
            if wait_us >= 500 {
                let jit_dur = Duration::from_micros(wait_us.min(20_000));
                let Ok((st2, _)) =
                    cv.wait_timeout_while(st, jit_dur, |s| s.busy.is_some() && !s.stop)
                else {
                    return false;
                };
                return !st2.stop && st2.pending.is_none();
            }
        }
        true
    }

    /// Stage 1 (capture thread, ~0.3ms): blit into a ring slot the worker is not using.
    unsafe fn blit_frame(&mut self, bgra_tex: *mut c_void) -> Option<usize> {
        let (busy, pending, committed) = {
            let st = self.shared.0.lock().ok()?;
            let pending = match st.pending {
                Some(OverlapJob::Frame { slot, .. }) => Some(slot),
                _ => None,
            };
            (st.busy, pending, st.committed)
        };
        let slot = (0..NV12_RING_LEN)
            .map(|k| (self.next_slot + k) % NV12_RING_LEN)
            .find(|s| Some(*s) != busy && Some(*s) != pending && Some(*s) != committed)?;
        if unsafe { self.blitter.blit_bgra_to_slot(bgra_tex, slot) } {
            self.next_slot = (slot + 1) % NV12_RING_LEN;
            Some(slot)
        } else {
            None
        }
    }

    /// Stage 2 hand-off: post the slot into the latest-frame mailbox (never blocks on the encoder).
    fn post_frame(&mut self, slot: usize, force_keyframe: bool, captured_at: Instant) -> HwCaptureStep {
        let (lock, cv) = &*self.shared;
        let Ok(mut st) = lock.lock() else {
            return HwCaptureStep::NoOutput;
        };
        let carry_kf = matches!(
            st.pending,
            Some(OverlapJob::Frame {
                force_keyframe: true,
                ..
            }) | Some(OverlapJob::ReencodeLastKeyframe { .. })
        );
        st.pending = Some(OverlapJob::Frame {
            slot,
            force_keyframe: force_keyframe || carry_kf,
            captured_at,
        });
        drop(st);
        cv.notify_one();
        self.has_frame = true;
        self.submitted += 1;
        if self.submitted >= 16 && self.emitted.load(Ordering::Relaxed) == 0 {
            return HwCaptureStep::NoOutput;
        }
        HwCaptureStep::Submitted
    }

    fn reencode_last_keyframe(&mut self) -> bool {
        if !self.has_frame {
            return false;
        }
        let (lock, cv) = &*self.shared;
        let Ok(mut st) = lock.lock() else {
            return false;
        };
        match st.pending {
            Some(OverlapJob::Frame {
                ref mut force_keyframe,
                ..
            }) => *force_keyframe = true,
            _ => {
                st.pending = Some(OverlapJob::ReencodeLastKeyframe {
                    requested_at: Instant::now(),
                })
            }
        }
        drop(st);
        cv.notify_one();
        true
    }
}

impl Drop for SameGpuOverlappedEncoder {
    fn drop(&mut self) {
        if let Ok(mut st) = self.shared.0.lock() {
            st.stop = true;
        }
        self.shared.1.notify_all();
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

enum EncoderBackend {
    HybridDgpu(HybridDgpuPipeline),
    SameGpuSync(SameGpuSyncEncoder),
    SameGpuOverlapped(SameGpuOverlappedEncoder),
}

#[repr(C)]
struct DxgiOutputDesc {
    device_name: [u16; 32],
    desktop_coords: RECT,
    attached_to_desktop: i32,
    rotation: u32,
    monitor: isize,
}

#[derive(Debug, Clone)]
pub struct DisplayOutputInfo {
    pub index: u32,
    pub name: String,
    pub rect: crate::win32::VirtualScreen,
    pub is_primary: bool,
}

/// Enumerate all desktop-attached DXGI display outputs across every GPU adapter (primary first).
pub fn enumerate_dxgi_outputs() -> Vec<DisplayOutputInfo> {
    let mut list = Vec::new();
    if !mf::ensure_mf_started() {
        return list;
    }
    unsafe {
        let mut factory: *mut c_void = null_mut();
        if mf::CreateDXGIFactory1(&IID_IDXGI_FACTORY1, &mut factory) != S_OK || factory.is_null() {
            return list;
        }
        let enum_adapters1: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(vtable_fn(factory, 12));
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
                if get_desc(output, &mut d) == S_OK && d.attached_to_desktop != 0 {
                    let end = d.device_name.iter().position(|&c| c == 0).unwrap_or(32);
                    let raw_name = String::from_utf16_lossy(&d.device_name[..end]);
                    let short = raw_name.trim_start_matches(r"\\.\").to_string();
                    let w = (d.desktop_coords.right - d.desktop_coords.left).max(1);
                    let h = (d.desktop_coords.bottom - d.desktop_coords.top).max(1);
                    let is_primary = d.desktop_coords.left == 0 && d.desktop_coords.top == 0;
                    list.push(DisplayOutputInfo {
                        index: 0,
                        name: short,
                        rect: crate::win32::VirtualScreen {
                            left: d.desktop_coords.left,
                            top: d.desktop_coords.top,
                            width: w,
                            height: h,
                        },
                        is_primary,
                    });
                }
                com_release(output);
            }
            com_release(adapter);
        }
        com_release(factory);
    }
    // Place primary display (origin 0,0) first so index 0 is always the main screen
    list.sort_by_key(|o| (!o.is_primary, o.rect.left, o.rect.top));
    for (i, item) in list.iter_mut().enumerate() {
        item.index = i as u32;
    }
    list
}

/// Complete Zero-Copy Hardware H.264 Streamer:
/// - On Optimus/hybrid laptops (Intel iGPU + discrete RTX GPU) at 1K/2K: automatically offloads
///   H.264 encoding to the discrete GPU via a 0-queue dual-GPU pipeline (140-165 FPS, zero Chrome/QSV contention!).
/// - On 4K Native or single-GPU machines: runs clean single-thread zero-contention QSV/NVENC/AMF.
pub struct HwH264Streamer {
    device: *mut c_void,
    context: *mut c_void,
    duplication: *mut c_void,
    dgpu_adapter_idx: Option<u32>,
    backend: Option<EncoderBackend>,
    on_packet: PacketCallback,
    src_w: u32,
    src_h: u32,
    enc_w: u32,
    enc_h: u32,
    quality: u8,
    fps: u32,
    pub output_rect: crate::win32::VirtualScreen,
    has_initial_frame: bool,
    /// VRAM-only copy of the newest slow-cadence desktop BGRA frame for static lossless refinement.
    sharp_bgra_tex: *mut c_void,
    /// `true` iff `sharp_bgra_tex` holds the exact latest desktop frame (false after fast motion
    /// where per-frame 33 MB VRAM CopyResource was intentionally skipped for zero motion cost).
    sharp_bgra_valid: bool,
    /// Lazily allocated CPU-readable staging texture mapped ONLY once after 450 ms of stillness
    /// (or on tiny sub-region caret/typing patches while already in sharp mode).
    sharp_staging_tex: *mut c_void,
    sharp_tex_w: u32,
    sharp_tex_h: u32,
    sharp_tex_fmt: u32,
    sharp_staging_w: u32,
    sharp_staging_h: u32,
    sharp_staging_fmt: u32,
    sharp_encoder: TileEncoder,
    sharp_synced: bool,
    dirty_since_sharp: bool,
    sharp_need_full: bool,
    last_motion_at: Instant,
    last_sharp_patch_at: Instant,
    raw_dirty_buf: Vec<RECT>,
    raw_move_buf: Vec<DxgiOutduplMoveRect>,
    tiny_rects_buf: Vec<(usize, usize, usize, usize)>,
    pub last_dwm_skipped: u32,
    pub encoder_name: String,
    pub dgpu_diag: Option<String>,
}

unsafe impl Send for HwH264Streamer {}

impl HwH264Streamer {
    #[allow(clippy::too_many_arguments)]
    unsafe fn create_backend(
        device: *mut c_void,
        context: *mut c_void,
        dgpu_adapter_idx: Option<u32>,
        src_w: u32,
        src_h: u32,
        enc_w: u32,
        enc_h: u32,
        fps: u32,
        quality: u8,
        on_packet: PacketCallback,
    ) -> Option<(EncoderBackend, String, Option<String>)> {
        let bitrate_bps = crate::config::RemoteQuality::bitrate_bps(enc_w, quality);
        unsafe {
            let mut diag: Option<String> = None;
            // Dual-GPU RTX NVENC offload shines at 1K (164 FPS) & 2K (141 FPS) with zero iGPU contention;
            // at 4K Native, same-GPU zero-copy QSV/NVENC/AMF avoids 11-16ms 4K staging readback stalls
            // under heavy DWM/Chrome 3D compositing!
            if enc_w <= 2560 {
                if let Some(dgpu_idx) = dgpu_adapter_idx {
                    match HybridDgpuPipeline::new(
                        device,
                        context,
                        dgpu_idx,
                        src_w,
                        src_h,
                        enc_w,
                        enc_h,
                        fps,
                        bitrate_bps,
                        Arc::clone(&on_packet),
                    ) {
                        Ok((hyb, name)) => return Some((EncoderBackend::HybridDgpu(hyb), name, None)),
                        Err(reason) => {
                            diag = Some(format!(
                                "dGPU#{dgpu_idx} fallback ({src_w}x{src_h}->{enc_w}x{enc_h}@{fps}): {reason}"
                            ));
                        }
                    }
                } else if query_device_vendor_hint(device) == Some("intel") {
                    diag = Some(format!(
                        "intel display ({src_w}x{src_h}->{enc_w}x{enc_h}) but no discrete GPU found"
                    ));
                }
            }
            let core = HwH264EncoderCore::new_scaled_with_bitrate(
                device,
                context,
                src_w,
                src_h,
                enc_w,
                enc_h,
                fps,
                Some(bitrate_bps),
            )?;
            if std::env::var_os("RK_SAMEGPU_SYNC").is_some() {
                let (sync_enc, name) = SameGpuSyncEncoder::new(core, on_packet);
                return Some((EncoderBackend::SameGpuSync(sync_enc), name, diag));
            }
            match SameGpuOverlappedEncoder::new(core, Arc::clone(&on_packet)) {
                Ok((ovl, name)) => Some((EncoderBackend::SameGpuOverlapped(ovl), name, diag)),
                Err(core) => {
                    let (sync_enc, name) = SameGpuSyncEncoder::new(core, on_packet);
                    Some((EncoderBackend::SameGpuSync(sync_enc), name, diag))
                }
            }
        }
    }

    /// Initialize DXGI 1.2 Desktop Duplication on the primary display adapter + launch optimal GPU encoder
    /// (`on_packet(pkt, encode_us)` fires immediately on completion).
    pub fn new(fps: u32, quality: u8, on_packet: PacketCallback) -> Option<Self> {
        Self::new_for_output(0, fps, quality, on_packet)
    }

    /// Initialize DXGI 1.2 Desktop Duplication on display `output_index` (0 = primary, 1 = secondary, ...)
    /// across all GPU adapters (supports hybrid RTX + AMD/Intel multi-monitor hosts!).
    pub fn new_for_output(
        output_index: u32,
        fps: u32,
        quality: u8,
        on_packet: PacketCallback,
    ) -> Option<Self> {
        if !mf::ensure_mf_started() {
            return None;
        }
        unsafe {
            let mut factory: *mut c_void = null_mut();
            if mf::CreateDXGIFactory1(&IID_IDXGI_FACTORY1, &mut factory) != S_OK || factory.is_null() {
                return None;
            }
            let enum_adapters1: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(factory, 12));

            // Collect (adapter_idx, output_idx, rect, is_primary) so output_index=0 is always primary
            let mut candidates: Vec<(u32, u32, crate::win32::VirtualScreen, bool)> = Vec::new();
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
                    if get_desc(output, &mut d) == S_OK && d.attached_to_desktop != 0 {
                        let rect = crate::win32::VirtualScreen {
                            left: d.desktop_coords.left,
                            top: d.desktop_coords.top,
                            width: (d.desktop_coords.right - d.desktop_coords.left).max(1),
                            height: (d.desktop_coords.bottom - d.desktop_coords.top).max(1),
                        };
                        let is_primary = rect.left == 0 && rect.top == 0;
                        candidates.push((ai, oi, rect, is_primary));
                    }
                    com_release(output);
                }
                com_release(adapter);
            }
            candidates.sort_by_key(|(_, _, r, p)| (!*p, r.left, r.top));

            // Put requested output_index first, then fall back to remaining outputs if needed
            let mut ordered = Vec::with_capacity(candidates.len());
            if let Some(target) = candidates.get(output_index as usize).copied() {
                ordered.push(target);
            }
            for (idx, item) in candidates.into_iter().enumerate() {
                if idx != output_index as usize {
                    ordered.push(item);
                }
            }

            let mut out: Option<Self> = None;

            for (ai, oi, out_rect, _) in ordered {
                let mut adapter: *mut c_void = null_mut();
                if enum_adapters1(factory, ai, &mut adapter) != S_OK || adapter.is_null() {
                    continue;
                }
                let enum_outputs: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                    std::mem::transmute(vtable_fn(adapter, 7));
                let mut output: *mut c_void = null_mut();
                if enum_outputs(adapter, oi, &mut output) != S_OK || output.is_null() {
                    com_release(adapter);
                    continue;
                }

                let mut device: *mut c_void = null_mut();
                let mut context: *mut c_void = null_mut();
                let mut fl: u32 = 0;
                let hr = mf::D3D11CreateDevice(
                    adapter,
                    D3D_DRIVER_TYPE_UNKNOWN,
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
                    com_release(output);
                    com_release(adapter);
                    continue;
                }

                mf::enable_d3d11_multithread(device);
                let _ = mf::set_gpu_thread_priority(device, 7);

                let Some(output1) = com_qi(output, &IID_IDXGI_OUTPUT1) else {
                    com_release(context);
                    com_release(device);
                    com_release(output);
                    com_release(adapter);
                    continue;
                };

                let dup_fn: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32 =
                    std::mem::transmute(vtable_fn(output1, 22));
                let mut duplication: *mut c_void = null_mut();
                let hr_dup = dup_fn(output1, device, &mut duplication);

                com_release(output1);
                com_release(output);
                com_release(adapter);

                if hr_dup == S_OK && !duplication.is_null() {
                    let src_w = (out_rect.width.max(640) as u32) & !1;
                    let src_h = (out_rect.height.max(480) as u32) & !1;
                    let (enc_w, enc_h) = crate::config::RemoteQuality::target_size(src_w, src_h, quality);
                    let display_vendor = query_device_vendor_hint(device);
                    let dgpu_adapter_idx =
                        find_discrete_gpu_adapter_index(display_vendor).map(|(idx, _)| idx);

                    if let Some((backend, name, dgpu_diag)) = Self::create_backend(
                        device,
                        context,
                        dgpu_adapter_idx,
                        src_w,
                        src_h,
                        enc_w,
                        enc_h,
                        fps,
                        quality,
                        Arc::clone(&on_packet),
                    ) {
                        out = Some(Self {
                            device,
                            context,
                            duplication,
                            dgpu_adapter_idx,
                            backend: Some(backend),
                            on_packet,
                            src_w,
                            src_h,
                            enc_w,
                            enc_h,
                            quality,
                            fps,
                            output_rect: out_rect,
                            has_initial_frame: false,
                            sharp_bgra_tex: null_mut(),
                            sharp_bgra_valid: false,
                            sharp_staging_tex: null_mut(),
                            sharp_tex_w: 0,
                            sharp_tex_h: 0,
                            sharp_tex_fmt: 0,
                            sharp_staging_w: 0,
                            sharp_staging_h: 0,
                            sharp_staging_fmt: 0,
                            sharp_encoder: TileEncoder::new(),
                            sharp_synced: false,
                            dirty_since_sharp: false,
                            sharp_need_full: true,
                            last_motion_at: Instant::now(),
                            last_sharp_patch_at: Instant::now() - Duration::from_secs(1),
                            raw_dirty_buf: Vec::new(),
                            raw_move_buf: Vec::new(),
                            tiny_rects_buf: Vec::with_capacity(16),
                            last_dwm_skipped: 0,
                            encoder_name: name,
                            dgpu_diag,
                        });
                        break;
                    } else {
                        com_release(duplication);
                        com_release(context);
                        com_release(device);
                    }
                } else {
                    com_release(context);
                    com_release(device);
                }
            }

            com_release(factory);
            out
        }
    }

    pub fn enc_dims(&self) -> (u32, u32) {
        (self.enc_w, self.enc_h)
    }

    pub fn take_stage_stats(&self) -> Option<(u64, u64, u64, u64, u64, u64)> {
        match self.backend.as_ref() {
            Some(EncoderBackend::HybridDgpu(h)) => Some(h.take_stage_stats()),
            _ => None,
        }
    }

    unsafe fn release_sharp_textures(&mut self) {
        unsafe {
            com_release(self.sharp_staging_tex);
            self.sharp_staging_tex = null_mut();
            com_release(self.sharp_bgra_tex);
            self.sharp_bgra_tex = null_mut();
        }
        self.sharp_bgra_valid = false;
        self.sharp_tex_w = 0;
        self.sharp_tex_h = 0;
        self.sharp_tex_fmt = 0;
        self.sharp_staging_w = 0;
        self.sharp_staging_h = 0;
        self.sharp_staging_fmt = 0;
        self.sharp_encoder.reset();
        self.sharp_synced = false;
        self.sharp_need_full = true;
    }

    unsafe fn ensure_sharp_bgra_tex(&mut self, w: u32, h: u32, fmt: u32) -> bool {
        if (fmt != DXGI_FORMAT_B8G8R8A8_UNORM_FMT && fmt != DXGI_FORMAT_B8G8R8A8_UNORM_SRGB_FMT)
            || w < 64
            || h < 64
        {
            return false;
        }
        if !self.sharp_bgra_tex.is_null()
            && self.sharp_tex_w == w
            && self.sharp_tex_h == h
            && self.sharp_tex_fmt == fmt
        {
            return true;
        }
        unsafe {
            self.release_sharp_textures();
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
                format: fmt,
                sample_count: 1,
                sample_quality: 0,
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: 0,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            let mut t: *mut c_void = null_mut();
            if create_tex(self.device, &tdesc, null(), &mut t) != S_OK || t.is_null() {
                return false;
            }
            self.sharp_bgra_tex = t;
            self.sharp_tex_w = w;
            self.sharp_tex_h = h;
            self.sharp_tex_fmt = fmt;
            true
        }
    }

    unsafe fn ensure_sharp_staging_tex_dims(&mut self, w: u32, h: u32, fmt: u32) -> bool {
        if (fmt != DXGI_FORMAT_B8G8R8A8_UNORM_FMT && fmt != DXGI_FORMAT_B8G8R8A8_UNORM_SRGB_FMT)
            || w < 64
            || h < 64
        {
            return false;
        }
        if !self.sharp_staging_tex.is_null()
            && self.sharp_staging_w == w
            && self.sharp_staging_h == h
            && self.sharp_staging_fmt == fmt
        {
            return true;
        }
        unsafe {
            com_release(self.sharp_staging_tex);
            self.sharp_staging_tex = null_mut();
            self.sharp_staging_w = 0;
            self.sharp_staging_h = 0;
            self.sharp_staging_fmt = 0;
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
                format: fmt,
                sample_count: 1,
                sample_quality: 0,
                usage: SHARP_USAGE_STAGING,
                bind_flags: 0,
                cpu_access_flags: SHARP_CPU_ACCESS_READ,
                misc_flags: 0,
            };
            let mut t: *mut c_void = null_mut();
            if create_tex(self.device, &tdesc, null(), &mut t) != S_OK || t.is_null() {
                return false;
            }
            self.sharp_staging_tex = t;
            self.sharp_staging_w = w;
            self.sharp_staging_h = h;
            self.sharp_staging_fmt = fmt;
            true
        }
    }

    unsafe fn ensure_sharp_staging_tex(&mut self) -> bool {
        if self.sharp_bgra_tex.is_null() || self.sharp_tex_w == 0 || self.sharp_tex_h == 0 {
            return false;
        }
        unsafe { self.ensure_sharp_staging_tex_dims(self.sharp_tex_w, self.sharp_tex_h, self.sharp_tex_fmt) }
    }

    /// While lossless 4:4:4 is already active on screen, intercept tiny localized updates (blinking
    /// text caret, typing, taskbar clock) via DWM dirty-rect metadata and ship a 1-4 KB lossless tile
    /// patch directly so reading/editing code never pulses blurry<->sharp every 500ms!
    unsafe fn try_encode_tiny_sharp_patch(
        &mut self,
        tex: *mut c_void,
        info: &DxgiOutduplFrameInfo,
        w: u32,
        h: u32,
        fmt: u32,
    ) -> Option<HwCaptureStep> {
        if !self.sharp_synced
            || self.sharp_need_full
            || (fmt != DXGI_FORMAT_B8G8R8A8_UNORM_FMT && fmt != DXGI_FORMAT_B8G8R8A8_UNORM_SRGB_FMT)
            || self.src_w != w
            || self.src_h != h
            || info.rects_coalesced != 0
            || info.total_metadata_buffer_size == 0
            || self.last_sharp_patch_at.elapsed() < SHARP_TINY_MIN_GAP
        {
            return None;
        }
        unsafe {
            // IDXGIOutputDuplication::GetFrameDirtyRects = slot 9, GetFrameMoveRects = slot 10
            let get_dirty: unsafe extern "system" fn(*mut c_void, u32, *mut RECT, *mut u32) -> i32 =
                std::mem::transmute(vtable_fn(self.duplication, 9));
            let get_move: unsafe extern "system" fn(
                *mut c_void,
                u32,
                *mut DxgiOutduplMoveRect,
                *mut u32,
            ) -> i32 = std::mem::transmute(vtable_fn(self.duplication, 10));

            let cap_move =
                (info.total_metadata_buffer_size as usize) / size_of::<DxgiOutduplMoveRect>() + 1;
            if self.raw_move_buf.len() < cap_move {
                self.raw_move_buf.resize(cap_move, DxgiOutduplMoveRect::default());
            }
            let mut move_req: u32 = 0;
            let hr_m = get_move(
                self.duplication,
                (self.raw_move_buf.len() * size_of::<DxgiOutduplMoveRect>()) as u32,
                self.raw_move_buf.as_mut_ptr(),
                &mut move_req,
            );
            if hr_m != S_OK || move_req > 0 {
                // Scroll / window drag -> immediately return to GPU H.264!
                return None;
            }

            let cap_dirty = (info.total_metadata_buffer_size as usize) / size_of::<RECT>() + 1;
            if self.raw_dirty_buf.len() < cap_dirty {
                self.raw_dirty_buf.resize(cap_dirty, RECT::default());
            }
            let mut dirty_req: u32 = 0;
            let hr_d = get_dirty(
                self.duplication,
                (self.raw_dirty_buf.len() * size_of::<RECT>()) as u32,
                self.raw_dirty_buf.as_mut_ptr(),
                &mut dirty_req,
            );
            let dirty_count = if hr_d == S_OK {
                (dirty_req as usize) / size_of::<RECT>()
            } else {
                return None;
            };
            if dirty_count == 0 || dirty_count > 8 {
                return None;
            }

            self.tiny_rects_buf.clear();
            let mut dirty_area: u64 = 0;
            for r in &self.raw_dirty_buf[..dirty_count] {
                let l = r.left.clamp(0, w as i32) as usize;
                let t = r.top.clamp(0, h as i32) as usize;
                let ri = r.right.clamp(0, w as i32) as usize;
                let b = r.bottom.clamp(0, h as i32) as usize;
                if ri > l && b > t {
                    dirty_area += ((ri - l) as u64) * ((b - t) as u64);
                    self.tiny_rects_buf.push((l, t, ri, b));
                }
            }
            if self.tiny_rects_buf.is_empty() || dirty_area > SHARP_TINY_MAX_AREA {
                return None;
            }
            if !self.ensure_sharp_staging_tex_dims(w, h, fmt) {
                return None;
            }

            let t0 = Instant::now();
            // Copy ONLY the tile-aligned dirty boxes from VRAM desktop tex to staging (+ sharp_bgra_tex if valid)
            let copy_sub: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                u32,
                u32,
                u32,
                u32,
                *mut c_void,
                u32,
                *const SharpD3d11Box,
            ) = std::mem::transmute(vtable_fn(self.context, 46));
            let update_vram_copy = self.sharp_bgra_valid
                && !self.sharp_bgra_tex.is_null()
                && self.sharp_tex_w == w
                && self.sharp_tex_h == h
                && self.sharp_tex_fmt == fmt;
            for &(l, t, ri, b) in &self.tiny_rects_buf {
                let al = (l & !63) as u32;
                let at = (t & !63) as u32;
                let ar = (((ri + 63) & !63) as u32).min(w);
                let ab = (((b + 63) & !63) as u32).min(h);
                if ar <= al || ab <= at {
                    continue;
                }
                let bx = SharpD3d11Box {
                    left: al,
                    top: at,
                    front: 0,
                    right: ar,
                    bottom: ab,
                    back: 1,
                };
                copy_sub(self.context, self.sharp_staging_tex, 0, al, at, 0, tex, 0, &bx);
                if update_vram_copy {
                    copy_sub(self.context, self.sharp_bgra_tex, 0, al, at, 0, tex, 0, &bx);
                }
            }

            let map_fn: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                u32,
                u32,
                u32,
                *mut SharpMappedSubresource,
            ) -> i32 = std::mem::transmute(vtable_fn(self.context, 14));
            let unmap_fn: unsafe extern "system" fn(*mut c_void, *mut c_void, u32) =
                std::mem::transmute(vtable_fn(self.context, 15));

            let mut mapped = SharpMappedSubresource {
                p_data: null(),
                row_pitch: 0,
                depth_pitch: 0,
            };
            if map_fn(self.context, self.sharp_staging_tex, 0, SHARP_MAP_READ, 0, &mut mapped) != S_OK
                || mapped.p_data.is_null()
                || (mapped.row_pitch as usize) < (w as usize) * 4
            {
                return None;
            }
            let pitch = mapped.row_pitch as usize;
            let data = std::slice::from_raw_parts(mapped.p_data, pitch * (h as usize));
            let encoded = self.sharp_encoder.encode_lossless_diff(
                data,
                pitch,
                w as usize,
                h as usize,
                Some(&self.tiny_rects_buf),
                false,
                false,
            );
            unmap_fn(self.context, self.sharp_staging_tex, 0);
            self.last_sharp_patch_at = Instant::now();

            match encoded {
                Some((frame, tiles)) if frame.data.len() <= MAX_SHARP_PACKET_BYTES => {
                    Some(HwCaptureStep::SharpPatch {
                        pkt: EncodedVideoPacket {
                            width: frame.width,
                            height: frame.height,
                            keyframe: false,
                            data: frame.data,
                        },
                        tiles,
                        enc_us: t0.elapsed().as_micros() as u64,
                    })
                }
                Some(_) => None,
                None => Some(HwCaptureStep::NoPixelChange),
            }
        }
    }

    /// After the screen has stayed still for `SHARP_SETTLE_DELAY` (~450ms), capture the static
    /// desktop BGRA once (fast 8ms VRAM staging readback if slow-cadence copy is valid, otherwise
    /// a zero-motion-cost 1-shot GDI primary-screen capture) and encode ONLY changed 64x64 tiles
    /// as lossless 4:4:4 `BGR24 + LZ4`.
    pub fn poll_static_refinement(
        &mut self,
        gdi: &mut crate::win32::ScreenCapturer,
    ) -> Option<(EncodedVideoPacket, usize, u64)> {
        if crate::config::RemoteQuality::is_wan(self.quality)
            || !self.has_initial_frame
            || !self.dirty_since_sharp
            || self.sharp_synced
            || self.last_motion_at.elapsed() < SHARP_SETTLE_DELAY
        {
            return None;
        }
        unsafe {
            let t0 = Instant::now();
            let encoded = if self.sharp_bgra_valid && !self.sharp_bgra_tex.is_null() {
                if !self.ensure_sharp_staging_tex() {
                    self.dirty_since_sharp = false;
                    return None;
                }
                let copy_res: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) =
                    std::mem::transmute(vtable_fn(self.context, 47));
                copy_res(self.context, self.sharp_staging_tex, self.sharp_bgra_tex);

                let map_fn: unsafe extern "system" fn(
                    *mut c_void,
                    *mut c_void,
                    u32,
                    u32,
                    u32,
                    *mut SharpMappedSubresource,
                ) -> i32 = std::mem::transmute(vtable_fn(self.context, 14));
                let unmap_fn: unsafe extern "system" fn(*mut c_void, *mut c_void, u32) =
                    std::mem::transmute(vtable_fn(self.context, 15));

                let mut mapped = SharpMappedSubresource {
                    p_data: null(),
                    row_pitch: 0,
                    depth_pitch: 0,
                };
                let w = self.sharp_tex_w as usize;
                let h = self.sharp_tex_h as usize;
                if map_fn(self.context, self.sharp_staging_tex, 0, SHARP_MAP_READ, 0, &mut mapped)
                    != S_OK
                    || mapped.p_data.is_null()
                    || (mapped.row_pitch as usize) < w * 4
                {
                    self.dirty_since_sharp = false;
                    return None;
                }
                let pitch = mapped.row_pitch as usize;
                let data = std::slice::from_raw_parts(mapped.p_data, pitch * h);
                let res = self.sharp_encoder.encode_lossless_diff(
                    data,
                    pitch,
                    w,
                    h,
                    None,
                    self.sharp_need_full,
                    true,
                );
                unmap_fn(self.context, self.sharp_staging_tex, 0);
                res
            } else {
                // Fast motion skipped per-frame 33 MB VRAM CopyResource (0.000 ms motion cost):
                // grab one static primary-screen snapshot now while GPU/DWM are completely idle!
                let Some((bgra, gw, gh)) = gdi.capture_primary() else {
                    self.dirty_since_sharp = false;
                    return None;
                };
                if gw as u32 != self.src_w || gh as u32 != self.src_h {
                    self.dirty_since_sharp = false;
                    return None;
                }
                self.sharp_encoder.encode_lossless_diff(
                    bgra,
                    gw * 4,
                    gw,
                    gh,
                    None,
                    self.sharp_need_full,
                    true,
                )
            };

            match encoded {
                Some((frame, tiles)) if frame.data.len() <= MAX_SHARP_PACKET_BYTES => {
                    self.sharp_synced = true;
                    self.dirty_since_sharp = false;
                    self.sharp_need_full = false;
                    self.last_sharp_patch_at = Instant::now();
                    Some((
                        EncodedVideoPacket {
                            width: frame.width,
                            height: frame.height,
                            keyframe: frame.keyframe,
                            data: frame.data,
                        },
                        tiles,
                        t0.elapsed().as_micros() as u64,
                    ))
                }
                _ => {
                    self.dirty_since_sharp = false;
                    None
                }
            }
        }
    }

    /// Capture one desktop frame, release DWM duplication lock immediately after GPU blit/copy,
    /// and encode via either the 0-queue Dual-GPU RTX NVENC pipeline or 1-thread Same-GPU encoder.
    pub fn capture_and_submit(&mut self, timeout_ms: u32, force_keyframe: bool) -> HwCaptureStep {
        unsafe {
            let acquire_fn: unsafe extern "system" fn(
                *mut c_void,
                u32,
                *mut DxgiOutduplFrameInfo,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(self.duplication, 8));
            let release_frame_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                std::mem::transmute(vtable_fn(self.duplication, 14));

            let mut info: DxgiOutduplFrameInfo = zeroed();
            let mut res: *mut c_void = null_mut();
            if let Some(EncoderBackend::SameGpuOverlapped(o)) = self.backend.as_ref()
                && !o.wait_mailbox_free(std::time::Duration::from_millis(timeout_ms.max(1) as u64))
            {
                return HwCaptureStep::Timeout;
            }
            let hr = acquire_fn(self.duplication, timeout_ms, &mut info, &mut res);
            if hr == DXGI_ERROR_WAIT_TIMEOUT {
                if force_keyframe
                    && self.has_initial_frame
                    && let Some(ref mut backend) = self.backend
                {
                    let ok = match backend {
                        EncoderBackend::HybridDgpu(h) => h.reencode_last_keyframe(),
                        EncoderBackend::SameGpuSync(s) => s.reencode_last_keyframe(),
                        EncoderBackend::SameGpuOverlapped(o) => o.reencode_last_keyframe(),
                    };
                    if ok {
                        // Viewer requested a fresh IDR (e.g. reopened / recreated SwapChain):
                        // re-arm a full lossless keyframe refinement once the screen settles.
                        self.sharp_need_full = true;
                        self.sharp_synced = false;
                        self.dirty_since_sharp = true;
                        self.last_motion_at = Instant::now();
                        return HwCaptureStep::Submitted;
                    }
                }
                return HwCaptureStep::Timeout;
            }
            if hr == DXGI_ERROR_ACCESS_LOST || hr == E_ACCESSDENIED || hr != S_OK || res.is_null() {
                return HwCaptureStep::AccessLost;
            }

            if info.last_present_time == 0 && self.has_initial_frame && !force_keyframe {
                com_release(res);
                let _ = release_frame_fn(self.duplication);
                return HwCaptureStep::NoPixelChange;
            }

            let Some(tex) = com_qi(res, &IID_ID3D11_TEXTURE2D) else {
                com_release(res);
                let _ = release_frame_fn(self.duplication);
                return HwCaptureStep::AccessLost;
            };
            com_release(res);

            let get_desc: unsafe extern "system" fn(*mut c_void, *mut D3d11Texture2dDesc) =
                std::mem::transmute(vtable_fn(tex, 10));
            let mut desc: D3d11Texture2dDesc = zeroed();
            get_desc(tex, &mut desc);

            if desc.width < 64 || desc.height < 64 {
                com_release(tex);
                let _ = release_frame_fn(self.duplication);
                return HwCaptureStep::AccessLost;
            }

            let (target_w, target_h) =
                crate::config::RemoteQuality::target_size(desc.width, desc.height, self.quality);
            let mut need_kf = force_keyframe || !self.has_initial_frame;
            if self.backend.is_none()
                || self.src_w != desc.width
                || self.src_h != desc.height
                || self.enc_w != target_w
                || self.enc_h != target_h
            {
                self.backend = None;
                if let Some((b, name, dgpu_diag)) = Self::create_backend(
                    self.device,
                    self.context,
                    self.dgpu_adapter_idx,
                    desc.width,
                    desc.height,
                    target_w,
                    target_h,
                    self.fps,
                    self.quality,
                    Arc::clone(&self.on_packet),
                ) {
                    self.backend = Some(b);
                    self.encoder_name = name;
                    self.dgpu_diag = dgpu_diag;
                }
                self.src_w = desc.width;
                self.src_h = desc.height;
                self.enc_w = target_w;
                self.enc_h = target_h;
                self.release_sharp_textures();
                need_kf = true;
            }

            // Fast path when screen is already sharp 4:4:4: tiny static updates (blinking caret,
            // typing, taskbar clock) ship as 1-4 KB lossless tiles without dropping to blurry H.264!
            if !need_kf
                && !crate::config::RemoteQuality::is_wan(self.quality)
                && let Some(step) = self.try_encode_tiny_sharp_patch(
                    tex,
                    &info,
                    desc.width,
                    desc.height,
                    desc.format,
                )
            {
                com_release(tex);
                let _ = release_frame_fn(self.duplication);
                return step;
            }

            if need_kf {
                self.sharp_need_full = true;
            }
            let since_prev_motion = self.last_motion_at.elapsed();
            self.sharp_synced = false;
            self.dirty_since_sharp = true;
            self.last_motion_at = Instant::now();
            // Skip per-frame 33 MB 4K VRAM CopyResource during active >12.5fps motion (saves 2.0 GB/s
            // LPDDR5 bandwidth & 2.45 ms/frame on Intel Iris Xe!). Slow updates still snapshot directly
            // in VRAM; fast motion bursts refine via a single 1-shot static grab once settled!
            if !crate::config::RemoteQuality::is_wan(self.quality)
                && (need_kf || since_prev_motion >= SHARP_MOTION_SKIP_COPY)
                && self.ensure_sharp_bgra_tex(desc.width, desc.height, desc.format)
            {
                let copy_res: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) =
                    std::mem::transmute(vtable_fn(self.context, 47));
                copy_res(self.context, self.sharp_bgra_tex, tex);
                self.sharp_bgra_valid = true;
            } else {
                self.sharp_bgra_valid = false;
            }

            self.last_dwm_skipped = info.accumulated_frames.saturating_sub(1);
            let captured_at = Instant::now();
            // For Dual-GPU ComputeShader: complete Stage 1 GPU readback (cs + Map(READ) + direct copy
            // into NVIDIA's pre-mapped staging buffer) BEFORE releasing DXGI desktop frame so DWM can
            // NEVER overwrite the live desktop texture while Intel's async 3D CS is halfway reading it!
            match self.backend.as_mut() {
                Some(EncoderBackend::HybridDgpu(h)) => {
                    let st = if let Some(tok) = h.blit_and_stage(tex) {
                        h.read_before_release_then_submit(tok, need_kf, captured_at, || {
                            com_release(tex);
                            let _ = release_frame_fn(self.duplication);
                        })
                    } else {
                        com_release(tex);
                        let _ = release_frame_fn(self.duplication);
                        HwCaptureStep::NoOutput
                    };
                    self.has_initial_frame = true;
                    st
                }
                Some(EncoderBackend::SameGpuSync(s)) => {
                    let tok = s.blit_frame(tex);
                    self.has_initial_frame = true;
                    com_release(tex);
                    let _ = release_frame_fn(self.duplication);
                    match tok {
                        Some(t) => s.encode_and_emit(t, need_kf, captured_at),
                        None => HwCaptureStep::NoOutput,
                    }
                }
                Some(EncoderBackend::SameGpuOverlapped(o)) => {
                    let slot = o.blit_frame(tex);
                    self.has_initial_frame = true;
                    com_release(tex);
                    let _ = release_frame_fn(self.duplication);
                    match slot {
                        Some(s) => o.post_frame(s, need_kf, captured_at),
                        None => HwCaptureStep::NoOutput,
                    }
                }
                None => {
                    self.has_initial_frame = true;
                    com_release(tex);
                    let _ = release_frame_fn(self.duplication);
                    HwCaptureStep::NoOutput
                }
            }
        }
    }
}

impl Drop for HwH264Streamer {
    fn drop(&mut self) {
        self.backend = None;
        unsafe {
            self.release_sharp_textures();
            com_release(self.duplication);
            com_release(self.context);
            com_release(self.device);
        }
    }
}

#[cfg(test)]
mod bench_tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn bench_qsv_4k_modes() {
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
                if d.vendor_id != 0x8086 {
                    com_release(adapter);
                    continue;
                }

                let mut dev: *mut c_void = null_mut();
                let mut ctx: *mut c_void = null_mut();
                let mut fl: u32 = 0;
                if mf::D3D11CreateDevice(
                    adapter,
                    D3D_DRIVER_TYPE_UNKNOWN,
                    0,
                    D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    null(),
                    0,
                    D3D11_SDK_VERSION,
                    &mut dev,
                    &mut fl,
                    &mut ctx,
                ) != S_OK
                {
                    com_release(adapter);
                    continue;
                }
                com_release(adapter);
                let _timer = crate::win32::HighResTimerGuard::acquire();

                for &(w, h, qvs, pipelined) in &[
                    (1920u32, 1080u32, 0u32, true),
                    (2560u32, 1440u32, 0u32, true),
                    (3840u32, 2160u32, 0u32, true),
                ] {
                    let Some(mut enc) = HwH264EncoderCore::new(dev, ctx, w, h, 120) else {
                        eprintln!("[BENCH] '{}' {}x{} init failed", name, w, h);
                        continue;
                    };
                    if qvs == 0 {
                        let _ = mf::codec_api_set_u32(enc.mft.mft, &CODECAPI_AVENC_COMMON_QUALITY_VS_SPEED, 0);
                    }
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
                        format: mf::DXGI_FORMAT_B8G8R8A8_UNORM,
                        sample_count: 1,
                        sample_quality: 0,
                        usage: D3D11_USAGE_DEFAULT,
                        bind_flags: D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET,
                        cpu_access_flags: 0,
                        misc_flags: 0,
                    };
                    let mut bgra: *mut c_void = null_mut();
                    // Fill with realistic high-contrast UI/text-like texture so H.264 encoder does real work!
                    let mut init_pixels = vec![0u8; (w * h * 4) as usize];
                    for y in 0..h {
                        for x in 0..w {
                            let idx = ((y * w + x) * 4) as usize;
                            let cell = ((x / 16) ^ (y / 16)) & 1;
                            let stripe = ((x + y * 3) & 31) as u8 * 8;
                            init_pixels[idx] = if cell != 0 { stripe } else { 220u8.wrapping_sub(stripe) };
                            init_pixels[idx + 1] = ((x * 5 + y) & 255) as u8;
                            init_pixels[idx + 2] = ((y * 7) & 255) as u8;
                            init_pixels[idx + 3] = 255;
                        }
                    }
                    #[repr(C)]
                    struct SubresData {
                        p_sys_mem: *const c_void,
                        sys_mem_pitch: u32,
                        sys_mem_slice_pitch: u32,
                    }
                    let srd = SubresData {
                        p_sys_mem: init_pixels.as_ptr().cast::<c_void>(),
                        sys_mem_pitch: w * 4,
                        sys_mem_slice_pitch: w * h * 4,
                    };
                    assert_eq!(create_tex(dev, &tdesc, (&srd as *const SubresData).cast::<c_void>(), &mut bgra), S_OK);
                    // Second shifted texture to simulate real 60fps window scrolling / motion!
                    for p in init_pixels.chunks_exact_mut(4) {
                        p[0] = p[0].wrapping_add(37);
                        p[1] = p[1].wrapping_add(19);
                    }
                    let srd2 = SubresData {
                        p_sys_mem: init_pixels.as_ptr().cast::<c_void>(),
                        sys_mem_pitch: w * 4,
                        sys_mem_slice_pitch: w * h * 4,
                    };
                    let mut bgra2: *mut c_void = null_mut();
                    assert_eq!(create_tex(dev, &tdesc, (&srd2 as *const SubresData).cast::<c_void>(), &mut bgra2), S_OK);
                    drop(init_pixels);

                    // Warm up 5 frames
                    for i in 0..5 {
                        let _ = enc.encode_bgra_texture(if i % 2 == 0 { bgra } else { bgra2 }, i == 0);
                    }

                    // Measure 60 continuous moving frames
                    let n_frames = 60usize;
                    let mut produced = 0usize;
                    let mut total_bytes = 0usize;
                    let t0 = Instant::now();
                    for fi in 0..n_frames {
                        let cur_tex = if fi % 2 == 0 { bgra } else { bgra2 };
                        let pkt = if pipelined {
                            let slot = enc.blit_bgra_to_ring(cur_tex).unwrap();
                            enc.submit_nv12_slot(slot, false, false)
                        } else {
                            enc.encode_bgra_texture(cur_tex, false)
                        };
                        if let Some(p) = pkt {
                            produced += 1;
                            total_bytes += p.data.len();
                        }
                    }
                    // Drain tail
                    for _ in 0..5 {
                        if let Some(p) = enc.poll_pending_output(4) {
                            produced += 1;
                            total_bytes += p.data.len();
                        }
                    }
                    let secs = t0.elapsed().as_secs_f64();
                    let fps = produced as f64 / secs.max(0.0001);
                    eprintln!(
                        "[BENCH-REAL] '{}' {}x{} qvs={} pipe={} -> {produced}/{n_frames} frames in {:.1}ms = {:.1} FPS ({:.2}ms/f, avg {:.1} KB)",
                        name,
                        w,
                        h,
                        qvs,
                        pipelined,
                        secs * 1000.0,
                        fps,
                        (secs * 1000.0) / produced.max(1) as f64,
                        total_bytes as f64 / (produced.max(1) as f64 * 1024.0)
                    );
                    com_release(bgra2);
                    com_release(bgra);
                }

                com_release(ctx);
                com_release(dev);
            }
            com_release(factory);
        }
    }

    /// Live field diagnostic (run on the target laptop's interactive desktop):
    /// streams the real DXGI desktop through the production `HwH264Streamer` at the quality in
    /// `RK_DUMP_QUALITY` (`2k` / `1k` / `original`) for `RK_DUMP_SECS` and writes the exact
    /// Annex-B H.264 the Viewer would receive to `RK_DUMP_PATH` for offline frame inspection.
    #[test]
    #[ignore]
    fn diag_live_capture_dump() {
        use std::io::Write;
        use std::sync::Mutex;
        let q = crate::config::RemoteQuality::parse(
            &std::env::var("RK_DUMP_QUALITY").unwrap_or_else(|_| "2k".into()),
        );
        let secs: u64 = std::env::var("RK_DUMP_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(15);
        let path = std::env::var("RK_DUMP_PATH").unwrap_or_else(|_| "rk_dump.h264".into());
        let file = Arc::new(Mutex::new(std::fs::File::create(&path).expect("create dump")));
        let stats = Arc::new(Mutex::new((0u64, 0u64, 0u64))); // frames, bytes, enc_us
        let t_base = Instant::now();
        let times = Arc::new(Mutex::new(Vec::<(f64, u32, u64)>::new())); // (emit_ms, bytes, enc_us)
        let (f_cb, s_cb, t_cb) = (Arc::clone(&file), Arc::clone(&stats), Arc::clone(&times));
        let cb: PacketCallback = Arc::new(move |pkt, us| {
            let _ = f_cb.lock().unwrap().write_all(&pkt.data);
            t_cb.lock().unwrap().push((t_base.elapsed().as_secs_f64() * 1000.0, pkt.data.len() as u32, us));
            let mut s = s_cb.lock().unwrap();
            s.0 += 1;
            s.1 += pkt.data.len() as u64;
            s.2 += us;
        });
        let mut h = HwH264Streamer::new(120, q.to_wire(), cb).expect("HwH264Streamer must init");
        let enc_name = h.encoder_name.clone();
        let t0 = Instant::now();
        let mut first = true;
        let mut dwm_skip = 0u64;
        let mut steps = [0u32; 5];
        while t0.elapsed() < Duration::from_secs(secs) {
            let st = h.capture_and_submit(8, first);
            first = false;
            dwm_skip += h.last_dwm_skipped as u64;
            let k = match st {
                HwCaptureStep::Submitted | HwCaptureStep::SharpPatch { .. } => 0,
                HwCaptureStep::Timeout => 1,
                HwCaptureStep::NoPixelChange => 2,
                HwCaptureStep::NoOutput => 3,
                HwCaptureStep::AccessLost => 4,
            };
            steps[k] += 1;
            if k == 4 {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        drop(h);
        let s = stats.lock().unwrap();
        let mut per_sec = [0u32; 16];
        let tv = times.lock().unwrap();
        for &(t_ms, _, _) in tv.iter() {
            let bucket = (t_ms / 1000.0) as usize;
            if bucket < per_sec.len() {
                per_sec[bucket] += 1;
            }
        }
        let sec_slice = &per_sec[..(secs as usize).min(per_sec.len())];
        let line = format!(
            "[LIVE-DUMP] enc='{}' quality={} frames={} avg_kb={:.1} avg_enc_ms={:.2} fps={:.1} per_sec={sec_slice:?} dwm_skip={dwm_skip} steps(sub/to/nochg/noout/lost)={steps:?} -> {path}",
            enc_name,
            q.as_str(),
            s.0,
            s.1 as f64 / s.0.max(1) as f64 / 1024.0,
            s.2 as f64 / s.0.max(1) as f64 / 1000.0,
            s.0 as f64 / secs as f64,
        );
        eprintln!("{line}");
        let _ = std::fs::write(format!("{path}.txt"), line);
        let csv: String = tv
            .iter()
            .map(|(t, b, us)| format!("{t:.3},{b},{us}\n"))
            .collect();
        let _ = std::fs::write(format!("{path}.csv"), csv);
    }

    #[test]
    fn test_dual_gpu_and_sync_pipeline_zero_drift() {
        use std::sync::Mutex;
        assert!(mf::ensure_mf_started());
        let _timer = crate::win32::HighResTimerGuard::acquire();
        unsafe {
            // 1) Verify SameGpuSyncEncoder on default hardware GPU (strict 12/12 zero-drift across burst + idle!)
            let mut dev: *mut c_void = null_mut();
            let mut ctx: *mut c_void = null_mut();
            let mut fl: u32 = 0;
            assert_eq!(
                mf::D3D11CreateDevice(
                    null_mut(),
                    mf::D3D_DRIVER_TYPE_HARDWARE,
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
            let create_t: unsafe extern "system" fn(
                *mut c_void,
                *const D3d11Texture2dDesc,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(dev, 5));
            let td = D3d11Texture2dDesc {
                width: 1920,
                height: 1080,
                mip_levels: 1,
                array_size: 1,
                format: mf::DXGI_FORMAT_B8G8R8A8_UNORM,
                sample_count: 1,
                sample_quality: 0,
                usage: D3D11_USAGE_DEFAULT,
                bind_flags: D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET,
                cpu_access_flags: 0,
                misc_flags: 0,
            };
            let mut bgra: *mut c_void = null_mut();
            assert_eq!(create_t(dev, &td, null(), &mut bgra), S_OK);

            let lats = Arc::new(Mutex::new(Vec::<f64>::new()));
            let lats_cb = Arc::clone(&lats);
            let cb: PacketCallback = Arc::new(move |_pkt, us| {
                lats_cb.lock().unwrap().push(us as f64 / 1000.0);
            });
            let core = HwH264EncoderCore::new_scaled(dev, ctx, 1920, 1080, 1920, 1080, 120)
                .expect("SameGpuSync core must init");
            let (mut sync_enc, name) = SameGpuSyncEncoder::new(core, cb);
            for fi in 0..12u32 {
                if fi >= 8 {
                    std::thread::sleep(Duration::from_millis(120));
                }
                let cap = Instant::now();
                let slot = sync_enc.blit_frame(bgra).expect("blit must succeed");
                let step = sync_enc.encode_and_emit(slot, fi == 0, cap);
                assert!(matches!(step, HwCaptureStep::Submitted));
            }
            assert!(sync_enc.reencode_last_keyframe());
            let v = lats.lock().unwrap();
            eprintln!("[SYNC-TEST] '{name}' emitted={} lats_ms={v:?}", v.len());
            assert_eq!(v.len(), 13);
            assert!(v.iter().all(|&m| m > 0.0 && m < 120.0));
            drop(v);
            drop(sync_enc);

            // 1b) Same-GPU overlapped encoder: capture thread never waits for the encoder.
            let ovl_lats = Arc::new(Mutex::new(Vec::<(f64, bool)>::new()));
            let ovl_cb_lats = Arc::clone(&ovl_lats);
            let ovl_cb: PacketCallback = Arc::new(move |pkt, us| {
                ovl_cb_lats.lock().unwrap().push((us as f64 / 1000.0, pkt.keyframe));
            });
            let core = HwH264EncoderCore::new_scaled(dev, ctx, 1920, 1080, 1920, 1080, 60)
                .expect("overlapped core must init");
            let (mut ovl, ovl_name) = match SameGpuOverlappedEncoder::new(core, ovl_cb) {
                Ok(v) => v,
                Err(_) => panic!("overlapped worker must spawn"),
            };
            let wait_emitted = |n: usize| {
                let t = Instant::now();
                while ovl_lats.lock().unwrap().len() < n && t.elapsed() < Duration::from_millis(500) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                ovl_lats.lock().unwrap().len()
            };
            let mut post_max_us = 0u128;
            for fi in 0..8usize {
                let cap = Instant::now();
                let slot = ovl.blit_frame(bgra).expect("overlapped blit must succeed");
                let st = ovl.post_frame(slot, fi == 0, cap);
                post_max_us = post_max_us.max(cap.elapsed().as_micros());
                assert!(matches!(st, HwCaptureStep::Submitted));
                assert_eq!(wait_emitted(fi + 1), fi + 1, "frame {fi} must be emitted");
            }
            // Burst faster than the encoder: mailbox keeps only the newest frame, never deadlocks.
            let before = ovl_lats.lock().unwrap().len();
            for _ in 0..6 {
                let slot = ovl.blit_frame(bgra).expect("burst blit must find a free ring slot");
                let _ = ovl.post_frame(slot, false, Instant::now());
            }
            std::thread::sleep(Duration::from_millis(150));
            let after_burst = ovl_lats.lock().unwrap().len();
            assert!(after_burst > before && after_burst <= before + 6);
            assert!(ovl.reencode_last_keyframe());
            assert_eq!(wait_emitted(after_burst + 1), after_burst + 1);
            {
                let v = ovl_lats.lock().unwrap();
                assert!(v[0].1, "first overlapped packet must be IDR");
                assert!(v.last().unwrap().1, "re-encoded packet must be IDR");
                eprintln!(
                    "[OVERLAP-TEST] '{ovl_name}' emitted={} post_max={post_max_us}us lats_ms={:?}",
                    v.len(),
                    v.iter().map(|x| (x.0 * 10.0).round() / 10.0).collect::<Vec<_>>()
                );
                assert!(post_max_us < 20_000, "capture-side post must not wait for the encoder");
            }
            drop(ovl);
            com_release(bgra);
            com_release(ctx);
            com_release(dev);

            // 2) If hybrid Optimus (Intel iGPU + discrete NVIDIA/AMD GPU), verify HybridDgpuPipeline end-to-end!
            let mut factory: *mut c_void = null_mut();
            if mf::CreateDXGIFactory1(&IID_IDXGI_FACTORY1, &mut factory) == S_OK
                && !factory.is_null()
            {
                let enum_adapters1: unsafe extern "system" fn(
                    *mut c_void,
                    u32,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(vtable_fn(factory, 12));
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
                    if d.vendor_id == 0x8086 {
                        let mut id: *mut c_void = null_mut();
                        let mut ic: *mut c_void = null_mut();
                        let mut fl2: u32 = 0;
                        if mf::D3D11CreateDevice(
                            adapter,
                            D3D_DRIVER_TYPE_UNKNOWN,
                            0,
                            D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                            null(),
                            0,
                            D3D11_SDK_VERSION,
                            &mut id,
                            &mut fl2,
                            &mut ic,
                        ) == S_OK
                            && !id.is_null()
                            && let Some((dgpu_idx, dgpu_name)) =
                                find_discrete_gpu_adapter_index(Some("intel"))
                        {
                            let create_i: unsafe extern "system" fn(
                                *mut c_void,
                                *const D3d11Texture2dDesc,
                                *const c_void,
                                *mut *mut c_void,
                            ) -> i32 = std::mem::transmute(vtable_fn(id, 5));
                            let td4k = D3d11Texture2dDesc {
                                width: 3840,
                                height: 2160,
                                mip_levels: 1,
                                array_size: 1,
                                format: mf::DXGI_FORMAT_B8G8R8A8_UNORM,
                                sample_count: 1,
                                sample_quality: 0,
                                usage: D3D11_USAGE_DEFAULT,
                                bind_flags: D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET,
                                cpu_access_flags: 0,
                                misc_flags: 0,
                            };
                            let mut init4k = vec![0u8; 3840 * 2160 * 4];
                            for y in 0..2160u32 {
                                for x in 0..3840u32 {
                                    let idx = ((y * 3840 + x) * 4) as usize;
                                    let cell = ((x / 16) ^ (y / 16)) & 1;
                                    let stripe = ((x + y * 3) & 31) as u8 * 8;
                                    init4k[idx] = if cell != 0 { stripe } else { 220u8.wrapping_sub(stripe) };
                                    init4k[idx + 1] = ((x * 5 + y) & 255) as u8;
                                    init4k[idx + 2] = ((y * 7) & 255) as u8;
                                    init4k[idx + 3] = 255;
                                }
                            }
                            #[repr(C)]
                            struct SubresData {
                                p_sys_mem: *const c_void,
                                sys_mem_pitch: u32,
                                sys_mem_slice_pitch: u32,
                            }
                            let srd_a = SubresData {
                                p_sys_mem: init4k.as_ptr().cast(),
                                sys_mem_pitch: 3840 * 4,
                                sys_mem_slice_pitch: 3840 * 2160 * 4,
                            };
                            let mut bgra4k_a: *mut c_void = null_mut();
                            assert_eq!(create_i(id, &td4k, (&srd_a as *const SubresData).cast(), &mut bgra4k_a), S_OK);
                            for p in init4k.chunks_exact_mut(4) {
                                p[0] = p[0].wrapping_add(41);
                                p[1] = p[1].wrapping_add(23);
                            }
                            let srd_b = SubresData {
                                p_sys_mem: init4k.as_ptr().cast(),
                                sys_mem_pitch: 3840 * 4,
                                sys_mem_slice_pitch: 3840 * 2160 * 4,
                            };
                            let mut bgra4k_b: *mut c_void = null_mut();
                            assert_eq!(create_i(id, &td4k, (&srd_b as *const SubresData).cast(), &mut bgra4k_b), S_OK);
                            drop(init4k);

                            for &(ew, eh) in &[(1920u32, 1080u32), (2560u32, 1440u32)] {
                                let hlats = Arc::new(Mutex::new(Vec::<f64>::new()));
                                let hbytes = Arc::new(AtomicU64::new(0));
                                let hlats_cb = Arc::clone(&hlats);
                                let hbytes_cb = Arc::clone(&hbytes);
                                let hcb: PacketCallback = Arc::new(move |pkt, us| {
                                    hbytes_cb.fetch_add(pkt.data.len() as u64, Ordering::Relaxed);
                                    hlats_cb.lock().unwrap().push(us as f64 / 1000.0);
                                });
                                let br = crate::config::RemoteQuality::bitrate_bps(ew, 0);
                                let (mut hyb, hname) = HybridDgpuPipeline::new(
                                    id, ic, dgpu_idx, 3840, 2160, ew, eh, 120, br, hcb,
                                )
                                .expect("HybridDgpuPipeline must init on Optimus laptop");
                                let t0 = Instant::now();
                                for fi in 0..80u32 {
                                    let tex = if fi % 2 == 0 { bgra4k_a } else { bgra4k_b };
                                    let cap = Instant::now();
                                    let tok = hyb.blit_and_stage(tex).expect("stage");
                                    let st = hyb.read_and_submit(tok, fi == 0, cap);
                                    assert!(matches!(st, HwCaptureStep::Submitted));
                                }
                                let burst_ms = t0.elapsed().as_secs_f64() * 1000.0;
                                let (st_n, cs_u, map_u, txw_u, up_u, nv_u) = hyb.take_stage_stats();
                                for fi in 0..5u32 {
                                    std::thread::sleep(Duration::from_millis(120));
                                    let tex = if fi % 2 == 0 { bgra4k_a } else { bgra4k_b };
                                    let cap = Instant::now();
                                    let tok = hyb.blit_and_stage(tex).expect("stage");
                                    let st = hyb.read_and_submit(tok, false, cap);
                                    assert!(matches!(st, HwCaptureStep::Submitted));
                                }
                                assert!(hyb.reencode_last_keyframe());
                                drop(hyb);
                                let hv = hlats.lock().unwrap();
                                let mut burst_sorted: Vec<f64> = hv.iter().take(80).copied().collect();
                                burst_sorted.sort_by(|a, b| a.total_cmp(b));
                                let burst_p50 = burst_sorted[burst_sorted.len() / 2];
                                let burst_p95 = burst_sorted[(burst_sorted.len() * 95) / 100];
                                let f0_ms = hv[0];
                                let mut idle_sorted: Vec<f64> = hv.iter().skip(80).take(5).copied().collect();
                                idle_sorted.sort_by(|a, b| a.total_cmp(b));
                                let idle_p50 = idle_sorted[idle_sorted.len() / 2];
                                let d = st_n.max(1) as f64 * 1000.0;
                                let avg_kb = hbytes.load(Ordering::Relaxed) as f64 / (hv.len().max(1) as f64 * 1024.0);
                                eprintln!(
                                    "[HYBRID-DGPU-REAL] '{dgpu_name}' -> '{hname}' 4K->{ew}x{eh}: emitted={}/86 burst={:.1}fps ({burst_ms:.1}ms) f0={f0_ms:.2}ms p50={burst_p50:.2}ms p95={burst_p95:.2}ms idle_p50={idle_p50:.2}ms avg_kb={avg_kb:.1} | stages(ms): cs={:.2} map={:.2} txw={:.2} up={:.2} nv={:.2}",
                                    hv.len(),
                                    80_000.0 / burst_ms.max(0.1),
                                    cs_u as f64 / d,
                                    map_u as f64 / d,
                                    txw_u as f64 / d,
                                    up_u as f64 / d,
                                    nv_u as f64 / d,
                                );
                                assert_eq!(hv.len(), 86, "expected strict 86/86 packets on HybridDgpu");
                                assert!(burst_p50 > 0.0 && burst_p50 < 25.0, "burst_p50 too high: {burst_p50:.2}ms");
                                assert!(idle_p50 > 0.0 && idle_p50 < 30.0, "idle_p50 too high: {idle_p50:.2}ms");
                            }
                            com_release(bgra4k_b);
                            com_release(bgra4k_a);
                            com_release(ic);
                            com_release(id);
                        } else {
                            com_release(ic);
                            com_release(id);
                        }
                    }
                    com_release(adapter);
                }
                com_release(factory);
            }
        }
    }
}
