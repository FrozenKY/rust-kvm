//! Shared zero-dependency Windows Media Foundation + D3D11 Video COM primitives.
//!
//! All GUIDs, vtable indices, and x64 struct layouts are verified directly against
//! Windows SDK 10.0.26100.0 (`mfapi.h`, `mftransform.h`, `mfobjects.h`, `codecapi.h`,
//! `d3d11.h`, `d3d10.h`, `dxgi.h`).

#![cfg(windows)]
#![allow(dead_code)]

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::Once;

use crate::win32::RECT;

pub const S_OK: i32 = 0;
pub const S_FALSE: i32 = 1;
pub const MF_E_TRANSFORM_NEED_MORE_INPUT: i32 = 0xC00D_6D72u32 as i32;
pub const MF_E_TRANSFORM_STREAM_CHANGE: i32 = 0xC00D_6D61u32 as i32;
pub const MF_E_NO_EVENTS_AVAILABLE: i32 = 0xC00D_3E80u32 as i32;

pub const MF_VERSION: u32 = 0x0002_0070;
pub const MFSTARTUP_LITE: u32 = 0x0000_0001;

pub const MFT_ENUM_FLAG_SYNCMFT: u32 = 0x0000_0001;
pub const MFT_ENUM_FLAG_ASYNCMFT: u32 = 0x0000_0002;
pub const MFT_ENUM_FLAG_HARDWARE: u32 = 0x0000_0004;
pub const MFT_ENUM_FLAG_SORTANDFILTER: u32 = 0x0000_0040;

pub const MFT_MESSAGE_COMMAND_FLUSH: u32 = 0x0000_0000;
pub const MFT_MESSAGE_COMMAND_DRAIN: u32 = 0x0000_0001;
pub const MFT_MESSAGE_SET_D3D_MANAGER: u32 = 0x0000_0002;
pub const MFT_MESSAGE_NOTIFY_BEGIN_STREAMING: u32 = 0x1000_0000;
pub const MFT_MESSAGE_NOTIFY_END_STREAMING: u32 = 0x1000_0001;
pub const MFT_MESSAGE_NOTIFY_START_OF_STREAM: u32 = 0x1000_0003;

pub const MFT_OUTPUT_STREAM_PROVIDES_SAMPLES: u32 = 0x0000_0100;
pub const MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES: u32 = 0x0000_0200;

pub const ME_TRANSFORM_NEED_INPUT: u32 = 601;
pub const ME_TRANSFORM_HAVE_OUTPUT: u32 = 602;
pub const ME_TRANSFORM_DRAIN_COMPLETE: u32 = 603;
pub const MF_EVENT_FLAG_NO_WAIT: u32 = 0x0000_0001;

pub const DXGI_FORMAT_B8G8R8A8_UNORM: u32 = 87;
pub const DXGI_FORMAT_NV12: u32 = 103;

pub const D3D11_CREATE_DEVICE_BGRA_SUPPORT: u32 = 0x0000_0020;
pub const D3D11_CREATE_DEVICE_VIDEO_SUPPORT: u32 = 0x0000_0800;
pub const D3D11_SDK_VERSION: u32 = 7;
pub const D3D_DRIVER_TYPE_UNKNOWN: i32 = 0;
pub const D3D_DRIVER_TYPE_HARDWARE: i32 = 1;
pub const D3D11_USAGE_DEFAULT: u32 = 0;
pub const D3D11_BIND_SHADER_RESOURCE: u32 = 0x0000_0008;
pub const D3D11_BIND_RENDER_TARGET: u32 = 0x0000_0020;
pub const D3D11_VPIV_DIMENSION_TEXTURE2D: u32 = 1;
pub const D3D11_VPOV_DIMENSION_TEXTURE2D: u32 = 1;
pub const D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE: u32 = 0;
pub const D3D11_VIDEO_USAGE_OPTIMAL_SPEED: u32 = 1;

pub const DXGI_USAGE_RENDER_TARGET_OUTPUT: u32 = 0x0000_0020;
pub const DXGI_SWAP_EFFECT_FLIP_DISCARD: u32 = 4;
pub const DXGI_SWAP_EFFECT_DISCARD: u32 = 0;
pub const DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT: u32 = 0x0000_0040;
pub const DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING: u32 = 0x0000_0800;
pub const DXGI_PRESENT_ALLOW_TEARING: u32 = 0x0000_0200;
pub const DXGI_FEATURE_PRESENT_ALLOW_TEARING: u32 = 0;

pub const E_AVENC_H264_PROFILE_MAIN: u32 = 77;
pub const E_AVENC_H264_PROFILE_HIGH: u32 = 100;
pub const E_AVENC_RC_CBR: u32 = 0;
pub const E_AVENC_RC_QUALITY: u32 = 3;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

pub const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid {
    Guid {
        data1: d1,
        data2: d2,
        data3: d3,
        data4: d4,
    }
}

pub const fn fcc_guid(fourcc: [u8; 4]) -> Guid {
    guid(
        u32::from_le_bytes(fourcc),
        0x0000,
        0x0010,
        [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
    )
}

// Media Types & Formats
pub const MF_MT_MAJOR_TYPE: Guid = guid(0x48eb_a18e, 0xf8c9, 0x4687, [0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f]);
pub const MF_MT_SUBTYPE: Guid = guid(0xf7e3_4c9a, 0x42e8, 0x4714, [0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5]);
pub const MF_MT_AVG_BITRATE: Guid = guid(0x2033_2624, 0xfb0d, 0x4d9e, [0xbd, 0x0d, 0xcb, 0xf6, 0x78, 0x6c, 0x10, 0x2e]);
pub const MF_MT_INTERLACE_MODE: Guid = guid(0xe272_4bb8, 0xe676, 0x4806, [0xb4, 0xb2, 0xa8, 0xd6, 0xef, 0xb4, 0x4c, 0xcd]);
pub const MF_MT_FRAME_SIZE: Guid = guid(0x1652_c33d, 0xd6b2, 0x4012, [0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d]);
pub const MF_MT_FRAME_RATE: Guid = guid(0xc459_a2e8, 0x3d2c, 0x4e44, [0xb1, 0x32, 0xfe, 0xe5, 0x15, 0x6c, 0x7b, 0xb0]);
pub const MF_MT_PIXEL_ASPECT_RATIO: Guid = guid(0xc637_6a1e, 0x8d0a, 0x4027, [0xbe, 0x45, 0x6d, 0x9a, 0x0a, 0xd3, 0x9b, 0xb6]);
pub const MF_MT_MPEG2_PROFILE: Guid = guid(0xad76_a80b, 0x2d5c, 0x4e0b, [0xb3, 0x75, 0x64, 0xe5, 0x20, 0x13, 0x70, 0x36]);
pub const MF_MT_ALL_SAMPLES_INDEPENDENT: Guid = guid(0xc917_3739, 0x5e56, 0x461c, [0xb7, 0x13, 0x46, 0xfb, 0x99, 0x5c, 0xb9, 0x5f]);
pub const MF_SAMPLE_EXTENSION_CLEAN_POINT: Guid = guid(0x9cdf_01d8, 0xa0f0, 0x43ba, [0xb0, 0x77, 0xea, 0xa0, 0x6c, 0xbd, 0x72, 0x8a]);

pub const MF_MEDIA_TYPE_VIDEO: Guid = fcc_guid(*b"vids");
pub const MF_VIDEO_FORMAT_H264: Guid = fcc_guid(*b"H264");
pub const MF_VIDEO_FORMAT_HEVC: Guid = fcc_guid(*b"HEVC");
pub const MF_VIDEO_FORMAT_NV12: Guid = fcc_guid(*b"NV12");

// MFT Categories & Attributes
pub const MFT_CATEGORY_VIDEO_ENCODER: Guid = guid(0xf79e_ac7d, 0xe545, 0x4387, [0xbd, 0xee, 0xd6, 0x47, 0xd7, 0xbd, 0xe4, 0x2a]);
pub const MF_TRANSFORM_ASYNC: Guid = guid(0xf81a_699a, 0x649a, 0x497d, [0x8c, 0x73, 0x29, 0xf8, 0xfe, 0xd6, 0xad, 0x7a]);
pub const MF_TRANSFORM_ASYNC_UNLOCK: Guid = guid(0xe566_6d6b, 0x3422, 0x4eb6, [0xa4, 0x21, 0xda, 0x7d, 0xb1, 0xf8, 0xe2, 0x07]);
pub const MFT_FRIENDLY_NAME_ATTRIBUTE: Guid = guid(0x314f_fbae, 0x5b41, 0x4c95, [0x9c, 0x19, 0x4e, 0x7d, 0x58, 0x6f, 0xac, 0xe3]);
pub const MF_SA_D3D11_AWARE: Guid = guid(0x206b_4fc8, 0xfcf9, 0x4c51, [0xaf, 0xe3, 0x97, 0x64, 0x36, 0x9e, 0x33, 0xa0]);
pub const MFT_ENUM_ADAPTER_LUID: Guid = guid(0x1d39_518c, 0xe220, 0x4da8, [0xa0, 0x7f, 0xba, 0x17, 0x25, 0x52, 0xd6, 0xb1]);

// CodecAPI Properties
pub const CODECAPI_AV_LOW_LATENCY_MODE: Guid = guid(0x9c27_891a, 0xed7a, 0x40e1, [0x88, 0xe8, 0xb2, 0x27, 0x27, 0xa0, 0x24, 0xee]);
pub const CODECAPI_AVENC_COMMON_RATE_CONTROL_MODE: Guid = guid(0x1c06_08e9, 0x370c, 0x4710, [0x8a, 0x58, 0xcb, 0x61, 0x81, 0xc4, 0x24, 0x23]);
pub const CODECAPI_AVENC_COMMON_LOW_LATENCY: Guid = guid(0x9d3e_cd55, 0x89e8, 0x490a, [0x97, 0x0a, 0x0c, 0x95, 0x48, 0xd5, 0xa5, 0x6e]);
pub const CODECAPI_AVENC_COMMON_MEAN_BITRATE: Guid = guid(0xf722_2374, 0x2144, 0x4815, [0xb5, 0x50, 0xa3, 0x7f, 0x8e, 0x12, 0xee, 0x52]);
pub const CODECAPI_AVENC_COMMON_MAX_BITRATE: Guid = guid(0x9651_eae4, 0x39b9, 0x4ebf, [0x85, 0xef, 0xd7, 0xf4, 0x44, 0xec, 0x74, 0x65]);
pub const CODECAPI_AVENC_COMMON_BUFFER_SIZE: Guid = guid(0x0db9_6574, 0xb6a4, 0x4c8b, [0x81, 0x06, 0x37, 0x73, 0xde, 0x03, 0x10, 0xcd]);
pub const CODECAPI_AVENC_COMMON_QUALITY_VS_SPEED: Guid = guid(0x9833_2df8, 0x03cd, 0x476b, [0x89, 0xfa, 0x3f, 0x9e, 0x44, 0x2d, 0xec, 0x9f]);
pub const CODECAPI_AVENC_MPV_DEFAULT_B_PICTURE_COUNT: Guid = guid(0x8d39_0aac, 0xdc5c, 0x4200, [0xb5, 0x7f, 0x81, 0x4d, 0x04, 0xba, 0xba, 0xb2]);
pub const CODECAPI_AVENC_MPV_GOP_SIZE: Guid = guid(0x95f3_1b26, 0x95a4, 0x41aa, [0x93, 0x03, 0x24, 0x6a, 0x7f, 0xc6, 0xee, 0xf1]);
pub const CODECAPI_AVENC_VIDEO_MAX_KEY_FRAME_DISTANCE: Guid = guid(0x2987_123a, 0xba93, 0x4704, [0xb4, 0x89, 0xec, 0x1e, 0x5f, 0x25, 0x29, 0x2c]);
pub const CODECAPI_AVENC_VIDEO_FORCE_KEY_FRAME: Guid = guid(0x398c_1b98, 0x8353, 0x475a, [0x9e, 0xf2, 0x8f, 0x26, 0x5d, 0x26, 0x03, 0x45]);
pub const CODECAPI_AVENC_VIDEO_MAX_NUM_REF_FRAME: Guid = guid(0x9648_29ed, 0x94f9, 0x43b4, [0xb7, 0x4d, 0xef, 0x40, 0x94, 0x4b, 0x69, 0xa0]);
pub const CODECAPI_AVENC_H264_CABAC_ENABLE: Guid = guid(0xee6c_ad62, 0xd305, 0x4248, [0xa5, 0x0e, 0xe1, 0xb2, 0x55, 0xf7, 0xca, 0xf8]);
pub const CODECAPI_AVDEC_VIDEO_ACCELERATION_H264: Guid = guid(0xf7db_8a2f, 0x4f48, 0x4ee8, [0xae, 0x31, 0x8b, 0x6e, 0xbe, 0x55, 0x8a, 0xe2]);

// CLSIDs & IIDs
pub const CLSID_CMSH264_DECODER_MFT: Guid = guid(0x62ce_7e72, 0x4c71, 0x4d20, [0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d]);
pub const IID_IMF_TRANSFORM: Guid = guid(0xbf94_c121, 0x5b05, 0x4e6f, [0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d]);
pub const IID_IMF_DXGI_BUFFER: Guid = guid(0xe717_4cfa, 0x1c9e, 0x48b1, [0x88, 0x66, 0x62, 0x62, 0x26, 0xbf, 0xc2, 0x58]);
pub const IID_IMF_MEDIA_EVENT_GENERATOR: Guid = guid(0x2cd0_bd52, 0xbcd5, 0x4b89, [0xb6, 0x2c, 0xea, 0xdc, 0x0c, 0x03, 0x1e, 0x7d]);
pub const IID_ICODEC_API: Guid = guid(0x901d_b4c7, 0x31ce, 0x41a2, [0x85, 0xdc, 0x8f, 0xa0, 0xbf, 0x41, 0xb8, 0xda]);
pub const IID_ID3D11_VIDEO_DEVICE: Guid = guid(0x10ec_4d5b, 0x975a, 0x4689, [0xb9, 0xe4, 0xd0, 0xaa, 0xc3, 0x0f, 0xe3, 0x33]);
pub const IID_ID3D11_VIDEO_CONTEXT: Guid = guid(0x61f2_1c45, 0x3c0e, 0x4a74, [0x9c, 0xea, 0x67, 0x10, 0x0d, 0x9a, 0xd5, 0xe4]);
pub const IID_ID3D10_MULTITHREAD: Guid = guid(0x9b7e_4e00, 0x342c, 0x4106, [0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0]);
pub const IID_ID3D11_TEXTURE2D: Guid = guid(0x6f15_aaf2, 0xd208, 0x4e89, [0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c]);
pub const IID_IDXGI_FACTORY1: Guid = guid(0x770a_ae78, 0xf26f, 0x4dba, [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87]);
pub const IID_IDXGI_FACTORY2: Guid = guid(0x50c8_3a1c, 0xe072, 0x4c48, [0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0]);
pub const IID_IDXGI_FACTORY5: Guid = guid(0x7632_e1f5, 0xee65, 0x4dca, [0x87, 0xfd, 0x84, 0xcd, 0x75, 0xf8, 0x83, 0x8d]);
pub const IID_IDXGI_SWAP_CHAIN2: Guid = guid(0xa8be_2ac4, 0x199f, 0x4946, [0xb3, 0x31, 0x79, 0x59, 0x9f, 0xb9, 0x8d, 0xe7]);
pub const IID_IDXGI_DEVICE: Guid = guid(0x54ec_77fa, 0x1377, 0x44e6, [0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c]);
pub const IID_IDXGI_DEVICE1: Guid = guid(0x77db_970f, 0x6276, 0x48ba, [0xba, 0x28, 0x07, 0x01, 0x43, 0xb4, 0x39, 0x2c]);
pub const IID_IDXGI_OUTPUT1: Guid = guid(0x00cd_dea8, 0x939b, 0x4b83, [0xa3, 0x40, 0xa6, 0x85, 0x22, 0x66, 0x66, 0xcc]);

// ======================= ABI-Verified Structs =======================

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MftRegisterTypeInfo {
    pub major_type: Guid,
    pub subtype: Guid,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MftOutputStreamInfo {
    pub flags: u32,
    pub cb_size: u32,
    pub cb_alignment: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MftOutputDataBuffer {
    pub stream_id: u32,
    pub sample: *mut c_void,
    pub status: u32,
    pub events: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Variant {
    pub vt: u16,
    pub r1: u16,
    pub r2: u16,
    pub r3: u16,
    pub data: [u8; 16],
}

impl Variant {
    pub fn from_bool(v: bool) -> Self {
        let mut var = Self {
            vt: 11, // VT_BOOL
            r1: 0,
            r2: 0,
            r3: 0,
            data: [0; 16],
        };
        let b: i16 = if v { -1 } else { 0 };
        var.data[0..2].copy_from_slice(&b.to_le_bytes());
        var
    }

    pub fn from_u32(v: u32) -> Self {
        let mut var = Self {
            vt: 19, // VT_UI4
            r1: 0,
            r2: 0,
            r3: 0,
            data: [0; 16],
        };
        var.data[0..4].copy_from_slice(&v.to_le_bytes());
        var
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DxgiRational {
    pub numerator: u32,
    pub denominator: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DxgiSampleDesc {
    pub count: u32,
    pub quality: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DxgiModeDesc {
    pub width: u32,
    pub height: u32,
    pub refresh_rate: DxgiRational,
    pub format: u32,
    pub scanline_ordering: u32,
    pub scaling: u32,
}

pub const DXGI_SCALING_STRETCH: u32 = 0;
pub const DXGI_ALPHA_MODE_IGNORE: u32 = 3;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DxgiSwapChainDesc {
    pub buffer_desc: DxgiModeDesc,
    pub sample_desc: DxgiSampleDesc,
    pub buffer_usage: u32,
    pub buffer_count: u32,
    pub output_window: isize,
    pub windowed: i32,
    pub swap_effect: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DxgiSwapChainDesc1 {
    pub width: u32,
    pub height: u32,
    pub format: u32,
    pub stereo: i32,
    pub sample_desc: DxgiSampleDesc,
    pub buffer_usage: u32,
    pub buffer_count: u32,
    pub scaling: u32,
    pub swap_effect: u32,
    pub alpha_mode: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct D3d11Texture2dDesc {
    pub width: u32,
    pub height: u32,
    pub mip_levels: u32,
    pub array_size: u32,
    pub format: u32,
    pub sample_count: u32,
    pub sample_quality: u32,
    pub usage: u32,
    pub bind_flags: u32,
    pub cpu_access_flags: u32,
    pub misc_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct D3d11VideoProcessorContentDesc {
    pub input_frame_format: u32,
    pub input_frame_rate: DxgiRational,
    pub input_width: u32,
    pub input_height: u32,
    pub output_frame_rate: DxgiRational,
    pub output_width: u32,
    pub output_height: u32,
    pub usage: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct D3d11VideoProcessorInputViewDesc {
    pub fourcc: u32,
    pub view_dimension: u32,
    pub mip_slice: u32,
    pub array_slice: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct D3d11VideoProcessorOutputViewDesc {
    pub view_dimension: u32,
    pub mip_slice: u32,
    pub first_array_slice: u32,
    pub array_size: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct D3d11VideoProcessorStream {
    pub enable: i32,
    pub output_index: u32,
    pub input_frame_or_field: u32,
    pub past_frames: u32,
    pub future_frames: u32,
    pub pp_past_surfaces: *mut *mut c_void,
    pub p_input_surface: *mut c_void,
    pub pp_future_surfaces: *mut *mut c_void,
    pub pp_past_surfaces_right: *mut *mut c_void,
    pub p_input_surface_right: *mut c_void,
    pub pp_future_surfaces_right: *mut *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct D3d11VideoColorRgba {
    pub r: f32,
    pub g: f32,
    pub b: f32,
    pub a: f32,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<Guid>() == 16);
    assert!(size_of::<Variant>() == 24);
    assert!(size_of::<MftOutputStreamInfo>() == 12);
    assert!(size_of::<MftOutputDataBuffer>() == 32);
    assert!(size_of::<DxgiModeDesc>() == 28);
    assert!(size_of::<DxgiSwapChainDesc>() == 72);
    assert!(size_of::<D3d11Texture2dDesc>() == 44);
    assert!(size_of::<D3d11VideoProcessorContentDesc>() == 40);
    assert!(size_of::<D3d11VideoProcessorInputViewDesc>() == 16);
    assert!(size_of::<D3d11VideoProcessorOutputViewDesc>() == 16);
    assert!(size_of::<D3d11VideoProcessorStream>() == 72);
    assert!(size_of::<D3d11VideoColorRgba>() == 16);
};

// ======================= Win32 / MF / D3D11 FFI =======================

#[link(name = "ole32")]
unsafe extern "system" {
    pub fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
    pub fn CoCreateInstance(
        rclsid: *const Guid,
        p_unk_outer: *mut c_void,
        dw_cls_context: u32,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32;
    pub fn CoTaskMemFree(pv: *mut c_void);
}

#[link(name = "mfplat")]
unsafe extern "system" {
    pub fn MFStartup(version: u32, dw_flags: u32) -> i32;
    pub fn MFTEnumEx(
        guid_category: Guid,
        flags: u32,
        p_input_type: *const MftRegisterTypeInfo,
        p_output_type: *const MftRegisterTypeInfo,
        ppp_mft_activate: *mut *mut *mut c_void,
        p_num_mft_activate: *mut u32,
    ) -> i32;
    pub fn MFTEnum2(
        guid_category: Guid,
        flags: u32,
        p_input_type: *const MftRegisterTypeInfo,
        p_output_type: *const MftRegisterTypeInfo,
        p_attributes: *mut c_void,
        ppp_mft_activate: *mut *mut *mut c_void,
        p_num_mft_activate: *mut u32,
    ) -> i32;
    pub fn MFCreateAttributes(pp_mf_attributes: *mut *mut c_void, initial_size: u32) -> i32;
    pub fn MFCreateMediaType(pp_mf_type: *mut *mut c_void) -> i32;
    pub fn MFCreateSample(pp_sample: *mut *mut c_void) -> i32;
    pub fn MFCreateMemoryBuffer(cb_max_length: u32, pp_buffer: *mut *mut c_void) -> i32;
    pub fn MFCreateDXGISurfaceBuffer(
        riid: *const Guid,
        punk_surface: *mut c_void,
        u_subresource_index: u32,
        f_bottom_up_when_linear: i32,
        pp_buffer: *mut *mut c_void,
    ) -> i32;
    pub fn MFCreateDXGIDeviceManager(
        reset_token: *mut u32,
        pp_device_manager: *mut *mut c_void,
    ) -> i32;
}

#[link(name = "dxgi")]
unsafe extern "system" {
    pub fn CreateDXGIFactory1(riid: *const Guid, pp_factory: *mut *mut c_void) -> i32;
}

#[link(name = "d3d11")]
unsafe extern "system" {
    pub fn D3D11CreateDevice(
        p_adapter: *mut c_void,
        driver_type: i32,
        software: isize,
        flags: u32,
        p_feature_levels: *const u32,
        feature_levels: u32,
        sdk_version: u32,
        pp_device: *mut *mut c_void,
        p_feature_level: *mut u32,
        pp_immediate_context: *mut *mut c_void,
    ) -> i32;
}

/// Process-wide one-time Media Foundation initialization (thread-safe).
pub fn ensure_mf_started() -> bool {
    static INIT: Once = Once::new();
    static mut OK: bool = false;
    unsafe {
        let _ = CoInitializeEx(null_mut(), 0); // COINIT_MULTITHREADED
        INIT.call_once(|| {
            OK = MFStartup(MF_VERSION, MFSTARTUP_LITE) == S_OK;
        });
        OK
    }
}

#[inline(always)]
pub unsafe fn vtable_fn(obj: *mut c_void, slot: usize) -> *const c_void {
    unsafe {
        let vt = *(obj as *const *const *const c_void);
        *vt.add(slot)
    }
}

pub unsafe fn com_release(obj: *mut c_void) {
    if !obj.is_null() {
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(vtable_fn(obj, 2));
            let _ = f(obj);
        }
    }
}

pub unsafe fn com_qi(obj: *mut c_void, iid: &Guid) -> Option<*mut c_void> {
    if obj.is_null() {
        return None;
    }
    let mut out: *mut c_void = null_mut();
    let hr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32 =
            std::mem::transmute(vtable_fn(obj, 0));
        f(obj, iid, &mut out)
    };
    if hr == S_OK && !out.is_null() {
        Some(out)
    } else {
        None
    }
}

/// Quick scan for H.264 Annex-B IDR NAL unit (type 5) or SPS (type 7).
pub fn is_h264_annexb_idr(data: &[u8]) -> bool {
    let n = data.len();
    let mut i = 0usize;
    while i + 4 < n {
        if data[i] == 0 && data[i + 1] == 0 {
            let nal_pos = if data[i + 2] == 1 {
                i + 3
            } else if data[i + 2] == 0 && data[i + 3] == 1 && i + 4 < n {
                i + 4
            } else {
                i += 1;
                continue;
            };
            let nal_type = data[nal_pos] & 0x1F;
            if nal_type == 5 || nal_type == 7 {
                return true;
            }
            i = nal_pos + 1;
        } else {
            i += 1;
        }
    }
    false
}

/// Enable D3D11 multithread protection (required for Media Foundation DX11 MFTs!).
pub unsafe fn enable_d3d11_multithread(device: *mut c_void) {
    unsafe {
        if let Some(mt) = com_qi(device, &IID_ID3D10_MULTITHREAD) {
            let set_mt: unsafe extern "system" fn(*mut c_void, i32) -> i32 =
                std::mem::transmute(vtable_fn(mt, 5));
            let _ = set_mt(mt, 1);
            com_release(mt);
        }
    }
}

/// Clear all bound pipeline state on `ID3D11DeviceContext` (required before `IDXGISwapChain::ResizeBuffers`
/// so no deferred reference to old backbuffer views blocks resizing!).
pub unsafe fn d3d11_context_clear_state(context: *mut c_void) {
    if !context.is_null() {
        unsafe {
            // ID3D11DeviceContext::ClearState = vtable slot 110 (verified against Windows SDK 10.0.26100.0)
            let clear_state: unsafe extern "system" fn(*mut c_void) =
                std::mem::transmute(vtable_fn(context, 110));
            clear_state(context);
        }
    }
}

/// Immediately submit queued D3D11 GPU commands (e.g. `VideoProcessorBlt`) so hardware video
/// engines start work right away without waiting for driver command-buffer batching.
pub unsafe fn d3d11_context_flush(context: *mut c_void) {
    if !context.is_null() {
        unsafe {
            // ID3D11DeviceContext::Flush = vtable slot 111 (verified against Windows SDK 10.0.26100.0)
            let flush: unsafe extern "system" fn(*mut c_void) =
                std::mem::transmute(vtable_fn(context, 111));
            flush(context);
        }
    }
}

/// Restrict DXGI's presentation command queue to `max_latency` frames (default is 3 frames -> +50 ms lag!).
pub unsafe fn set_dxgi_max_frame_latency(device: *mut c_void, max_latency: u32) -> bool {
    unsafe {
        let Some(dxgi1) = com_qi(device, &IID_IDXGI_DEVICE1) else {
            return false;
        };
        // IDXGIDevice1::SetMaximumFrameLatency = vtable slot 12 (verified against Windows SDK 10.0.26100.0)
        let set_lat: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
            std::mem::transmute(vtable_fn(dxgi1, 12));
        let ok = set_lat(dxgi1, max_latency) == S_OK;
        com_release(dxgi1);
        ok
    }
}

/// Elevate WDDM GPU scheduling priority (`-7..=+7`) via `IDXGIDevice::SetGPUThreadPriority` (slot 10).
/// Under `NT AUTHORITY\SYSTEM` / Administrator, `+7` lets our capture/encode/decode GPU work preempt
/// heavy foreground Chrome/WebGL/DWM 3D queues! Safely ignored if unprivileged (`E_ACCESSDENIED`).
pub unsafe fn set_gpu_thread_priority(device: *mut c_void, priority: i32) -> bool {
    unsafe {
        let Some(dxgi) = com_qi(device, &IID_IDXGI_DEVICE) else {
            return false;
        };
        // IDXGIDevice::SetGPUThreadPriority = vtable slot 10 (verified against Windows SDK 10.0.26100.0 dxgi.h)
        let set_prio: unsafe extern "system" fn(*mut c_void, i32) -> i32 =
            std::mem::transmute(vtable_fn(dxgi, 10));
        let ok = set_prio(dxgi, priority.clamp(-7, 7)) == S_OK;
        com_release(dxgi);
        ok
    }
}

/// Create an `IMFDXGIDeviceManager` bound to `d3d11_device`.
pub unsafe fn create_dxgi_device_manager(d3d11_device: *mut c_void) -> Option<*mut c_void> {
    unsafe {
        let mut token: u32 = 0;
        let mut mgr: *mut c_void = null_mut();
        if MFCreateDXGIDeviceManager(&mut token, &mut mgr) != S_OK || mgr.is_null() {
            return None;
        }
        let reset_dev: unsafe extern "system" fn(*mut c_void, *mut c_void, u32) -> i32 =
            std::mem::transmute(vtable_fn(mgr, 7));
        if reset_dev(mgr, d3d11_device, token) != S_OK {
            com_release(mgr);
            return None;
        }
        Some(mgr)
    }
}

// ======================= IMFAttributes & ICodecAPI Helpers =======================

pub unsafe fn attr_get_u32(attrs: *mut c_void, key: &Guid) -> Option<u32> {
    let mut val: u32 = 0;
    let hr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u32) -> i32 =
            std::mem::transmute(vtable_fn(attrs, 7));
        f(attrs, key, &mut val)
    };
    if hr == S_OK { Some(val) } else { None }
}

pub unsafe fn attr_get_guid(attrs: *mut c_void, key: &Guid) -> Option<Guid> {
    let mut val: Guid = unsafe { zeroed() };
    let hr = unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *const Guid, *mut Guid) -> i32 =
            std::mem::transmute(vtable_fn(attrs, 10));
        f(attrs, key, &mut val)
    };
    if hr == S_OK { Some(val) } else { None }
}

pub unsafe fn attr_get_string(attrs: *mut c_void, key: &Guid) -> Option<String> {
    let mut ptr: *mut u16 = null_mut();
    let mut len: u32 = 0;
    let hr = unsafe {
        // IMFAttributes::GetAllocatedString = slot 13
        let f: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut u16, *mut u32) -> i32 =
            std::mem::transmute(vtable_fn(attrs, 13));
        f(attrs, key, &mut ptr, &mut len)
    };
    if hr == S_OK && !ptr.is_null() {
        let s = unsafe {
            let slice = std::slice::from_raw_parts(ptr, len as usize);
            String::from_utf16_lossy(slice)
        };
        unsafe { CoTaskMemFree(ptr.cast::<c_void>()) };
        Some(s)
    } else {
        None
    }
}

pub unsafe fn attr_set_u32(attrs: *mut c_void, key: &Guid, val: u32) -> i32 {
    unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *const Guid, u32) -> i32 =
            std::mem::transmute(vtable_fn(attrs, 21));
        f(attrs, key, val)
    }
}

pub unsafe fn attr_set_u64(attrs: *mut c_void, key: &Guid, val: u64) -> i32 {
    unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *const Guid, u64) -> i32 =
            std::mem::transmute(vtable_fn(attrs, 22));
        f(attrs, key, val)
    }
}

pub unsafe fn attr_set_guid(attrs: *mut c_void, key: &Guid, val: &Guid) -> i32 {
    unsafe {
        let f: unsafe extern "system" fn(*mut c_void, *const Guid, *const Guid) -> i32 =
            std::mem::transmute(vtable_fn(attrs, 24));
        f(attrs, key, val)
    }
}

pub unsafe fn attr_set_blob(attrs: *mut c_void, key: &Guid, data: &[u8]) -> i32 {
    unsafe {
        // IMFAttributes::SetBlob = vtable slot 26 (verified against Windows SDK 10.0.26100.0)
        let f: unsafe extern "system" fn(*mut c_void, *const Guid, *const u8, u32) -> i32 =
            std::mem::transmute(vtable_fn(attrs, 26));
        f(attrs, key, data.as_ptr(), data.len() as u32)
    }
}

#[inline(always)]
pub fn pack_u64(hi: u32, lo: u32) -> u64 {
    ((hi as u64) << 32) | (lo as u64)
}

pub unsafe fn codec_api_set_bool(mft: *mut c_void, key: &Guid, val: bool) -> bool {
    unsafe {
        let Some(api) = com_qi(mft, &IID_ICODEC_API) else {
            return false;
        };
        let var = Variant::from_bool(val);
        let set_val: unsafe extern "system" fn(*mut c_void, *const Guid, *const Variant) -> i32 =
            std::mem::transmute(vtable_fn(api, 9));
        let ok = set_val(api, key, &var) == S_OK;
        com_release(api);
        ok
    }
}

pub unsafe fn codec_api_set_u32(mft: *mut c_void, key: &Guid, val: u32) -> bool {
    unsafe {
        let Some(api) = com_qi(mft, &IID_ICODEC_API) else {
            return false;
        };
        let var = Variant::from_u32(val);
        let set_val: unsafe extern "system" fn(*mut c_void, *const Guid, *const Variant) -> i32 =
            std::mem::transmute(vtable_fn(api, 9));
        let ok = set_val(api, key, &var) == S_OK;
        com_release(api);
        ok
    }
}

/// Extract contiguous byte slice from an `IMFSample` (e.g. encoded H.264 Annex-B packet).
pub unsafe fn sample_to_bytes(sample: *mut c_void) -> Option<Vec<u8>> {
    unsafe {
        let conv: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
            std::mem::transmute(vtable_fn(sample, 41));
        let mut buf: *mut c_void = null_mut();
        if conv(sample, &mut buf) != S_OK || buf.is_null() {
            return None;
        }
        let lock_fn: unsafe extern "system" fn(*mut c_void, *mut *mut u8, *mut u32, *mut u32) -> i32 =
            std::mem::transmute(vtable_fn(buf, 3));
        let unlock_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
            std::mem::transmute(vtable_fn(buf, 4));

        let mut ptr: *mut u8 = null_mut();
        let mut max_len: u32 = 0;
        let mut cur_len: u32 = 0;
        let out = if lock_fn(buf, &mut ptr, &mut max_len, &mut cur_len) == S_OK
            && !ptr.is_null()
            && cur_len > 0
        {
            let v = std::slice::from_raw_parts(ptr, cur_len as usize).to_vec();
            let _ = unlock_fn(buf);
            Some(v)
        } else {
            None
        };
        com_release(buf);
        out
    }
}

// ======================= Shared GPU D3D11 Video Processor =======================

/// Hardware GPU `ID3D11VideoProcessor` wrapper for zero-copy BGRA<->NV12 conversion & scaling.
pub struct GpuVideoProcessor {
    vdev: *mut c_void,
    vctx: *mut c_void,
    vp_enum: *mut c_void,
    vp: *mut c_void,
    in_w: u32,
    in_h: u32,
    out_w: u32,
    out_h: u32,
}

unsafe impl Send for GpuVideoProcessor {}

impl GpuVideoProcessor {
    pub unsafe fn new(
        device: *mut c_void,
        context: *mut c_void,
        in_w: u32,
        in_h: u32,
        out_w: u32,
        out_h: u32,
    ) -> Option<Self> {
        unsafe {
            let vdev = com_qi(device, &IID_ID3D11_VIDEO_DEVICE)?;
            let Some(vctx) = com_qi(context, &IID_ID3D11_VIDEO_CONTEXT) else {
                com_release(vdev);
                return None;
            };
            let desc = D3d11VideoProcessorContentDesc {
                input_frame_format: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                input_frame_rate: DxgiRational {
                    numerator: 60,
                    denominator: 1,
                },
                input_width: in_w,
                input_height: in_h,
                output_frame_rate: DxgiRational {
                    numerator: 60,
                    denominator: 1,
                },
                output_width: out_w,
                output_height: out_h,
                usage: D3D11_VIDEO_USAGE_OPTIMAL_SPEED,
            };
            let create_enum: unsafe extern "system" fn(
                *mut c_void,
                *const D3d11VideoProcessorContentDesc,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(vdev, 10));
            let mut vp_enum: *mut c_void = null_mut();
            if create_enum(vdev, &desc, &mut vp_enum) != S_OK || vp_enum.is_null() {
                com_release(vctx);
                com_release(vdev);
                return None;
            }

            let create_vp: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                u32,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(vdev, 4));
            let mut vp: *mut c_void = null_mut();
            if create_vp(vdev, vp_enum, 0, &mut vp) != S_OK || vp.is_null() {
                com_release(vp_enum);
                com_release(vctx);
                com_release(vdev);
                return None;
            }

            // Explicitly declare progressive frame format (vtable slot 27, SDK 10.0.26100.0 d3d11.h)
            // so GPU video drivers never enable temporal deinterlacing / motion-blend ghosting!
            let set_fmt: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, u32) =
                std::mem::transmute(vtable_fn(vctx, 27));
            set_fmt(vctx, vp, 0, D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE);

            // Configure BT.709 color space (bit 2 = YCbCr_Matrix: 1=BT.709) on both input and output
            let bt709_cs: u32 = 1 << 2;
            let set_out_cs: unsafe extern "system" fn(*mut c_void, *mut c_void, *const u32) =
                std::mem::transmute(vtable_fn(vctx, 15));
            let set_in_cs: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *const u32) =
                std::mem::transmute(vtable_fn(vctx, 28));
            set_out_cs(vctx, vp, &bt709_cs);
            set_in_cs(vctx, vp, 0, &bt709_cs);

            // Disable unnecessary driver auto-processing filters for crisp text & lowest latency
            let set_auto: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, i32) =
                std::mem::transmute(vtable_fn(vctx, 37));
            set_auto(vctx, vp, 0, 0);

            Some(Self {
                vdev,
                vctx,
                vp_enum,
                vp,
                in_w,
                in_h,
                out_w,
                out_h,
            })
        }
    }

    pub fn dims(&self) -> (u32, u32, u32, u32) {
        (self.in_w, self.in_h, self.out_w, self.out_h)
    }

    pub unsafe fn create_input_view(
        &self,
        tex: *mut c_void,
        array_slice: u32,
    ) -> Option<*mut c_void> {
        let desc = D3d11VideoProcessorInputViewDesc {
            fourcc: 0,
            view_dimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
            mip_slice: 0,
            array_slice,
        };
        let mut view: *mut c_void = null_mut();
        let hr = unsafe {
            let f: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *const D3d11VideoProcessorInputViewDesc,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(self.vdev, 8));
            f(self.vdev, tex, self.vp_enum, &desc, &mut view)
        };
        if hr == S_OK && !view.is_null() {
            Some(view)
        } else {
            None
        }
    }

    pub unsafe fn create_output_view(&self, tex: *mut c_void) -> Option<*mut c_void> {
        let desc = D3d11VideoProcessorOutputViewDesc {
            view_dimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
            mip_slice: 0,
            first_array_slice: 0,
            array_size: 0,
        };
        let mut view: *mut c_void = null_mut();
        let hr = unsafe {
            let f: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *const D3d11VideoProcessorOutputViewDesc,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtable_fn(self.vdev, 9));
            f(self.vdev, tex, self.vp_enum, &desc, &mut view)
        };
        if hr == S_OK && !view.is_null() {
            Some(view)
        } else {
            None
        }
    }

    /// Execute a zero-copy GPU `VideoProcessorBlt` (e.g. BGRA->NV12 or NV12->SwapChain BGRA+Scale).
    pub unsafe fn blt(
        &self,
        input_view: *mut c_void,
        output_view: *mut c_void,
        src_rect: Option<RECT>,
        dst_rect: Option<RECT>,
        bg_rgba: Option<D3d11VideoColorRgba>,
    ) -> bool {
        unsafe {
            if let Some(bg) = bg_rgba {
                let set_bg: unsafe extern "system" fn(
                    *mut c_void,
                    *mut c_void,
                    i32,
                    *const D3d11VideoColorRgba,
                ) = std::mem::transmute(vtable_fn(self.vctx, 14));
                set_bg(self.vctx, self.vp, 0, &bg);
            }
            let set_src: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, i32, *const RECT) =
                std::mem::transmute(vtable_fn(self.vctx, 30));
            if let Some(r) = src_rect {
                set_src(self.vctx, self.vp, 0, 1, &r);
            } else {
                set_src(self.vctx, self.vp, 0, 0, null());
            }

            let set_dst: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, i32, *const RECT) =
                std::mem::transmute(vtable_fn(self.vctx, 31));
            if let Some(r) = dst_rect {
                set_dst(self.vctx, self.vp, 0, 1, &r);
            } else {
                set_dst(self.vctx, self.vp, 0, 0, null());
            }

            let stream = D3d11VideoProcessorStream {
                enable: 1,
                output_index: 0,
                input_frame_or_field: 0,
                past_frames: 0,
                future_frames: 0,
                pp_past_surfaces: null_mut(),
                p_input_surface: input_view,
                pp_future_surfaces: null_mut(),
                pp_past_surfaces_right: null_mut(),
                p_input_surface_right: null_mut(),
                pp_future_surfaces_right: null_mut(),
            };
            let blt_fn: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                u32,
                u32,
                *const D3d11VideoProcessorStream,
            ) -> i32 = std::mem::transmute(vtable_fn(self.vctx, 53));
            blt_fn(self.vctx, self.vp, output_view, 0, 1, &stream) == S_OK
        }
    }
}

impl Drop for GpuVideoProcessor {
    fn drop(&mut self) {
        unsafe {
            com_release(self.vp);
            com_release(self.vp_enum);
            com_release(self.vctx);
            com_release(self.vdev);
        }
    }
}
