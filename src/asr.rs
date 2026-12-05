//! Pure-Rust Zero-Crate Offline Local Speech-to-Text Engine (SenseVoice-Small int8 ONNX).
//!
//! Dynamically loads `onnxruntime.dll` (via `OrtGetApiBase` C ABI) and runs FunAudioLLM's
//! `SenseVoiceSmall` (`model.int8.onnx` + `tokens.txt`) completely offline on CPU in ~80–180 ms
//! with automatic Chinese + English mixed recognition, punctuation, and ITN number formatting.
//!
//! Model directory (on-demand optional plugin):
//! `<exe_dir>\asr\` (`onnxruntime.dll`, `model.int8.onnx`, `tokens.txt`)

#![cfg(windows)]

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::auth;
use crate::config::{self, VoiceAsrMode};
use crate::i18n::{is_zh, tr};
use crate::win32;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const TOKENS_BYTES: u64 = 315_894;
const RUNTIME_WHL_BYTES: u64 = 12_594_863;
const MODEL_BYTES: u64 = 239_233_841;
const TOTAL_DOWNLOAD_BYTES: u64 = TOKENS_BYTES + RUNTIME_WHL_BYTES + MODEL_BYTES;

const TOKENS_SHA256: &str = "f449eb28dc567533d7fa59be34e2abca8784f771850c78a47fb731a31429a1dc";
const MODEL_SHA256: &str = "c71f0ce00bec95b07744e116345e33d8cbbe08cef896382cf907bf4b51a2cd51";

const TOKENS_URLS: &[&str] = &[
    "https://hf-mirror.com/csukuangfj/sherpa-onnx-sense-voice-zh-en-ja-ko-yue-2024-07-17/resolve/main/tokens.txt",
    "https://huggingface.co/csukuangfj/sherpa-onnx-sense-voice-zh-en-ja-ko-yue-2024-07-17/resolve/main/tokens.txt",
];
const RUNTIME_WHL_URLS: &[&str] = &[
    "https://pypi.tuna.tsinghua.edu.cn/packages/dd/59/8febe015f391aa1757fa5ba82c759ea4b6c14ef970132efb5e316665ba61/onnxruntime-1.24.4-cp311-cp311-win_amd64.whl",
    "https://files.pythonhosted.org/packages/dd/59/8febe015f391aa1757fa5ba82c759ea4b6c14ef970132efb5e316665ba61/onnxruntime-1.24.4-cp311-cp311-win_amd64.whl",
];
const MODEL_URLS: &[&str] = &[
    "https://hf-mirror.com/csukuangfj/sherpa-onnx-sense-voice-zh-en-ja-ko-yue-2024-07-17/resolve/main/model.int8.onnx",
    "https://huggingface.co/csukuangfj/sherpa-onnx-sense-voice-zh-en-ja-ko-yue-2024-07-17/resolve/main/model.int8.onnx",
];

// ---- ONNX Runtime C API v1.20+ ABI Constants & Function Pointer Slots ----

const ORT_API_VERSION_REQ: u32 = 17;
const ORT_LOGGING_LEVEL_ERROR: c_int = 3;
const ORT_ENABLE_ALL: c_int = 99;
const ORT_ALLOCATOR_ARENA: c_int = 1;
const ORT_MEM_TYPE_DEFAULT: c_int = 0;
const ONNX_TENSOR_FLOAT: c_int = 1;
const ONNX_TENSOR_INT32: c_int = 6;

const IDX_GET_ERROR_MESSAGE: usize = 2;
const IDX_CREATE_ENV: usize = 3;
const IDX_CREATE_SESSION: usize = 7;
const IDX_RUN: usize = 9;
const IDX_CREATE_SESSION_OPTIONS: usize = 10;
const IDX_SET_GRAPH_OPT_LEVEL: usize = 23;
const IDX_SET_INTRA_OP_THREADS: usize = 24;
const IDX_CREATE_TENSOR_WITH_DATA: usize = 49;
const IDX_GET_TENSOR_MUTABLE_DATA: usize = 51;
const IDX_GET_DIMENSIONS_COUNT: usize = 61;
const IDX_GET_DIMENSIONS: usize = 62;
const IDX_GET_TENSOR_TYPE_AND_SHAPE: usize = 65;
const IDX_CREATE_CPU_MEMORY_INFO: usize = 69;
const IDX_ALLOCATOR_FREE: usize = 76;
const IDX_GET_ALLOCATOR_DEFAULT: usize = 78;
const IDX_RELEASE_ENV: usize = 92;
const IDX_RELEASE_STATUS: usize = 93;
const IDX_RELEASE_MEMORY_INFO: usize = 94;
const IDX_RELEASE_SESSION: usize = 95;
const IDX_RELEASE_VALUE: usize = 96;
const IDX_RELEASE_TENSOR_INFO: usize = 99;
const IDX_RELEASE_SESSION_OPTIONS: usize = 100;
const IDX_SESSION_GET_METADATA: usize = 111;
const IDX_METADATA_LOOKUP_CUSTOM: usize = 116;
const IDX_RELEASE_METADATA: usize = 118;

#[repr(C)]
struct OrtApiBase {
    get_api: unsafe extern "system" fn(version: u32) -> *const *const c_void,
    get_version_string: unsafe extern "system" fn() -> *const c_char,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> isize;
    fn FreeLibrary(hmod: isize) -> i32;
    fn GetProcAddress(hmod: isize, name: *const u8) -> *const c_void;
    fn SetDllDirectoryW(path: *const u16) -> i32;
}

struct OrtVtable {
    hmod: isize,
    api: *const *const c_void,
}

impl Drop for OrtVtable {
    fn drop(&mut self) {
        if self.hmod != 0 {
            unsafe {
                let _ = FreeLibrary(self.hmod);
            }
            self.hmod = 0;
        }
    }
}

unsafe impl Send for OrtVtable {}
unsafe impl Sync for OrtVtable {}

impl OrtVtable {
    #[inline(always)]
    unsafe fn slot(&self, idx: usize) -> *const c_void {
        unsafe { *self.api.add(idx) }
    }

    unsafe fn check_status(&self, status: *mut c_void) -> Result<(), String> {
        if status.is_null() {
            return Ok(());
        }
        unsafe {
            let get_msg: unsafe extern "system" fn(*const c_void) -> *const c_char =
                std::mem::transmute(self.slot(IDX_GET_ERROR_MESSAGE));
            let rel: unsafe extern "system" fn(*mut c_void) =
                std::mem::transmute(self.slot(IDX_RELEASE_STATUS));
            let ptr = get_msg(status);
            let msg = if ptr.is_null() {
                "ORT error".to_string()
            } else {
                CStr::from_ptr(ptr).to_string_lossy().into_owned()
            };
            rel(status);
            Err(msg)
        }
    }
}

// ---- Pure-Rust Kaldi 80-Mel Fbank + LFR(7,6) + CMVN Frontend ----

const SAMPLE_RATE: f32 = 16000.0;
const FRAME_LEN: usize = 400; // 25 ms
const FRAME_SHIFT: usize = 160; // 10 ms
const N_FFT: usize = 512;
const NUM_BINS: usize = N_FFT / 2 + 1; // 257
const NUM_MELS: usize = 80;
const LFR_M: usize = 7;
const LFR_N: usize = 6;
const FEAT_DIM: usize = NUM_MELS * LFR_M; // 560

struct FbankFrontend {
    hamming: [f32; FRAME_LEN],
    mel_bins: Vec<Vec<(usize, f32)>>, // 80 sparse triangular filters over 0..257
    fft_twiddles_re: [f32; N_FFT / 2],
    fft_twiddles_im: [f32; N_FFT / 2],
    bit_rev: [usize; N_FFT],
}

impl FbankFrontend {
    fn new() -> Self {
        let mut hamming = [0.0f32; FRAME_LEN];
        let denom = (FRAME_LEN - 1) as f32;
        for (i, w) in hamming.iter_mut().enumerate() {
            let a = 2.0 * std::f32::consts::PI * (i as f32) / denom;
            *w = 0.54 - 0.46 * a.cos();
        }

        // Kaldi Mel scale: mel(f) = 1127 * ln(1 + f / 700), low=20Hz, high=8000Hz
        let mel_scale = |f: f32| -> f32 { 1127.0 * (1.0 + f / 700.0).ln() };
        let low_mel = mel_scale(20.0);
        let high_mel = mel_scale(SAMPLE_RATE * 0.5);
        let mel_delta = (high_mel - low_mel) / (NUM_MELS as f32 + 1.0);
        let fft_bin_width = SAMPLE_RATE / (N_FFT as f32);

        let mut mel_bins = Vec::with_capacity(NUM_MELS);
        for m in 0..NUM_MELS {
            let left_mel = low_mel + (m as f32) * mel_delta;
            let center_mel = low_mel + ((m + 1) as f32) * mel_delta;
            let right_mel = low_mel + ((m + 2) as f32) * mel_delta;
            let mut weights = Vec::new();
            for k in 0..NUM_BINS {
                let freq = (k as f32) * fft_bin_width;
                let mel = mel_scale(freq);
                let up = (mel - left_mel) / (center_mel - left_mel);
                let down = (right_mel - mel) / (right_mel - center_mel);
                let w = up.min(down);
                if w > 0.0 {
                    weights.push((k, w));
                }
            }
            mel_bins.push(weights);
        }

        let mut fft_twiddles_re = [0.0f32; N_FFT / 2];
        let mut fft_twiddles_im = [0.0f32; N_FFT / 2];
        for k in 0..(N_FFT / 2) {
            let angle = -2.0 * std::f32::consts::PI * (k as f32) / (N_FFT as f32);
            fft_twiddles_re[k] = angle.cos();
            fft_twiddles_im[k] = angle.sin();
        }

        let mut bit_rev = [0usize; N_FFT];
        let bits = N_FFT.trailing_zeros();
        for (i, slot) in bit_rev.iter_mut().enumerate() {
            *slot = i.reverse_bits() >> (usize::BITS - bits);
        }

        Self {
            hamming,
            mel_bins,
            fft_twiddles_re,
            fft_twiddles_im,
            bit_rev,
        }
    }

    fn fft_power(&self, frame: &[f32; N_FFT], power_out: &mut [f32; NUM_BINS]) {
        let mut re = [0.0f32; N_FFT];
        let mut im = [0.0f32; N_FFT];
        for i in 0..N_FFT {
            re[self.bit_rev[i]] = frame[i];
        }

        let mut half = 1usize;
        while half < N_FFT {
            let step = half << 1;
            let tw_stride = N_FFT / step;
            let mut base = 0usize;
            while base < N_FFT {
                for j in 0..half {
                    let tw = j * tw_stride;
                    let wr = self.fft_twiddles_re[tw];
                    let wi = self.fft_twiddles_im[tw];
                    let u_idx = base + j;
                    let v_idx = u_idx + half;
                    let vr = re[v_idx];
                    let vi = im[v_idx];
                    let tr = wr * vr - wi * vi;
                    let ti = wr * vi + wi * vr;
                    re[v_idx] = re[u_idx] - tr;
                    im[v_idx] = im[u_idx] - ti;
                    re[u_idx] += tr;
                    im[u_idx] += ti;
                }
                base += step;
            }
            half = step;
        }

        for k in 0..NUM_BINS {
            power_out[k] = re[k] * re[k] + im[k] * im[k];
        }
    }

    /// Compute SenseVoice LFR+CMVN features `[T_lfr, 560]` from raw 16kHz 16-bit mono PCM samples.
    fn compute_features(
        &self,
        pcm_i16: &[i16],
        neg_mean: &[f32; FEAT_DIM],
        inv_stddev: &[f32; FEAT_DIM],
    ) -> (Vec<f32>, usize) {
        if pcm_i16.len() < FRAME_LEN {
            return (Vec::new(), 0);
        }
        let num_frames = (pcm_i16.len() - FRAME_LEN) / FRAME_SHIFT + 1;
        let mut fbanks = vec![0.0f32; num_frames * NUM_MELS];
        let mut buf = [0.0f32; N_FFT];
        let mut power = [0.0f32; NUM_BINS];

        for t in 0..num_frames {
            let start = t * FRAME_SHIFT;
            let slice = &pcm_i16[start..start + FRAME_LEN];

            // 1. DC offset removal (raw unnormalized i16 scale matching normalize_samples=0!)
            let mut sum = 0.0f32;
            for &s in slice {
                sum += s as f32;
            }
            let mean = sum / (FRAME_LEN as f32);

            // 2. Kaldi pre-emphasis (0.97) + Hamming window + zero-pad to 512
            let first = (slice[0] as f32) - mean;
            buf[0] = (first * 0.03) * self.hamming[0];
            let mut prev = first;
            for i in 1..FRAME_LEN {
                let cur = (slice[i] as f32) - mean;
                buf[i] = (cur - 0.97 * prev) * self.hamming[i];
                prev = cur;
            }
            buf[FRAME_LEN..N_FFT].fill(0.0);

            // 3. 512-pt FFT power spectrum -> 80-bin log Mel energies
            self.fft_power(&buf, &mut power);
            let out_row = &mut fbanks[t * NUM_MELS..(t + 1) * NUM_MELS];
            for (m, weights) in self.mel_bins.iter().enumerate() {
                let mut e = 0.0f32;
                for &(k, w) in weights {
                    e += w * power[k];
                }
                out_row[m] = e.max(f32::EPSILON).ln();
            }
        }

        // 4. LFR stacking (m=7, n=6): prepend (m-1)/2 = 3 copies of frame 0
        let left_pad = (LFR_M - 1) / 2;
        let t_lfr = num_frames.div_ceil(LFR_N);
        let mut out = vec![0.0f32; t_lfr * FEAT_DIM];

        for i in 0..t_lfr {
            let dst = &mut out[i * FEAT_DIM..(i + 1) * FEAT_DIM];
            for m in 0..LFR_M {
                let padded_idx = i * LFR_N + m;
                let src_frame = if padded_idx < left_pad {
                    0
                } else {
                    (padded_idx - left_pad).min(num_frames - 1)
                };
                let src = &fbanks[src_frame * NUM_MELS..(src_frame + 1) * NUM_MELS];
                let d0 = m * NUM_MELS;
                for k in 0..NUM_MELS {
                    let d = d0 + k;
                    dst[d] = (src[k] + neg_mean[d]) * inv_stddev[d];
                }
            }
        }

        (out, t_lfr)
    }
}

// ---- SenseVoice Warm Singleton Session ----

struct SenseVoiceEngine {
    ort: OrtVtable,
    env: *mut c_void,
    session: *mut c_void,
    mem_info: *mut c_void,
    frontend: FbankFrontend,
    neg_mean: [f32; FEAT_DIM],
    inv_stddev: [f32; FEAT_DIM],
    tokens: Vec<String>,
}

unsafe impl Send for SenseVoiceEngine {}

impl Drop for SenseVoiceEngine {
    fn drop(&mut self) {
        unsafe {
            let rel_sess: unsafe extern "system" fn(*mut c_void) =
                std::mem::transmute(self.ort.slot(IDX_RELEASE_SESSION));
            let rel_mem: unsafe extern "system" fn(*mut c_void) =
                std::mem::transmute(self.ort.slot(IDX_RELEASE_MEMORY_INFO));
            let rel_env: unsafe extern "system" fn(*mut c_void) =
                std::mem::transmute(self.ort.slot(IDX_RELEASE_ENV));
            if !self.session.is_null() {
                rel_sess(self.session);
            }
            if !self.mem_info.is_null() {
                rel_mem(self.mem_info);
            }
            if !self.env.is_null() {
                rel_env(self.env);
            }
        }
    }
}

/// Canonical directory for the optional on-demand PC offline voice pack (`<exe_dir>\asr`).
pub fn asr_target_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        return dir.join("asr");
    }
    PathBuf::from("asr")
}

fn dir_has_valid_pack(dir: &Path) -> bool {
    let ok_file = |name: &str, min_bytes: u64| -> bool {
        fs::metadata(dir.join(name))
            .map(|m| m.is_file() && m.len() >= min_bytes)
            .unwrap_or(false)
    };
    ok_file("onnxruntime.dll", 1_000_000)
        && ok_file("model.int8.onnx", 100_000_000)
        && ok_file("tokens.txt", 10_000)
}

fn find_asr_dir() -> Option<PathBuf> {
    let dir = asr_target_dir();
    if dir_has_valid_pack(&dir) {
        return Some(dir);
    }
    None
}

fn dir_total_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                total = total.saturating_add(dir_total_bytes(&p));
            } else if let Ok(m) = entry.metadata() {
                total = total.saturating_add(m.len());
            }
        }
    }
    total
}

fn load_tokens(path: &Path) -> Result<Vec<String>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read tokens.txt: {e}"))?;
    let mut max_id = 0usize;
    let mut pairs = Vec::with_capacity(26000);
    for line in text.lines() {
        if let Some((tok, id_s)) = line.rsplit_once(' ')
            && let Ok(id) = id_s.trim().parse::<usize>()
        {
            if id > max_id {
                max_id = id;
            }
            pairs.push((id, tok.to_string()));
        }
    }
    let mut table = vec![String::new(); max_id + 1];
    for (id, tok) in pairs {
        table[id] = tok;
    }
    Ok(table)
}

fn parse_560_floats(csv: &str) -> Result<[f32; FEAT_DIM], String> {
    let mut out = [0.0f32; FEAT_DIM];
    let mut count = 0usize;
    for part in csv.split(',') {
        if count >= FEAT_DIM {
            break;
        }
        let v: f32 = part
            .trim()
            .parse()
            .map_err(|_| format!("invalid CMVN float at {count}"))?;
        out[count] = v;
        count += 1;
    }
    if count != FEAT_DIM {
        return Err(format!("CMVN expected {FEAT_DIM} floats, got {count}"));
    }
    Ok(out)
}

unsafe fn lookup_metadata_str(
    ort: &OrtVtable,
    meta: *const c_void,
    alloc: *mut c_void,
    key: &str,
) -> Result<String, String> {
    let ckey = CString::new(key).map_err(|_| "bad key".to_string())?;
    let mut val_ptr: *mut c_char = null_mut();
    unsafe {
        let lookup: unsafe extern "system" fn(
            *const c_void,
            *mut c_void,
            *const c_char,
            *mut *mut c_char,
        ) -> *mut c_void = std::mem::transmute(ort.slot(IDX_METADATA_LOOKUP_CUSTOM));
        ort.check_status(lookup(meta, alloc, ckey.as_ptr(), &mut val_ptr))?;
        if val_ptr.is_null() {
            return Err(format!("missing ONNX metadata key '{key}'"));
        }
        let s = CStr::from_ptr(val_ptr).to_string_lossy().into_owned();
        let free_fn: unsafe extern "system" fn(*mut c_void, *mut c_void) -> *mut c_void =
            std::mem::transmute(ort.slot(IDX_ALLOCATOR_FREE));
        let _ = ort.check_status(free_fn(alloc, val_ptr.cast::<c_void>()));
        Ok(s)
    }
}

impl SenseVoiceEngine {
    fn load() -> Result<Self, String> {
        let dir = find_asr_dir().ok_or_else(|| {
            "未找到本地离线语音模型目录 (asr/model.int8.onnx)".to_string()
        })?;
        let dll_path = dir.join("onnxruntime.dll");
        let model_path = dir.join("model.int8.onnx");
        let tokens_path = dir.join("tokens.txt");

        let tokens = load_tokens(&tokens_path)?;

        let dir_w = win32::to_wide(&dir.to_string_lossy());
        let dll_w = win32::to_wide(&dll_path.to_string_lossy());
        let model_w = win32::to_wide(&model_path.to_string_lossy());

        unsafe {
            let _ = SetDllDirectoryW(dir_w.as_ptr());
            let hmod = LoadLibraryW(dll_w.as_ptr());
            let _ = SetDllDirectoryW(null());
            if hmod == 0 {
                return Err(format!("无法加载 {}", dll_path.display()));
            }
            let mut ort = OrtVtable { hmod, api: null() };
            let get_base_ptr = GetProcAddress(hmod, b"OrtGetApiBase\0".as_ptr());
            if get_base_ptr.is_null() {
                return Err("onnxruntime.dll 缺少 OrtGetApiBase".to_string());
            }
            let get_base: unsafe extern "system" fn() -> *const OrtApiBase =
                std::mem::transmute(get_base_ptr);
            let base = get_base();
            if base.is_null() {
                return Err("OrtGetApiBase 返回空指针".to_string());
            }
            let api = ((*base).get_api)(ORT_API_VERSION_REQ);
            if api.is_null() {
                return Err("onnxruntime.dll 不支持 ORT API v17".to_string());
            }
            ort.api = api;

            let create_env: unsafe extern "system" fn(
                c_int,
                *const c_char,
                *mut *mut c_void,
            ) -> *mut c_void = std::mem::transmute(ort.slot(IDX_CREATE_ENV));
            let mut env: *mut c_void = null_mut();
            ort.check_status(create_env(
                ORT_LOGGING_LEVEL_ERROR,
                b"RustKvmAsr\0".as_ptr().cast::<c_char>(),
                &mut env,
            ))?;

            let create_opts: unsafe extern "system" fn(*mut *mut c_void) -> *mut c_void =
                std::mem::transmute(ort.slot(IDX_CREATE_SESSION_OPTIONS));
            let set_threads: unsafe extern "system" fn(*mut c_void, c_int) -> *mut c_void =
                std::mem::transmute(ort.slot(IDX_SET_INTRA_OP_THREADS));
            let set_opt: unsafe extern "system" fn(*mut c_void, c_int) -> *mut c_void =
                std::mem::transmute(ort.slot(IDX_SET_GRAPH_OPT_LEVEL));
            let rel_opts: unsafe extern "system" fn(*mut c_void) =
                std::mem::transmute(ort.slot(IDX_RELEASE_SESSION_OPTIONS));

            let mut opts: *mut c_void = null_mut();
            ort.check_status(create_opts(&mut opts))?;
            let threads = std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 6) as c_int)
                .unwrap_or(4);
            let _ = ort.check_status(set_threads(opts, threads));
            let _ = ort.check_status(set_opt(opts, ORT_ENABLE_ALL));

            let create_sess: unsafe extern "system" fn(
                *const c_void,
                *const u16,
                *const c_void,
                *mut *mut c_void,
            ) -> *mut c_void = std::mem::transmute(ort.slot(IDX_CREATE_SESSION));
            let mut session: *mut c_void = null_mut();
            let sess_res = ort.check_status(create_sess(env, model_w.as_ptr(), opts, &mut session));
            rel_opts(opts);
            sess_res?;

            let create_mem: unsafe extern "system" fn(
                c_int,
                c_int,
                *mut *mut c_void,
            ) -> *mut c_void = std::mem::transmute(ort.slot(IDX_CREATE_CPU_MEMORY_INFO));
            let mut mem_info: *mut c_void = null_mut();
            ort.check_status(create_mem(
                ORT_ALLOCATOR_ARENA,
                ORT_MEM_TYPE_DEFAULT,
                &mut mem_info,
            ))?;

            // Load embedded CMVN vectors (`neg_mean`, `inv_stddev`) directly from ONNX metadata
            let get_meta: unsafe extern "system" fn(
                *const c_void,
                *mut *mut c_void,
            ) -> *mut c_void = std::mem::transmute(ort.slot(IDX_SESSION_GET_METADATA));
            let get_alloc: unsafe extern "system" fn(*mut *mut c_void) -> *mut c_void =
                std::mem::transmute(ort.slot(IDX_GET_ALLOCATOR_DEFAULT));
            let rel_meta: unsafe extern "system" fn(*mut c_void) =
                std::mem::transmute(ort.slot(IDX_RELEASE_METADATA));

            let mut meta: *mut c_void = null_mut();
            let mut alloc: *mut c_void = null_mut();
            ort.check_status(get_meta(session, &mut meta))?;
            ort.check_status(get_alloc(&mut alloc))?;
            let mean_res = lookup_metadata_str(&ort, meta, alloc, "neg_mean");
            let std_res = lookup_metadata_str(&ort, meta, alloc, "inv_stddev");
            rel_meta(meta);
            let neg_mean = parse_560_floats(&mean_res?)?;
            let inv_stddev = parse_560_floats(&std_res?)?;

            Ok(Self {
                ort,
                env,
                session,
                mem_info,
                frontend: FbankFrontend::new(),
                neg_mean,
                inv_stddev,
                tokens,
            })
        }
    }

    fn transcribe_pcm16(&self, pcm_i16: &[i16]) -> Result<String, String> {
        let (mut feats, t_lfr) =
            self.frontend
                .compute_features(pcm_i16, &self.neg_mean, &self.inv_stddev);
        if t_lfr == 0 {
            return Ok(String::new());
        }

        let mut x_len: [i32; 1] = [t_lfr as i32];
        let mut lang: [i32; 1] = [3]; // 3 = zh (handles Chinese + mixed English cleanly, prevents ja/ko/en hallucinations)
        let mut text_norm: [i32; 1] = [14]; // 14 = with_itn (punctuation + numbers)

        let shape_x: [i64; 3] = [1, t_lfr as i64, FEAT_DIM as i64];
        let shape_1: [i64; 1] = [1];

        unsafe {
            let mk_tensor: unsafe extern "system" fn(
                *const c_void,
                *mut c_void,
                usize,
                *const i64,
                usize,
                c_int,
                *mut *mut c_void,
            ) -> *mut c_void = std::mem::transmute(self.ort.slot(IDX_CREATE_TENSOR_WITH_DATA));
            let rel_val: unsafe extern "system" fn(*mut c_void) =
                std::mem::transmute(self.ort.slot(IDX_RELEASE_VALUE));

            let mut v_x: *mut c_void = null_mut();
            let mut v_len: *mut c_void = null_mut();
            let mut v_lang: *mut c_void = null_mut();
            let mut v_tn: *mut c_void = null_mut();

            self.ort.check_status(mk_tensor(
                self.mem_info,
                feats.as_mut_ptr().cast::<c_void>(),
                feats.len() * std::mem::size_of::<f32>(),
                shape_x.as_ptr(),
                shape_x.len(),
                ONNX_TENSOR_FLOAT,
                &mut v_x,
            ))?;
            self.ort.check_status(mk_tensor(
                self.mem_info,
                x_len.as_mut_ptr().cast::<c_void>(),
                std::mem::size_of::<i32>(),
                shape_1.as_ptr(),
                1,
                ONNX_TENSOR_INT32,
                &mut v_len,
            ))?;
            self.ort.check_status(mk_tensor(
                self.mem_info,
                lang.as_mut_ptr().cast::<c_void>(),
                std::mem::size_of::<i32>(),
                shape_1.as_ptr(),
                1,
                ONNX_TENSOR_INT32,
                &mut v_lang,
            ))?;
            self.ort.check_status(mk_tensor(
                self.mem_info,
                text_norm.as_mut_ptr().cast::<c_void>(),
                std::mem::size_of::<i32>(),
                shape_1.as_ptr(),
                1,
                ONNX_TENSOR_INT32,
                &mut v_tn,
            ))?;

            let in_names: [*const c_char; 4] = [
                b"x\0".as_ptr().cast::<c_char>(),
                b"x_length\0".as_ptr().cast::<c_char>(),
                b"language\0".as_ptr().cast::<c_char>(),
                b"text_norm\0".as_ptr().cast::<c_char>(),
            ];
            let in_vals: [*const c_void; 4] = [v_x, v_len, v_lang, v_tn];
            let out_names: [*const c_char; 1] = [b"logits\0".as_ptr().cast::<c_char>()];
            let mut out_vals: [*mut c_void; 1] = [null_mut()];

            let run_fn: unsafe extern "system" fn(
                *mut c_void,
                *const c_void,
                *const *const c_char,
                *const *const c_void,
                usize,
                *const *const c_char,
                usize,
                *mut *mut c_void,
            ) -> *mut c_void = std::mem::transmute(self.ort.slot(IDX_RUN));

            let run_res = self.ort.check_status(run_fn(
                self.session,
                null(),
                in_names.as_ptr(),
                in_vals.as_ptr(),
                4,
                out_names.as_ptr(),
                1,
                out_vals.as_mut_ptr(),
            ));

            rel_val(v_x);
            rel_val(v_len);
            rel_val(v_lang);
            rel_val(v_tn);
            run_res?;

            let v_out = out_vals[0];
            if v_out.is_null() {
                return Err("ONNX 输出 logits 为空".to_string());
            }

            let get_info: unsafe extern "system" fn(*const c_void, *mut *mut c_void) -> *mut c_void =
                std::mem::transmute(self.ort.slot(IDX_GET_TENSOR_TYPE_AND_SHAPE));
            let get_ndims: unsafe extern "system" fn(*const c_void, *mut usize) -> *mut c_void =
                std::mem::transmute(self.ort.slot(IDX_GET_DIMENSIONS_COUNT));
            let get_dims: unsafe extern "system" fn(*const c_void, *mut i64, usize) -> *mut c_void =
                std::mem::transmute(self.ort.slot(IDX_GET_DIMENSIONS));
            let rel_info: unsafe extern "system" fn(*mut c_void) =
                std::mem::transmute(self.ort.slot(IDX_RELEASE_TENSOR_INFO));
            let get_data: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> *mut c_void =
                std::mem::transmute(self.ort.slot(IDX_GET_TENSOR_MUTABLE_DATA));

            let mut info: *mut c_void = null_mut();
            self.ort.check_status(get_info(v_out, &mut info))?;
            let mut ndims: usize = 0;
            let _ = self.ort.check_status(get_ndims(info, &mut ndims));
            let mut dims = vec![0i64; ndims];
            if ndims > 0 {
                let _ = self.ort.check_status(get_dims(info, dims.as_mut_ptr(), ndims));
            }
            rel_info(info);

            let mut data_ptr: *mut c_void = null_mut();
            let data_res = self.ort.check_status(get_data(v_out, &mut data_ptr));
            if let Err(e) = data_res {
                rel_val(v_out);
                return Err(e);
            }

            let text = if dims.len() == 3 && dims[1] > 4 && dims[2] > 0 && !data_ptr.is_null() {
                let steps = dims[1] as usize;
                let vocab = dims[2] as usize;
                let logits = std::slice::from_raw_parts(data_ptr.cast::<f32>(), steps * vocab);
                decode_sensevoice_ctc(logits, steps, vocab, &self.tokens)
            } else {
                String::new()
            };

            rel_val(v_out);
            Ok(text)
        }
    }
}

fn argmax_row(row: &[f32]) -> usize {
    let mut best_id = 0usize;
    let mut best_val = f32::NEG_INFINITY;
    for (i, &v) in row.iter().enumerate() {
        if v > best_val {
            best_val = v;
            best_id = i;
        }
    }
    best_id
}

fn decode_sensevoice_ctc(logits: &[f32], steps: usize, vocab: usize, tokens: &[String]) -> String {
    // Check SenseVoice's own prefix predictions (t=0: lang, t=2: audio event) to reject non-speech.
    if steps >= 4 {
        let lang_id = argmax_row(&logits[0..vocab]);
        let event_id = argmax_row(&logits[2 * vocab..3 * vocab]);
        if let Some(lt) = tokens.get(lang_id)
            && lt.eq_ignore_ascii_case("<|nospeech|>")
        {
            return String::new();
        }
        if let Some(et) = tokens.get(event_id)
            && et.eq_ignore_ascii_case("<|nospeech|>")
        {
            return String::new();
        }
    }

    let mut prev_id: usize = 0;
    let mut raw = String::new();
    // Frames 0..4 hold SenseVoice language/emotion/event/itn prefix tags; decode speech from frame 4.
    for t in 4..steps {
        let row = &logits[t * vocab..(t + 1) * vocab];
        let best_id = argmax_row(row);
        if best_id != 0 && best_id != prev_id && best_id < tokens.len() {
            let tok = &tokens[best_id];
            if !(tok.starts_with("<|") && tok.ends_with("|>"))
                && tok != "<unk>"
                && tok != "<s>"
                && tok != "</s>"
            {
                raw.push_str(tok);
            }
        }
        prev_id = best_id;
    }
    let cleaned = clean_sentencepiece_zh_en(&raw);
    // Strip SenseVoice's automatic trailing period ("。" / ".") while keeping internal punctuation & "?" / "!"
    let trimmed = cleaned.trim_end_matches(['。', '.', '，', ',']).trim().to_string();
    // Reject punctuation-only / symbol-only hallucinations (e.g. ".", "。", "...")
    if !trimmed
        .chars()
        .any(|c| c.is_alphanumeric() || is_cjk_ideograph(c))
    {
        return String::new();
    }
    trimmed
}

fn is_cjk_ideograph(c: char) -> bool {
    matches!(c as u32, 0x4E00..=0x9FFF | 0x3400..=0x4DBF)
}

fn is_cjk(c: char) -> bool {
    matches!(c as u32,
        0x4E00..=0x9FFF | 0x3400..=0x4DBF | 0x3000..=0x303F | 0xFF00..=0xFFEF
    )
}

fn clean_sentencepiece_zh_en(raw: &str) -> String {
    let spaced = raw.replace('\u{2581}', " ");
    let chars: Vec<char> = spaced.chars().collect();
    let mut out = String::with_capacity(spaced.len());
    for (i, &c) in chars.iter().enumerate() {
        if c == ' ' {
            let prev = if i > 0 { Some(chars[i - 1]) } else { None };
            let next = chars.get(i + 1).copied();
            // Drop spaces inserted between CJK characters while keeping English word spaces!
            if prev.is_some_and(is_cjk) || next.is_some_and(is_cjk) {
                continue;
            }
            if out.ends_with(' ') || out.is_empty() {
                continue;
            }
        }
        out.push(c);
    }
    out.trim().to_string()
}

static ENGINE: Mutex<Option<SenseVoiceEngine>> = Mutex::new(None);
static PREWARMING: AtomicBool = AtomicBool::new(false);
static ASR_INSTALLED_CACHE: AtomicU8 = AtomicU8::new(0); // 0=unknown, 1=not_installed, 2=installed
static DOWNLOAD_ACTIVE: AtomicBool = AtomicBool::new(false);
static DOWNLOAD_CANCEL: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Default)]
pub struct AsrPackSnapshot {
    pub installed: bool,
    pub downloading: bool,
    pub percent: u8,
    pub downloaded_mb: u32,
    pub total_mb: u32,
    pub installed_mb: u32,
    pub stage: String,
    pub error: String,
}

static PACK_STATE: Mutex<AsrPackSnapshot> = Mutex::new(AsrPackSnapshot {
    installed: false,
    downloading: false,
    percent: 0,
    downloaded_mb: 0,
    total_mb: 241,
    installed_mb: 0,
    stage: String::new(),
    error: String::new(),
});

/// Refresh cached disk installation status and installed byte size.
pub fn refresh_installed_cache() -> bool {
    let dir = asr_target_dir();
    let installed = dir_has_valid_pack(&dir);
    let installed_mb = if installed {
        ((dir_total_bytes(&dir) + 524_288) / 1_048_576) as u32
    } else {
        0
    };
    ASR_INSTALLED_CACHE.store(if installed { 2 } else { 1 }, Ordering::Release);
    if let Ok(mut st) = PACK_STATE.lock() {
        st.installed = installed;
        st.installed_mb = installed_mb;
    }
    installed
}

/// Lock-free fast check (used by mobile 250 ms status loop).
pub fn is_pack_installed() -> bool {
    match ASR_INSTALLED_CACHE.load(Ordering::Acquire) {
        2 => true,
        1 => false,
        _ => refresh_installed_cache(),
    }
}

pub fn get_pack_snapshot() -> AsrPackSnapshot {
    if ASR_INSTALLED_CACHE.load(Ordering::Acquire) == 0 {
        let _ = refresh_installed_cache();
    }
    PACK_STATE
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

/// Unload the warm ONNX session and call `FreeLibrary(onnxruntime.dll)` so the DLL can be deleted cleanly.
pub fn unload_engine() {
    if let Ok(mut guard) = ENGINE.lock() {
        *guard = None;
    }
}

/// Warm up the SenseVoice ONNX model in the background only when PC offline voice mode is active
/// and the optional on-demand voice pack is installed.
pub fn prewarm_async() {
    if config::current_voice_asr_mode() != VoiceAsrMode::Pc || !is_pack_installed() {
        return;
    }
    if let Ok(g) = ENGINE.lock()
        && g.is_some()
    {
        return;
    }
    if PREWARMING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("asr-prewarm".into())
        .spawn(|| {
            let loaded = SenseVoiceEngine::load();
            if let Ok(engine) = loaded
                && let Ok(mut guard) = ENGINE.lock()
                && guard.is_none()
            {
                *guard = Some(engine);
            }
            PREWARMING.store(false, Ordering::Release);
        });
    if spawned.is_err() {
        PREWARMING.store(false, Ordering::Release);
    }
}

fn system_tool_path(exe_name: &str) -> PathBuf {
    let sys = PathBuf::from(r"C:\Windows\System32").join(exe_name);
    if sys.is_file() {
        sys
    } else {
        PathBuf::from(exe_name)
    }
}

fn update_download_progress(stage: &str, base_bytes: u64, cur_part_bytes: u64) {
    let done = base_bytes.saturating_add(cur_part_bytes).min(TOTAL_DOWNLOAD_BYTES);
    let pct = ((done.saturating_mul(98)) / TOTAL_DOWNLOAD_BYTES).min(98) as u8;
    let dl_mb = (done / 1_048_576) as u32;
    let tot_mb = ((TOTAL_DOWNLOAD_BYTES + 524_288) / 1_048_576) as u32;
    if let Ok(mut st) = PACK_STATE.lock() {
        st.downloading = true;
        st.percent = pct;
        st.downloaded_mb = dl_mb;
        st.total_mb = tot_mb;
        st.stage = stage.to_string();
        st.error.clear();
    }
    crate::gui::notify_asr_ui_refresh(None);
}

fn download_file_with_fallback(
    urls: &[&str],
    dst: &Path,
    stage: &str,
    base_bytes: u64,
    min_bytes: u64,
) -> Result<(), String> {
    let curl = system_tool_path("curl.exe");
    let mut last_err = String::new();
    for (idx, url) in urls.iter().enumerate() {
        if DOWNLOAD_CANCEL.load(Ordering::Acquire) {
            return Err("__CANCELLED__".to_string());
        }
        let _ = fs::remove_file(dst);
        let mut child = Command::new(&curl)
            .args([
                "-fSL",
                "--connect-timeout",
                "15",
                "--speed-time",
                "30",
                "--speed-limit",
                "1024",
                "--retry",
                "1",
                "-o",
            ])
            .arg(dst)
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("无法启动 curl.exe: {e}"))?;

        let mut last_notify = Instant::now() - Duration::from_secs(1);
        loop {
            if DOWNLOAD_CANCEL.load(Ordering::Acquire) {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(dst);
                return Err("__CANCELLED__".to_string());
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    if status.success() {
                        let size = fs::metadata(dst).map(|m| m.len()).unwrap_or(0);
                        if size >= min_bytes {
                            update_download_progress(stage, base_bytes, size);
                            return Ok(());
                        }
                        last_err = format!("文件体积异常 ({size} bytes)");
                    } else {
                        last_err = format!("源 #{} 下载失败 (exit {:?})", idx + 1, status.code());
                    }
                    break;
                }
                Ok(None) => {
                    if last_notify.elapsed() >= Duration::from_millis(250) {
                        let cur = fs::metadata(dst).map(|m| m.len()).unwrap_or(0);
                        update_download_progress(stage, base_bytes, cur);
                        last_notify = Instant::now();
                    }
                    std::thread::sleep(Duration::from_millis(80));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    last_err = format!("等待 curl 失败: {e}");
                    break;
                }
            }
        }
        let _ = fs::remove_file(dst);
    }
    Err(if last_err.is_empty() {
        "所有下载源均不可达".to_string()
    } else {
        last_err
    })
}

fn extract_onnxruntime_from_wheel(whl_path: &Path, stage_dir: &Path) -> Result<(), String> {
    let tar = system_tool_path("tar.exe");
    let out = Command::new(&tar)
        .arg("-xf")
        .arg(whl_path)
        .arg("-C")
        .arg(stage_dir)
        .args([
            "onnxruntime/capi/onnxruntime.dll",
            "onnxruntime/capi/onnxruntime_providers_shared.dll",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("无法启动 tar.exe 解压运行库: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("解压 onnxruntime.dll 失败: {stderr}"));
    }
    let capi = stage_dir.join("onnxruntime").join("capi");
    for name in ["onnxruntime.dll", "onnxruntime_providers_shared.dll"] {
        let src = capi.join(name);
        if src.is_file() {
            let dst = stage_dir.join(name);
            let _ = fs::remove_file(&dst);
            fs::rename(&src, &dst)
                .or_else(|_| fs::copy(&src, &dst).map(|_| ()))
                .map_err(|e| format!("移动 {name} 失败: {e}"))?;
        }
    }
    let _ = fs::remove_dir_all(stage_dir.join("onnxruntime"));
    let _ = fs::remove_file(whl_path);
    if !stage_dir.join("onnxruntime.dll").is_file() {
        return Err("解压后缺少 onnxruntime.dll".to_string());
    }
    Ok(())
}

/// Start on-demand asynchronous download of the optional PC offline SenseVoice pack (~244 MB).
pub fn start_download_pack() -> Result<(), String> {
    if is_pack_installed() {
        return Ok(());
    }
    if DOWNLOAD_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Ok(());
    }
    DOWNLOAD_CANCEL.store(false, Ordering::Release);
    if let Ok(mut st) = PACK_STATE.lock() {
        st.downloading = true;
        st.percent = 0;
        st.downloaded_mb = 0;
        st.total_mb = ((TOTAL_DOWNLOAD_BYTES + 524_288) / 1_048_576) as u32;
        st.stage = "tokens".to_string();
        st.error.clear();
    }
    crate::gui::notify_asr_ui_refresh(None);

    let spawned = std::thread::Builder::new()
        .name("asr-download".into())
        .spawn(|| {
            let target_dir = asr_target_dir();
            let stage_dir = target_dir.with_file_name("asr.downloading");
            let res: Result<(), String> = (|| {
                let _ = fs::remove_dir_all(&stage_dir);
                fs::create_dir_all(&stage_dir).map_err(|e| format!("创建暂存目录失败: {e}"))?;

                // 1. tokens.txt (~0.3 MB)
                let tokens_path = stage_dir.join("tokens.txt");
                download_file_with_fallback(TOKENS_URLS, &tokens_path, "tokens", 0, 100_000)?;
                let tok_sha = auth::sha256_file_hex(&tokens_path)
                    .map_err(|e| format!("校验 tokens.txt 失败: {e}"))?;
                if !tok_sha.eq_ignore_ascii_case(TOKENS_SHA256) {
                    return Err("tokens.txt SHA-256 校验不匹配".to_string());
                }

                // 2. onnxruntime Windows x64 DLL (~12 MB wheel -> extract 2 DLLs)
                let whl_path = stage_dir.join("onnxruntime.whl");
                download_file_with_fallback(
                    RUNTIME_WHL_URLS,
                    &whl_path,
                    "runtime",
                    TOKENS_BYTES,
                    8_000_000,
                )?;
                if DOWNLOAD_CANCEL.load(Ordering::Acquire) {
                    return Err("__CANCELLED__".to_string());
                }
                extract_onnxruntime_from_wheel(&whl_path, &stage_dir)?;

                // 3. SenseVoice-Small int8 ONNX (~228 MB)
                let model_path = stage_dir.join("model.int8.onnx");
                download_file_with_fallback(
                    MODEL_URLS,
                    &model_path,
                    "model",
                    TOKENS_BYTES + RUNTIME_WHL_BYTES,
                    200_000_000,
                )?;

                // 4. Streaming SHA-256 verification + atomic swap into `<exe_dir>\asr`
                if let Ok(mut st) = PACK_STATE.lock() {
                    st.percent = 99;
                    st.stage = "verify".to_string();
                }
                crate::gui::notify_asr_ui_refresh(None);
                let model_sha = auth::sha256_file_hex(&model_path)
                    .map_err(|e| format!("校验 model.int8.onnx 失败: {e}"))?;
                if !model_sha.eq_ignore_ascii_case(MODEL_SHA256) {
                    return Err("model.int8.onnx SHA-256 校验不匹配，请重试".to_string());
                }

                unload_engine();
                if target_dir.exists() {
                    let _ = fs::remove_dir_all(&target_dir);
                }
                if fs::rename(&stage_dir, &target_dir).is_err() {
                    fs::create_dir_all(&target_dir)
                        .map_err(|e| format!("创建 asr 目录失败: {e}"))?;
                    for name in [
                        "onnxruntime.dll",
                        "onnxruntime_providers_shared.dll",
                        "tokens.txt",
                        "model.int8.onnx",
                    ] {
                        let src = stage_dir.join(name);
                        if src.is_file() {
                            fs::copy(&src, target_dir.join(name))
                                .map_err(|e| format!("写入 {name} 失败: {e}"))?;
                        }
                    }
                    let _ = fs::remove_dir_all(&stage_dir);
                }
                Ok(())
            })();

            DOWNLOAD_ACTIVE.store(false, Ordering::Release);
            match res {
                Ok(()) => {
                    let _ = refresh_installed_cache();
                    if let Ok(mut st) = PACK_STATE.lock() {
                        st.downloading = false;
                        st.percent = 100;
                        st.stage.clear();
                        st.error.clear();
                    }
                    if config::current_voice_asr_mode() == VoiceAsrMode::Pc {
                        prewarm_async();
                    }
                    let msg = if is_zh() {
                        "[语音识别] ✓ 电脑离线语音包 (SenseVoice) 下载并校验完成，已就绪。".to_string()
                    } else {
                        "[Voice ASR] ✓ PC offline voice pack (SenseVoice) downloaded and verified.".to_string()
                    };
                    crate::gui::notify_asr_ui_refresh(Some(msg));
                }
                Err(e) if e == "__CANCELLED__" => {
                    let _ = fs::remove_dir_all(&stage_dir);
                    let _ = refresh_installed_cache();
                    if let Ok(mut st) = PACK_STATE.lock() {
                        st.downloading = false;
                        st.percent = 0;
                        st.downloaded_mb = 0;
                        st.stage.clear();
                        st.error.clear();
                    }
                    let msg = if is_zh() {
                        "[语音识别] 已取消离线语音包下载。".to_string()
                    } else {
                        "[Voice ASR] Offline voice pack download cancelled.".to_string()
                    };
                    crate::gui::notify_asr_ui_refresh(Some(msg));
                }
                Err(e) => {
                    let _ = fs::remove_dir_all(&stage_dir);
                    let _ = refresh_installed_cache();
                    if let Ok(mut st) = PACK_STATE.lock() {
                        st.downloading = false;
                        st.percent = 0;
                        st.stage.clear();
                        st.error = e.clone();
                    }
                    let msg = if is_zh() {
                        format!("[语音识别] 离线语音包下载失败: {e}")
                    } else {
                        format!("[Voice ASR] Offline voice pack download failed: {e}")
                    };
                    crate::gui::notify_asr_ui_refresh(Some(msg));
                }
            }
        });
    if let Err(e) = spawned {
        DOWNLOAD_ACTIVE.store(false, Ordering::Release);
        if let Ok(mut st) = PACK_STATE.lock() {
            st.downloading = false;
            st.error = e.to_string();
        }
        return Err(e.to_string());
    }
    Ok(())
}

pub fn cancel_download_pack() {
    if DOWNLOAD_ACTIVE.load(Ordering::Acquire) {
        DOWNLOAD_CANCEL.store(true, Ordering::Release);
    }
}

/// Unload the ONNX DLL and remove `<exe_dir>\asr` to reclaim ~244 MB disk space immediately.
pub fn remove_pack() -> Result<u64, String> {
    if DOWNLOAD_ACTIVE.load(Ordering::Acquire) {
        DOWNLOAD_CANCEL.store(true, Ordering::Release);
        for _ in 0..25 {
            if !DOWNLOAD_ACTIVE.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(Duration::from_millis(80));
        }
    }
    let target_dir = asr_target_dir();
    let stage_dir = target_dir.with_file_name("asr.downloading");
    let freed = dir_total_bytes(&target_dir).saturating_add(dir_total_bytes(&stage_dir));

    unload_engine();
    let _ = fs::remove_dir_all(&stage_dir);
    if target_dir.exists() {
        let mut last_err = String::new();
        for _ in 0..8 {
            match fs::remove_dir_all(&target_dir) {
                Ok(()) => {
                    last_err.clear();
                    break;
                }
                Err(e) => {
                    last_err = e.to_string();
                    std::thread::sleep(Duration::from_millis(120));
                }
            }
        }
        if target_dir.exists() {
            return Err(format!("删除 asr 目录失败: {last_err}"));
        }
    }
    let _ = refresh_installed_cache();
    if let Ok(mut st) = PACK_STATE.lock() {
        st.installed = false;
        st.installed_mb = 0;
        st.downloading = false;
        st.percent = 0;
        st.stage.clear();
        st.error.clear();
    }
    Ok(freed)
}

/// High-pass filter (~85 Hz), speech-activity gate, silence trimming, and gentle AGC.
/// Returns `None` for pure silence, steady ambient/fan noise, or brief thumb-tap clicks so
/// SenseVoice never hallucinates phantom characters when the user holds mic without speaking.
fn preprocess_speech_pcm16(raw: &[i16]) -> Option<Vec<i16>> {
    const VAD_FRAME: usize = 320; // 20 ms @ 16 kHz
    if raw.len() < FRAME_LEN.max(VAD_FRAME * 5) {
        return None;
    }

    // 1. 1st-order high-pass filter (fc ≈ 85 Hz @ 16 kHz) to strip DC offset, 50Hz hum & finger thumps
    let mut hp = Vec::with_capacity(raw.len());
    let mut prev_x = raw[0] as f32;
    let mut prev_y = 0.0f32;
    for &s in raw {
        let x = s as f32;
        let y = 0.967 * (prev_y + x - prev_x);
        hp.push(y);
        prev_x = x;
        prev_y = y;
    }

    // 2. Per-20ms-frame RMS energy & adaptive noise floor
    let n_frames = hp.len() / VAD_FRAME;
    if n_frames < 5 {
        return None;
    }
    let mut frame_rms = Vec::with_capacity(n_frames);
    let mut frame_peak = Vec::with_capacity(n_frames);
    for f in 0..n_frames {
        let slice = &hp[f * VAD_FRAME..(f + 1) * VAD_FRAME];
        let mut sum_sq = 0.0f64;
        let mut pk = 0.0f32;
        for &v in slice {
            let av = v.abs();
            if av > pk {
                pk = av;
            }
            sum_sq += (v as f64) * (v as f64);
        }
        frame_rms.push((sum_sq / (VAD_FRAME as f64)).sqrt() as f32);
        frame_peak.push(pk);
    }

    let mut sorted = frame_rms.clone();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let noise_floor = sorted[n_frames / 10]; // 10th percentile (safe even for continuous fast speech!)
    let p90_rms = sorted[(n_frames * 9) / 10];
    let max_rms = sorted[n_frames - 1];

    // Dynamic threshold: must rise clearly above room noise AND minimum human speech floor
    let speech_thresh = (noise_floor * 2.2).max(260.0).min(900.0);
    let mut active_frames = 0usize;
    let mut first_active = None;
    let mut last_active = 0usize;
    let mut active_peak = 0.0f32;
    for (i, &r) in frame_rms.iter().enumerate() {
        if r >= speech_thresh {
            active_frames += 1;
            if first_active.is_none() {
                first_active = Some(i);
            }
            last_active = i;
            if frame_peak[i] > active_peak {
                active_peak = frame_peak[i];
            }
        }
    }

    // Reject silence, steady ambient/fan noise, and brief single-tap clicks (< 100 ms)
    let first = first_active?;
    if active_frames < 5 || active_peak < 650.0 {
        return None;
    }
    if p90_rms < 280.0 && max_rms < 520.0 {
        return None;
    }
    let snr = max_rms / noise_floor.max(30.0);
    if snr < 1.85 && max_rms < 750.0 {
        return None;
    }

    // 3. Trim dead leading/trailing silence while keeping 180 ms pad on both ends for clean consonants
    let pad_frames = 9usize; // 180 ms
    let start_sample = first.saturating_sub(pad_frames) * VAD_FRAME;
    let end_sample = ((last_active + 1 + pad_frames) * VAD_FRAME).min(hp.len());
    if end_sample <= start_sample || (end_sample - start_sample) < FRAME_LEN {
        return None;
    }

    // 4. Gentle AGC normalization on ORIGINAL unfiltered PCM (never double-pre-emphasize before Kaldi 0.97!)
    let mut raw_peak = 0.0f32;
    for &s in &raw[start_sample..end_sample] {
        let av = (s as f32).abs();
        if av > raw_peak {
            raw_peak = av;
        }
    }
    let gain = if raw_peak > 1.0 && raw_peak < 16000.0 {
        (20000.0 / raw_peak).min(6.0)
    } else {
        1.0
    };
    let mut out = Vec::with_capacity(end_sample - start_sample);
    for &s in &raw[start_sample..end_sample] {
        out.push(((s as f32) * gain).round().clamp(-32768.0, 32767.0) as i16);
    }
    Some(out)
}

/// Transcribe raw 16 kHz, 16-bit signed little-endian mono PCM bytes into punctuated Chinese/English text.
/// Keeps the SenseVoice ONNX session warm in memory across calls (~40-150 ms after first load).
pub fn transcribe_pcm16_le_16k(pcm_bytes: &[u8]) -> Result<String, String> {
    if pcm_bytes.len() < FRAME_LEN * 2 {
        return Ok(String::new());
    }
    let sample_count = pcm_bytes.len() / 2;
    let mut samples = Vec::with_capacity(sample_count);
    for chunk in pcm_bytes.chunks_exact(2) {
        samples.push(i16::from_le_bytes([chunk[0], chunk[1]]));
    }

    let Some(speech) = preprocess_speech_pcm16(&samples) else {
        return Ok(String::new());
    };

    let mut guard = ENGINE
        .lock()
        .map_err(|_| tr("ASR engine lock error", "ASR 引擎锁异常").to_string())?;
    if guard.is_none() {
        if !is_pack_installed() {
            return Err(tr(
                "PC offline voice pack not installed — download it in Settings > Security & Remote, or switch to Phone System Speech",
                "电脑未安装离线语音包，请在设置「安全与手机远程」按需下载，或切换为手机系统语音",
            )
            .to_string());
        }
        let engine = SenseVoiceEngine::load()?;
        *guard = Some(engine);
    }
    guard
        .as_ref()
        .ok_or_else(|| tr("ASR engine unavailable", "ASR 引擎不可用").to_string())?
        .transcribe_pcm16(&speech)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clean_sentencepiece_zh_en_spacing() {
        assert_eq!(
            clean_sentencepiece_zh_en("\u{2581}你好\u{2581}，\u{2581}open\u{2581}Chrome\u{2581}浏览器"),
            "你好，open Chrome浏览器"
        );
    }

    #[test]
    fn test_silence_hiss_and_hum_rejected_without_hallucination() {
        // 1. Pure digital silence (2 seconds)
        let zeros = vec![0u8; 16000 * 2 * 2];
        assert_eq!(transcribe_pcm16_le_16k(&zeros).unwrap(), "");

        // 2. Ambient mic hiss (pseudo-random noise around RMS ~ 120)
        let mut seed: u64 = 0x1234_5678_9abc_def0;
        let mut hiss = Vec::with_capacity(16000 * 2 * 2);
        for _ in 0..32000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let n = ((seed >> 33) as i32 % 320) - 160;
            hiss.extend_from_slice(&(n as i16).to_le_bytes());
        }
        assert_eq!(transcribe_pcm16_le_16k(&hiss).unwrap(), "");

        // 3. 50Hz AC hum + hiss
        let mut hum = Vec::with_capacity(16000 * 2 * 2);
        for i in 0..32000 {
            let s = (220.0 * (2.0 * std::f32::consts::PI * 50.0 * (i as f32) / 16000.0).sin()) as i16;
            hum.extend_from_slice(&s.to_le_bytes());
        }
        assert_eq!(transcribe_pcm16_le_16k(&hum).unwrap(), "");

        // 4. Single 30ms thumb-tap click in silence
        let mut click = vec![0i16; 32000];
        for s in &mut click[1000..1480] {
            *s = 1200;
        }
        assert!(preprocess_speech_pcm16(&click).is_none());
    }

    #[test]
    fn test_sensevoice_real_chinese_wav_if_installed() {
        if find_asr_dir().is_none() {
            return;
        }
        let wav_path = std::env::var_os("RUST_KVM_TEST_WAV")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("target")
                    .join("test_zh.wav")
            });
        if !wav_path.is_file() {
            return;
        }
        let bytes = fs::read(&wav_path).expect("read test_zh.wav");
        // Parse standard RIFF WAV to extract sample rate & PCM payload, resampling to 16kHz if needed
        let sample_rate = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let channels = u16::from_le_bytes([bytes[22], bytes[23]]) as usize;
        let data_pos = bytes
            .windows(4)
            .position(|w| w == b"data")
            .expect("data chunk")
            + 8;
        let raw = &bytes[data_pos..];
        let mut mono = Vec::new();
        for frame in raw.chunks_exact(2 * channels) {
            mono.push(i16::from_le_bytes([frame[0], frame[1]]));
        }
        // Simple linear resample to 16kHz
        let out_len = ((mono.len() as f64) * 16000.0 / (sample_rate as f64)) as usize;
        let mut pcm16 = Vec::with_capacity(out_len * 2);
        for i in 0..out_len {
            let pos = (i as f64) * (sample_rate as f64) / 16000.0;
            let idx = (pos as usize).min(mono.len() - 1);
            pcm16.extend_from_slice(&mono[idx].to_le_bytes());
        }

        let t0 = std::time::Instant::now();
        let text = transcribe_pcm16_le_16k(&pcm16).expect("SenseVoice transcribe");
        let ms = t0.elapsed().as_millis();
        eprintln!("[ASR Test] ({ms} ms) => {text}");
        assert!(!text.ends_with('。') && !text.ends_with('.'), "must not have trailing period: {text}");
        assert!(
            text.contains("微信") || text.contains("文件") || text.contains("语音"),
            "unexpected transcription: {text}"
        );
    }
}
