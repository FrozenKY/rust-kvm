//! Zero-dependency `#![no_std]` Native ARM64 Rust Core for RustKVM Android APK.
//!
//! Provides JNI functions for `com.rustkvm.mobile.RustCore`:
//! - Streaming SHA-256 & HMAC-SHA256 challenge-response auth (exact wire match with Windows Server).
//! - Fast ARM64 H.264 Annex-B SPS/PPS/IDR extraction for Android hardware `MediaCodec`.
//! - Binary fast-path input packet encoders (`0x10..0x15`) & adaptive trackpad acceleration.

#![cfg_attr(not(test), no_std)]

use core::ffi::c_void;
use core::slice;

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    let d = dst.cast::<u8>();
    let s = src.cast::<u8>();
    let mut i = 0;
    while i < n {
        unsafe { core::ptr::write_volatile(d.add(i), *s.add(i)) };
        i += 1;
    }
    dst
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(dst: *mut c_void, c: i32, n: usize) -> *mut c_void {
    let d = dst.cast::<u8>();
    let b = c as u8;
    let mut i = 0;
    while i < n {
        unsafe { core::ptr::write_volatile(d.add(i), b) };
        i += 1;
    }
    dst
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memmove(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    let d = dst.cast::<u8>();
    let s = src.cast::<u8>();
    if (d as usize) < (s as usize) {
        let mut i = 0;
        while i < n {
            unsafe { core::ptr::write_volatile(d.add(i), *s.add(i)) };
            i += 1;
        }
    } else if (d as usize) > (s as usize) {
        let mut i = n;
        while i > 0 {
            i -= 1;
            unsafe { core::ptr::write_volatile(d.add(i), *s.add(i)) };
        }
    }
    dst
}

// ---- Exact JNI C ABI bindings (verified against JDK jni.h) ----

type JniEnv = *const *const *const c_void;
type JObject = *mut c_void;
type JByteArray = *mut c_void;
type JString = *mut c_void;
type JSize = i32;
type JBoolean = u8;

const JNI_ABORT: i32 = 2;

const IDX_NEW_STRING_UTF: usize = 167;
const IDX_GET_ARRAY_LENGTH: usize = 171;
const IDX_NEW_BYTE_ARRAY: usize = 176;
const IDX_GET_BYTE_ARRAY_ELEMENTS: usize = 184;
const IDX_RELEASE_BYTE_ARRAY_ELEMENTS: usize = 192;
const IDX_SET_BYTE_ARRAY_REGION: usize = 208;

#[inline(always)]
unsafe fn jni_fn(env: JniEnv, index: usize) -> *const c_void {
    unsafe { *(*env).add(index) }
}

unsafe fn jni_new_string_utf(env: JniEnv, cstr: *const u8) -> JString {
    unsafe {
        let f: unsafe extern "C" fn(JniEnv, *const u8) -> JString =
            core::mem::transmute(jni_fn(env, IDX_NEW_STRING_UTF));
        f(env, cstr)
    }
}

unsafe fn jni_get_array_len(env: JniEnv, arr: JByteArray) -> usize {
    if arr.is_null() {
        return 0;
    }
    unsafe {
        let f: unsafe extern "C" fn(JniEnv, JByteArray) -> JSize =
            core::mem::transmute(jni_fn(env, IDX_GET_ARRAY_LENGTH));
        let len = f(env, arr);
        if len > 0 { len as usize } else { 0 }
    }
}

unsafe fn jni_new_byte_array_from_slice(env: JniEnv, data: &[u8]) -> JByteArray {
    unsafe {
        let new_arr: unsafe extern "C" fn(JniEnv, JSize) -> JByteArray =
            core::mem::transmute(jni_fn(env, IDX_NEW_BYTE_ARRAY));
        let arr = new_arr(env, data.len() as JSize);
        if arr.is_null() || data.is_empty() {
            return arr;
        }
        let set_reg: unsafe extern "C" fn(JniEnv, JByteArray, JSize, JSize, *const i8) =
            core::mem::transmute(jni_fn(env, IDX_SET_BYTE_ARRAY_REGION));
        set_reg(env, arr, 0, data.len() as JSize, data.as_ptr().cast::<i8>());
        arr
    }
}

unsafe fn jni_with_byte_slice<R, F: FnOnce(&[u8]) -> R>(
    env: JniEnv,
    arr: JByteArray,
    f: F,
) -> R {
    if arr.is_null() {
        return f(&[]);
    }
    unsafe {
        let len = jni_get_array_len(env, arr);
        if len == 0 {
            return f(&[]);
        }
        let get_el: unsafe extern "C" fn(JniEnv, JByteArray, *mut JBoolean) -> *mut i8 =
            core::mem::transmute(jni_fn(env, IDX_GET_BYTE_ARRAY_ELEMENTS));
        let rel_el: unsafe extern "C" fn(JniEnv, JByteArray, *mut i8, i32) =
            core::mem::transmute(jni_fn(env, IDX_RELEASE_BYTE_ARRAY_ELEMENTS));
        let ptr = get_el(env, arr, core::ptr::null_mut());
        if ptr.is_null() {
            return f(&[]);
        }
        let s = slice::from_raw_parts(ptr.cast::<u8>(), len);
        let res = f(s);
        rel_el(env, arr, ptr, JNI_ABORT);
        res
    }
}

// ---- Streaming Stack-Only SHA-256 & HMAC-SHA256 (0 Heap Allocation!) ----

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        let mut i = 0;
        while i < 16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
            i += 1;
        }
        while i < 64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
            i += 1;
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = self.h;
        let mut r = 0;
        while r < 64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[r])
                .wrapping_add(w[r]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
            r += 1;
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(hh);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = if data.len() < need { data.len() } else { need };
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                self.compress(&blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            self.compress(&blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            let mut i = self.buf_len;
            while i < 64 {
                self.buf[i] = 0;
                i += 1;
            }
            let blk = self.buf;
            self.compress(&blk);
            self.buf_len = 0;
        }
        let mut i = self.buf_len;
        while i < 56 {
            self.buf[i] = 0;
            i += 1;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buf;
        self.compress(&blk);

        let mut out = [0u8; 32];
        let mut j = 0;
        while j < 8 {
            out[j * 4..j * 4 + 4].copy_from_slice(&self.h[j].to_be_bytes());
            j += 1;
        }
        out
    }
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut kb = [0u8; 64];
    if key.len() > 64 {
        let mut s = Sha256::new();
        s.update(key);
        let hashed = s.finalize();
        kb[..32].copy_from_slice(&hashed);
    } else {
        kb[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        ipad[i] = kb[i] ^ 0x36;
        opad[i] = kb[i] ^ 0x5c;
        i += 1;
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

fn hex_encode_32(src: &[u8; 32], out: &mut [u8; 65]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut i = 0;
    while i < 32 {
        out[i * 2] = HEX[(src[i] >> 4) as usize];
        out[i * 2 + 1] = HEX[(src[i] & 0x0F) as usize];
        i += 1;
    }
    out[64] = 0;
}

// ---- Fast ARM64 H.264 Annex-B SPS/PPS/IDR Extractor for Android MediaCodec ----

fn find_start_code(data: &[u8], from: usize) -> Option<(usize, usize)> {
    let n = data.len();
    let mut i = from;
    while i + 2 < n {
        if data[i] == 0 && data[i + 1] == 0 {
            if data[i + 2] == 1 {
                return Some((i, 3));
            }
            if i + 3 < n && data[i + 2] == 0 && data[i + 3] == 1 {
                return Some((i, 4));
            }
        }
        i += 1;
    }
    None
}

/// Extract SPS (NAL 7), PPS (NAL 8), and IDR flag (NAL 5) from an H.264 Annex-B access unit.
/// Output format in `out`:
/// `[has_sps_pps: u8][has_idr: u8][sps_len: u16 LE][pps_len: u16 LE][00 00 00 01 + sps][00 00 00 01 + pps]`
/// Returns exact bytes written to `out`.
pub fn parse_annex_b_csd(data: &[u8], out: &mut [u8; 1024]) -> usize {
    let mut sps: Option<(usize, usize)> = None;
    let mut pps: Option<(usize, usize)> = None;
    let mut has_idr = false;

    let mut cur = find_start_code(data, 0);
    while let Some((sc_pos, sc_len)) = cur {
        let start = sc_pos + sc_len;
        let next = find_start_code(data, start);
        let end = match next {
            Some((np, _)) => np,
            None => data.len(),
        };
        if end > start {
            let ntype = data[start] & 0x1F;
            if ntype == 7 && sps.is_none() {
                sps = Some((start, end));
            } else if ntype == 8 && pps.is_none() {
                pps = Some((start, end));
            } else if ntype == 5 {
                has_idr = true;
            }
        }
        cur = next;
    }

    out[0] = 0;
    out[1] = u8::from(has_idr);
    out[2] = 0;
    out[3] = 0;
    out[4] = 0;
    out[5] = 0;

    if let (Some((s0, s1)), Some((p0, p1))) = (sps, pps) {
        let sl = (s1 - s0) + 4;
        let pl = (p1 - p0) + 4;
        if 6 + sl + pl <= out.len() {
            out[0] = 1;
            let sl_b = (sl as u16).to_le_bytes();
            let pl_b = (pl as u16).to_le_bytes();
            out[2] = sl_b[0];
            out[3] = sl_b[1];
            out[4] = pl_b[0];
            out[5] = pl_b[1];
            out[6..10].copy_from_slice(&[0, 0, 0, 1]);
            out[10..10 + (s1 - s0)].copy_from_slice(&data[s0..s1]);
            let po = 6 + sl;
            out[po..po + 4].copy_from_slice(&[0, 0, 0, 1]);
            out[po + 4..po + 4 + (p1 - p0)].copy_from_slice(&data[p0..p1]);
            return po + pl;
        }
    }
    6
}

/// Adaptive nonlinear trackpad acceleration curve (matches desktop mouse feel across 4K screens).
pub fn trackpad_accel(dx: f32, dy: f32, sensitivity: f32) -> (i32, i32) {
    let dist_sq = dx * dx + dy * dy;
    let gain = if dist_sq < 9.0 {
        1.15
    } else if dist_sq < 144.0 {
        1.95
    } else if dist_sq < 625.0 {
        2.85
    } else {
        3.60
    } * sensitivity;
    let rx = (dx * gain) as i32;
    let ry = (dy * gain) as i32;
    (rx.clamp(-32767, 32767), ry.clamp(-32767, 32767))
}

// ---- Exported JNI Entry Points for com.rustkvm.mobile.RustCore ----

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_rustkvm_mobile_RustCore_nativeVersion(
    env: JniEnv,
    _cls: JObject,
) -> JString {
    unsafe { jni_new_string_utf(env, b"RustKVM ARM64 Core v0.40.1\0".as_ptr()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_rustkvm_mobile_RustCore_nativeHmacSha256Hex(
    env: JniEnv,
    _cls: JObject,
    secret_arr: JByteArray,
    msg_arr: JByteArray,
) -> JString {
    unsafe {
        let mut hex = [0u8; 65];
        jni_with_byte_slice(env, secret_arr, |secret| {
            jni_with_byte_slice(env, msg_arr, |msg| {
                let mac = hmac_sha256(secret, msg);
                hex_encode_32(&mac, &mut hex);
            });
        });
        jni_new_string_utf(env, hex.as_ptr())
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_rustkvm_mobile_RustCore_nativeParseAnnexB(
    env: JniEnv,
    _cls: JObject,
    annex_b: JByteArray,
) -> JByteArray {
    unsafe {
        let mut out = [0u8; 1024];
        let written = jni_with_byte_slice(env, annex_b, |data| parse_annex_b_csd(data, &mut out));
        jni_new_byte_array_from_slice(env, &out[..written])
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_rustkvm_mobile_RustCore_nativePackMouseRel(
    env: JniEnv,
    _cls: JObject,
    dx: i32,
    dy: i32,
) -> JByteArray {
    let bx = (dx.clamp(i16::MIN as i32, i16::MAX as i32) as i16).to_le_bytes();
    let by = (dy.clamp(i16::MIN as i32, i16::MAX as i32) as i16).to_le_bytes();
    let pkt = [0x10u8, bx[0], bx[1], by[0], by[1]];
    unsafe { jni_new_byte_array_from_slice(env, &pkt) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_rustkvm_mobile_RustCore_nativePackMouseAbs(
    env: JniEnv,
    _cls: JObject,
    nx: i32,
    ny: i32,
) -> JByteArray {
    let bx = (nx.clamp(0, 65535) as u16).to_le_bytes();
    let by = (ny.clamp(0, 65535) as u16).to_le_bytes();
    let pkt = [0x11u8, bx[0], bx[1], by[0], by[1]];
    unsafe { jni_new_byte_array_from_slice(env, &pkt) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_rustkvm_mobile_RustCore_nativePackMouseBtn(
    env: JniEnv,
    _cls: JObject,
    btn: i32,
    down: JBoolean,
) -> JByteArray {
    let pkt = [0x12u8, (btn & 0xFF) as u8, u8::from(down != 0)];
    unsafe { jni_new_byte_array_from_slice(env, &pkt) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_rustkvm_mobile_RustCore_nativePackMouseWheel(
    env: JniEnv,
    _cls: JObject,
    delta: i32,
    horiz: JBoolean,
) -> JByteArray {
    let bd = (delta.clamp(i16::MIN as i32, i16::MAX as i32) as i16).to_le_bytes();
    let pkt = [0x13u8, bd[0], bd[1], u8::from(horiz != 0)];
    unsafe { jni_new_byte_array_from_slice(env, &pkt) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_rustkvm_mobile_RustCore_nativePackKey(
    env: JniEnv,
    _cls: JObject,
    vk: i32,
    down: JBoolean,
    ext: JBoolean,
) -> JByteArray {
    let bv = (vk.clamp(0, 65535) as u16).to_le_bytes();
    let pkt = [0x14u8, bv[0], bv[1], u8::from(down != 0), u8::from(ext != 0)];
    unsafe { jni_new_byte_array_from_slice(env, &pkt) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_rustkvm_mobile_RustCore_nativePackPing(
    env: JniEnv,
    _cls: JObject,
    ts_ms: i64,
) -> JByteArray {
    let bt = (ts_ms as u64).to_le_bytes();
    let pkt = [
        0x15u8, bt[0], bt[1], bt[2], bt[3], bt[4], bt[5], bt[6], bt[7],
    ];
    unsafe { jni_new_byte_array_from_slice(env, &pkt) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_com_rustkvm_mobile_RustCore_nativeTrackpadAccel(
    _env: JniEnv,
    _cls: JObject,
    dx: f32,
    dy: f32,
    sensitivity: f32,
) -> i64 {
    let (rx, ry) = trackpad_accel(dx, dy, sensitivity);
    (((rx as u32) as u64) << 32 | ((ry as u32) as u64)) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hmac_sha256_rfc4231_case2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let mut hex = [0u8; 65];
        hex_encode_32(&mac, &mut hex);
        assert_eq!(
            core::str::from_utf8(&hex[..64]).unwrap(),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn test_parse_annex_b_csd_extracts_sps_pps_idr() {
        let sample: &[u8] = &[
            0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28, // SPS (type 7)
            0, 0, 0, 1, 0x68, 0xEE, 0x3C, 0x80, // PPS (type 8)
            0, 0, 0, 1, 0x65, 0x88, 0x84,       // IDR (type 5)
        ];
        let mut out = [0u8; 1024];
        let n = parse_annex_b_csd(sample, &mut out);
        assert_eq!(out[0], 1); // has_sps_pps
        assert_eq!(out[1], 1); // has_idr
        let sl = u16::from_le_bytes([out[2], out[3]]) as usize;
        let pl = u16::from_le_bytes([out[4], out[5]]) as usize;
        assert_eq!(sl, 8);
        assert_eq!(pl, 8);
        assert_eq!(n, 6 + 8 + 8);
        assert_eq!(&out[6..14], &[0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28]);
        assert_eq!(&out[14..22], &[0, 0, 0, 1, 0x68, 0xEE, 0x3C, 0x80]);
    }
}
