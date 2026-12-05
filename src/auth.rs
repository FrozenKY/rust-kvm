//! Pure-Rust SHA-256, HMAC-SHA256, and fast UDP packet MAC authentication.
//! Zero external crate dependencies for instant builds and tiny binary size.

use std::time::{SystemTime, UNIX_EPOCH};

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

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Streaming SHA-256 hasher (constant memory for multi-hundred-MB model verification).
pub struct Sha256Hasher {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256Hasher {
    pub fn new() -> Self {
        Self {
            h: H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress_block(h: &mut [u32; 8], chunk: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress_block(&mut self.h, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            Self::compress_block(&mut self.h, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            Self::compress_block(&mut self.h, &block);
            self.buf.fill(0);
        } else {
            self.buf[self.buf_len..56].fill(0);
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress_block(&mut self.h, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

pub fn sha256_file_hex(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}"));
    }
    Ok(hex)
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + msg.len());
    for b in key_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 64 + 32];
    for (i, b) in key_block.iter().enumerate() {
        outer[i] = b ^ 0x5c;
    }
    outer[64..].copy_from_slice(&inner_hash);
    sha256(&outer)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Generate 16 bytes of entropy using Windows BCryptGenRandom or high-res timing fallback.
pub fn random_nonce() -> [u8; 16] {
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                h_algorithm: isize,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        let mut buf = [0u8; 16];
        let status = unsafe {
            BCryptGenRandom(0, buf.as_mut_ptr(), buf.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
        };
        if status == 0 {
            return buf;
        }
    }

    // Fallback: SHA-256 over timestamp + pid + stack address
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let mut seed = Vec::with_capacity(32);
    seed.extend_from_slice(&nanos.to_le_bytes());
    seed.extend_from_slice(&pid.to_le_bytes());
    let stack_addr = (&seed as *const Vec<u8>) as usize;
    seed.extend_from_slice(&stack_addr.to_le_bytes());
    let digest = sha256(&seed);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Domain-separated directional session keys derived from the pairing secret and both 128-bit
/// CSPRNG handshake nonces. Stores pre-expanded hardware AES-256-GCM key schedules + GHASH power
/// tables ONCE at handshake so TCP frames and 29-byte UDP mouse packets do ZERO key setup!
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKeys {
    pub c2s_tcp_key: crate::crypto::Aes256GcmKey,
    pub s2c_tcp_key: crate::crypto::Aes256GcmKey,
    pub c2s_tcp_nonce_prefix: [u8; 4],
    pub s2c_tcp_nonce_prefix: [u8; 4],
    pub c2s_udp_key: crate::crypto::Aes256GcmKey,
    pub s2c_udp_key: crate::crypto::Aes256GcmKey,
    pub c2s_udp_salt: [u8; 3],
    pub s2c_udp_salt: [u8; 3],
}

impl SessionKeys {
    #[inline]
    pub fn udp_nonce(salt: &[u8; 3], kind: u8, session_id: u32, seq: u32) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0] = kind;
        n[1..4].copy_from_slice(salt);
        n[4..8].copy_from_slice(&session_id.to_le_bytes());
        n[8..12].copy_from_slice(&seq.to_le_bytes());
        n
    }
}

/// Derive independent directional TCP & UDP AES-256-GCM keys and nonce prefixes (HKDF-style).
pub fn derive_session_keys(
    secret: &str,
    server_nonce: &[u8; 16],
    client_nonce: &[u8; 16],
) -> SessionKeys {
    let mut prk_in = Vec::with_capacity(15 + 32);
    prk_in.extend_from_slice(b"rust-kvm-v4-prk");
    prk_in.extend_from_slice(server_nonce);
    prk_in.extend_from_slice(client_nonce);
    let prk = hmac_sha256(secret.as_bytes(), &prk_in);

    let c2s_tcp_raw = hmac_sha256(&prk, b"c2s-tcp-key\x01");
    let s2c_tcp_raw = hmac_sha256(&prk, b"s2c-tcp-key\x01");
    let c2s_udp_raw = hmac_sha256(&prk, b"c2s-udp-key\x01");
    let s2c_udp_raw = hmac_sha256(&prk, b"s2c-udp-key\x01");
    let salts = hmac_sha256(&prk, b"nonce-salts\x01");

    SessionKeys {
        c2s_tcp_key: crate::crypto::Aes256GcmKey::new(&c2s_tcp_raw),
        s2c_tcp_key: crate::crypto::Aes256GcmKey::new(&s2c_tcp_raw),
        c2s_tcp_nonce_prefix: [salts[0], salts[1], salts[2], salts[3]],
        s2c_tcp_nonce_prefix: [salts[4], salts[5], salts[6], salts[7]],
        c2s_udp_key: crate::crypto::Aes256GcmKey::new(&c2s_udp_raw),
        s2c_udp_key: crate::crypto::Aes256GcmKey::new(&s2c_udp_raw),
        c2s_udp_salt: [salts[8], salts[9], salts[10]],
        s2c_udp_salt: [salts[11], salts[12], salts[13]],
    }
}

/// Discovery fingerprint (8 bytes) so clients only auto-discover servers sharing the same secret
/// without ever broadcasting the secret in cleartext.
pub fn discovery_fingerprint(secret: &str) -> [u8; 8] {
    let h = hmac_sha256(secret.as_bytes(), b"rust-kvm-discovery-v1");
    let mut out = [0u8; 8];
    out.copy_from_slice(&h[..8]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_abc() {
        let digest = sha256(b"abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_hmac_sha256_rfc4231_case2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn test_sha256_streaming_boundaries() {
        for len in [0usize, 1, 55, 56, 57, 63, 64, 65, 128, 317] {
            let data: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
            let direct = sha256(&data);
            let mut st = Sha256Hasher::new();
            for chunk in data.chunks(13) {
                st.update(chunk);
            }
            assert_eq!(st.finalize(), direct, "streaming mismatch at len={len}");
        }
    }
}
