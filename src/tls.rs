//! Zero-dependency Windows Native TLS 1.2 / 1.3 Server via Schannel (`secur32.dll`),
//! CryptoAPI (`crypt32.dll`), and CNG (`ncrypt.dll`).
//!
//! Features:
//! - Automatically loads custom domain certificate `rust-kvm.pfx` next to `rust-kvm.exe` if present.
//! - Otherwise auto-generates and caches a persistent ECDSA P-256 SHA-256 self-signed X.509
//!   certificate (`rust-kvm-self.pfx` + public `rust-kvm-cert.cer`) compliant with iOS/Android
//!   modern TLS rules (<= 825-day validity, ServerAuth EKU, BasicConstraints, DNS + IP SANs).
//! - Full-duplex thread-safe `TlsStream` split into `TlsReader` + `TlsWriter` so 60 FPS video
//!   frames stream out without ever blocking on socket reads.

#![cfg(windows)]

use std::ffi::c_void;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};

const X509_ASN_ENCODING: u32 = 0x0000_0001;
const PKCS_7_ASN_ENCODING: u32 = 0x0001_0000;
const CERT_ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

const CERT_X500_NAME_STR: u32 = 3;
const CERT_STORE_PROV_MEMORY: usize = 2;
const CERT_STORE_ADD_REPLACE_EXISTING: u32 = 3;

const CERT_ALT_NAME_DNS_NAME: u32 = 3;
const CERT_ALT_NAME_IP_ADDRESS: u32 = 8;

const CRYPT_USER_KEYSET: u32 = 0x0000_1000;
const PKCS12_ALLOW_OVERWRITE_KEY: u32 = 0x0000_4000;
const EXPORT_PRIVATE_KEYS: u32 = 0x0004;

const NCRYPT_OVERWRITE_KEY_FLAG: u32 = 0x0000_0080;
const NCRYPT_ALLOW_EXPORT_FLAG: u32 = 0x0000_0001;
const NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG: u32 = 0x0000_0002;

const SCHANNEL_CRED_VERSION: u32 = 4;
const SCH_CRED_NO_DEFAULT_CREDS: u32 = 0x0000_0010;
const SCH_USE_STRONG_CRYPTO: u32 = 0x0040_0000;

const SECPKG_CRED_INBOUND: u32 = 0x0000_0001;
const SECURITY_NATIVE_DREP: u32 = 0x0000_0010;
const ASC_REQ_REPLAY_DETECT: u32 = 0x0000_0004;
const ASC_REQ_SEQUENCE_DETECT: u32 = 0x0000_0008;
const ASC_REQ_CONFIDENTIALITY: u32 = 0x0000_0010;
const ASC_REQ_ALLOCATE_MEMORY: u32 = 0x0000_0100;
const ASC_REQ_EXTENDED_ERROR: u32 = 0x0000_8000;
const ASC_REQ_STREAM: u32 = 0x0001_0000;

const SECBUFFER_VERSION: u32 = 0;
const SECBUFFER_EMPTY: u32 = 0;
const SECBUFFER_DATA: u32 = 1;
const SECBUFFER_TOKEN: u32 = 2;
const SECBUFFER_EXTRA: u32 = 5;
const SECBUFFER_STREAM_TRAILER: u32 = 6;
const SECBUFFER_STREAM_HEADER: u32 = 7;
const SECPKG_ATTR_STREAM_SIZES: u32 = 4;

const SEC_E_OK: i32 = 0;
const SEC_I_CONTINUE_NEEDED: i32 = 0x0009_0312;
const SEC_I_COMPLETE_NEEDED: i32 = 0x0009_0313;
const SEC_I_COMPLETE_AND_CONTINUE: i32 = 0x0009_0314;
const SEC_I_CONTEXT_EXPIRED: i32 = 0x0009_0317;
const SEC_I_RENEGOTIATE: i32 = 0x0009_0321;
const SEC_E_INCOMPLETE_MESSAGE: i32 = 0x8009_0318u32 as i32;

const LOCAL_PFX_PASSWORD: &str = "rustkvm-local-self-v1";
const SELF_KEY_CONTAINER: &str = "RustKVM_MobileTLS_ECDSA_v1";

#[repr(C)]
#[derive(Clone, Copy)]
struct CryptDataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CryptAlgorithmIdentifier {
    psz_obj_id: *const u8,
    parameters: CryptDataBlob,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CryptKeyProvInfo {
    pwsz_container_name: *const u16,
    pwsz_prov_name: *const u16,
    dw_prov_type: u32,
    dw_flags: u32,
    c_prov_param: u32,
    rg_prov_param: *mut c_void,
    dw_key_spec: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SystemTime {
    w_year: u16,
    w_month: u16,
    w_day_of_week: u16,
    w_day: u16,
    w_hour: u16,
    w_minute: u16,
    w_second: u16,
    w_milliseconds: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FileTime {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CertExtension {
    psz_obj_id: *const u8,
    f_critical: i32,
    value: CryptDataBlob,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CertExtensions {
    c_extension: u32,
    rg_extension: *mut CertExtension,
}

#[repr(C)]
#[derive(Clone, Copy)]
union CertAltNameUnion {
    pwsz_dns_name: *const u16,
    ip_address: CryptDataBlob,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CertAltNameEntry {
    dw_alt_name_choice: u32,
    u: CertAltNameUnion,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CertAltNameInfo {
    c_alt_entry: u32,
    rg_alt_entry: *mut CertAltNameEntry,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CertBasicConstraints2Info {
    f_ca: i32,
    f_path_len_constraint: i32,
    dw_path_len_constraint: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CertEnhkeyUsage {
    c_usage_identifier: u32,
    rgpsz_usage_identifier: *mut *const u8,
}

#[repr(C)]
struct CertContext {
    dw_cert_encoding_type: u32,
    pb_cert_encoded: *mut u8,
    cb_cert_encoded: u32,
    p_cert_info: *mut c_void,
    h_cert_store: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SecHandle {
    dw_lower: usize,
    dw_upper: usize,
}

impl SecHandle {
    fn is_valid(&self) -> bool {
        self.dw_lower != 0 || self.dw_upper != 0
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SecBuffer {
    cb_buffer: u32,
    buffer_type: u32,
    pv_buffer: *mut c_void,
}

#[repr(C)]
struct SecBufferDesc {
    ul_version: u32,
    c_buffers: u32,
    p_buffers: *mut SecBuffer,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SecPkgContextStreamSizes {
    cb_header: u32,
    cb_trailer: u32,
    cb_maximum_message: u32,
    c_buffers: u32,
    cb_block_size: u32,
}

#[repr(C)]
struct SchannelCred {
    dw_version: u32,
    c_creds: u32,
    pa_cred: *const *const CertContext,
    h_root_store: *mut c_void,
    c_mappers: u32,
    aph_mappers: *mut *mut c_void,
    c_supported_algs: u32,
    palg_supported_algs: *mut u32,
    grbit_enabled_protocols: u32,
    dw_minimum_cipher_strength: u32,
    dw_maximum_cipher_strength: u32,
    dw_session_lifespan: u32,
    dw_flags: u32,
    dw_cred_format: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemTime(lp_system_time: *mut SystemTime);
    fn SystemTimeToFileTime(lp_system_time: *const SystemTime, lp_file_time: *mut FileTime) -> i32;
    fn FileTimeToSystemTime(lp_file_time: *const FileTime, lp_system_time: *mut SystemTime) -> i32;
    fn GetLastError() -> u32;
}

#[link(name = "ncrypt")]
unsafe extern "system" {
    fn NCryptOpenStorageProvider(
        ph_provider: *mut usize,
        psz_provider_name: *const u16,
        dw_flags: u32,
    ) -> i32;
    fn NCryptCreatePersistedKey(
        h_provider: usize,
        ph_key: *mut usize,
        psz_alg_id: *const u16,
        psz_key_name: *const u16,
        dw_legacy_key_spec: u32,
        dw_flags: u32,
    ) -> i32;
    fn NCryptSetProperty(
        h_object: usize,
        psz_property: *const u16,
        pb_input: *const u8,
        cb_input: u32,
        dw_flags: u32,
    ) -> i32;
    fn NCryptFinalizeKey(h_key: usize, dw_flags: u32) -> i32;
    fn NCryptFreeObject(h_object: usize) -> i32;
}

#[link(name = "crypt32")]
unsafe extern "system" {
    fn CertStrToNameW(
        dw_cert_encoding_type: u32,
        psz_x500: *const u16,
        dw_str_type: u32,
        pv_reserved: *const c_void,
        pb_encoded: *mut u8,
        pcb_encoded: *mut u32,
        ppsz_error: *mut *const u16,
    ) -> i32;
    fn CryptEncodeObjectEx(
        dw_cert_encoding_type: u32,
        lpsz_struct_type: *const u8,
        pv_struct_info: *const c_void,
        dw_flags: u32,
        p_encode_para: *const c_void,
        pv_encoded: *mut c_void,
        pcb_encoded: *mut u32,
    ) -> i32;
    fn CertCreateSelfSignCertificate(
        h_crypt_prov_or_ncrypt_key: usize,
        p_subject_issuer_blob: *const CryptDataBlob,
        dw_flags: u32,
        p_key_prov_info: *const CryptKeyProvInfo,
        p_signature_algorithm: *const CryptAlgorithmIdentifier,
        p_start_time: *const SystemTime,
        p_end_time: *const SystemTime,
        p_extensions: *const CertExtensions,
    ) -> *const CertContext;
    fn CertOpenStore(
        lpsz_store_provider: *const u8,
        dw_encoding_type: u32,
        h_crypt_prov: usize,
        dw_flags: u32,
        pv_para: *const c_void,
    ) -> *mut c_void;
    fn CertAddCertificateContextToStore(
        h_cert_store: *mut c_void,
        p_cert_context: *const CertContext,
        dw_add_disposition: u32,
        pp_store_context: *mut *const CertContext,
    ) -> i32;
    fn CertEnumCertificatesInStore(
        h_cert_store: *mut c_void,
        p_prev_cert_context: *const CertContext,
    ) -> *const CertContext;
    fn CertFreeCertificateContext(p_cert_context: *const CertContext) -> i32;
    fn CertCloseStore(h_cert_store: *mut c_void, dw_flags: u32) -> i32;
    fn PFXExportCertStoreEx(
        h_store: *mut c_void,
        p_pfx: *mut CryptDataBlob,
        sz_password: *const u16,
        pv_para: *mut c_void,
        dw_flags: u32,
    ) -> i32;
    fn PFXImportCertStore(
        p_pfx: *const CryptDataBlob,
        sz_password: *const u16,
        dw_flags: u32,
    ) -> *mut c_void;
}

#[link(name = "secur32")]
unsafe extern "system" {
    fn AcquireCredentialsHandleW(
        psz_principal: *const u16,
        psz_package: *const u16,
        f_credential_use: u32,
        pv_logon_id: *mut c_void,
        p_auth_data: *mut c_void,
        p_get_key_fn: *mut c_void,
        pv_get_key_argument: *mut c_void,
        ph_credential: *mut SecHandle,
        pts_expiry: *mut i64,
    ) -> i32;
    fn FreeCredentialsHandle(ph_credential: *mut SecHandle) -> i32;
    fn AcceptSecurityContext(
        ph_credential: *mut SecHandle,
        ph_context: *mut SecHandle,
        p_input: *mut SecBufferDesc,
        f_context_req: u32,
        target_data_rep: u32,
        ph_new_context: *mut SecHandle,
        p_output: *mut SecBufferDesc,
        pf_context_attr: *mut u32,
        pts_expiry: *mut i64,
    ) -> i32;
    fn QueryContextAttributesW(
        ph_context: *mut SecHandle,
        ul_attribute: u32,
        p_buffer: *mut c_void,
    ) -> i32;
    fn EncryptMessage(
        ph_context: *mut SecHandle,
        f_qop: u32,
        p_message: *mut SecBufferDesc,
        message_seq_no: u32,
    ) -> i32;
    fn DecryptMessage(
        ph_context: *mut SecHandle,
        p_message: *mut SecBufferDesc,
        message_seq_no: u32,
        pf_qop: *mut u32,
    ) -> i32;
    fn DeleteSecurityContext(ph_context: *mut SecHandle) -> i32;
    fn FreeContextBuffer(pv_context_buffer: *mut c_void) -> i32;
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn encode_asn1_object(oid_cstr: &[u8], struct_ptr: *const c_void) -> io::Result<Vec<u8>> {
    unsafe {
        let mut len: u32 = 0;
        let ok = CryptEncodeObjectEx(
            CERT_ENCODING,
            oid_cstr.as_ptr(),
            struct_ptr,
            0,
            null(),
            null_mut(),
            &mut len,
        );
        if ok == 0 || len == 0 {
            return Err(io::Error::other(format!(
                "CryptEncodeObjectEx(size) failed err=0x{:08X}",
                GetLastError()
            )));
        }
        let mut buf = vec![0u8; len as usize];
        let ok = CryptEncodeObjectEx(
            CERT_ENCODING,
            oid_cstr.as_ptr(),
            struct_ptr,
            0,
            null(),
            buf.as_mut_ptr().cast::<c_void>(),
            &mut len,
        );
        if ok == 0 {
            return Err(io::Error::other(format!(
                "CryptEncodeObjectEx(data) failed err=0x{:08X}",
                GetLastError()
            )));
        }
        buf.truncate(len as usize);
        Ok(buf)
    }
}

fn offset_system_time_days(base: SystemTime, delta_days: i64) -> SystemTime {
    unsafe {
        let mut ft = FileTime {
            dw_low_date_time: 0,
            dw_high_date_time: 0,
        };
        if SystemTimeToFileTime(&base, &mut ft) == 0 {
            return base;
        }
        let ticks = ((ft.dw_high_date_time as u64) << 32) | (ft.dw_low_date_time as u64);
        let delta_ticks = (delta_days as i128) * 86_400 * 10_000_000;
        let shifted = ((ticks as i128) + delta_ticks).max(0) as u64;
        let ft2 = FileTime {
            dw_low_date_time: (shifted & 0xFFFF_FFFF) as u32,
            dw_high_date_time: (shifted >> 32) as u32,
        };
        let mut out = base;
        if FileTimeToSystemTime(&ft2, &mut out) != 0 {
            out
        } else {
            base
        }
    }
}

/// Generate a fresh ECDSA P-256 SHA-256 self-signed X.509 certificate valid for 730 days
/// (within Apple iOS's 825-day maximum), with ServerAuth EKU, BasicConstraints, and SANs,
/// and return `(pfx_bytes, der_cer_bytes)`.
fn generate_self_signed_cert(
    dns_names: &[String],
    ip_addrs: &[IpAddr],
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    unsafe {
        let ksp = to_wide("Microsoft Software Key Storage Provider");
        let alg = to_wide("ECDSA_P256");
        let container = to_wide(SELF_KEY_CONTAINER);
        let export_prop = to_wide("Export Policy");

        let mut h_prov: usize = 0;
        let st = NCryptOpenStorageProvider(&mut h_prov, ksp.as_ptr(), 0);
        if st != 0 {
            return Err(io::Error::other(format!(
                "NCryptOpenStorageProvider failed: 0x{:08X}",
                st as u32
            )));
        }

        let mut h_key: usize = 0;
        let st = NCryptCreatePersistedKey(
            h_prov,
            &mut h_key,
            alg.as_ptr(),
            container.as_ptr(),
            0,
            NCRYPT_OVERWRITE_KEY_FLAG,
        );
        if st != 0 {
            let _ = NCryptFreeObject(h_prov);
            return Err(io::Error::other(format!(
                "NCryptCreatePersistedKey failed: 0x{:08X}",
                st as u32
            )));
        }

        let export_flags: u32 = NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
        let _ = NCryptSetProperty(
            h_key,
            export_prop.as_ptr(),
            (&export_flags as *const u32).cast::<u8>(),
            std::mem::size_of::<u32>() as u32,
            0,
        );

        let st = NCryptFinalizeKey(h_key, 0);
        if st != 0 {
            let _ = NCryptFreeObject(h_key);
            let _ = NCryptFreeObject(h_prov);
            return Err(io::Error::other(format!(
                "NCryptFinalizeKey failed: 0x{:08X}",
                st as u32
            )));
        }

        // Encode X.500 Subject name: CN=RustKVM
        let subject_w = to_wide("CN=RustKVM, O=RustKVM Direct");
        let mut subj_len: u32 = 0;
        if CertStrToNameW(
            X509_ASN_ENCODING,
            subject_w.as_ptr(),
            CERT_X500_NAME_STR,
            null(),
            null_mut(),
            &mut subj_len,
            null_mut(),
        ) == 0
            || subj_len == 0
        {
            let _ = NCryptFreeObject(h_key);
            let _ = NCryptFreeObject(h_prov);
            return Err(io::Error::other("CertStrToNameW(size) failed"));
        }
        let mut subj_buf = vec![0u8; subj_len as usize];
        if CertStrToNameW(
            X509_ASN_ENCODING,
            subject_w.as_ptr(),
            CERT_X500_NAME_STR,
            null(),
            subj_buf.as_mut_ptr(),
            &mut subj_len,
            null_mut(),
        ) == 0
        {
            let _ = NCryptFreeObject(h_key);
            let _ = NCryptFreeObject(h_prov);
            return Err(io::Error::other("CertStrToNameW(data) failed"));
        }
        let subj_blob = CryptDataBlob {
            cb_data: subj_len,
            pb_data: subj_buf.as_mut_ptr(),
        };

        // Extension 1: BasicConstraints (CA=TRUE so phone OS can optionally trust .cer profile directly)
        let bc_info = CertBasicConstraints2Info {
            f_ca: 1,
            f_path_len_constraint: 1,
            dw_path_len_constraint: 0,
        };
        let mut bc_der = encode_asn1_object(
            b"2.5.29.19\0",
            (&bc_info as *const CertBasicConstraints2Info).cast::<c_void>(),
        )?;

        // Extension 2: Extended Key Usage = serverAuth (1.3.6.1.5.5.7.3.1)
        let mut eku_oids: [*const u8; 1] = [b"1.3.6.1.5.5.7.3.1\0".as_ptr()];
        let eku_info = CertEnhkeyUsage {
            c_usage_identifier: 1,
            rgpsz_usage_identifier: eku_oids.as_mut_ptr(),
        };
        let mut eku_der = encode_asn1_object(
            b"2.5.29.37\0",
            (&eku_info as *const CertEnhkeyUsage).cast::<c_void>(),
        )?;

        // Extension 3: Subject Alternative Name (DNS + IP entries)
        let mut wide_dns: Vec<Vec<u16>> = Vec::new();
        let mut ip_bytes: Vec<Vec<u8>> = Vec::new();
        for d in dns_names {
            let trimmed = d.trim();
            if !trimmed.is_empty() && !wide_dns.iter().any(|w| w == &to_wide(trimmed)) {
                wide_dns.push(to_wide(trimmed));
            }
        }
        if wide_dns.is_empty() {
            wide_dns.push(to_wide("localhost"));
        }
        for ip in ip_addrs {
            let raw = match ip {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            if !ip_bytes.contains(&raw) {
                ip_bytes.push(raw);
            }
        }
        let mut san_entries: Vec<CertAltNameEntry> =
            Vec::with_capacity(wide_dns.len() + ip_bytes.len());
        for w in &wide_dns {
            san_entries.push(CertAltNameEntry {
                dw_alt_name_choice: CERT_ALT_NAME_DNS_NAME,
                u: CertAltNameUnion {
                    pwsz_dns_name: w.as_ptr(),
                },
            });
        }
        for raw in &mut ip_bytes {
            san_entries.push(CertAltNameEntry {
                dw_alt_name_choice: CERT_ALT_NAME_IP_ADDRESS,
                u: CertAltNameUnion {
                    ip_address: CryptDataBlob {
                        cb_data: raw.len() as u32,
                        pb_data: raw.as_mut_ptr(),
                    },
                },
            });
        }
        let san_info = CertAltNameInfo {
            c_alt_entry: san_entries.len() as u32,
            rg_alt_entry: san_entries.as_mut_ptr(),
        };
        let mut san_der = encode_asn1_object(
            b"2.5.29.17\0",
            (&san_info as *const CertAltNameInfo).cast::<c_void>(),
        )?;

        let mut exts = [
            CertExtension {
                psz_obj_id: b"2.5.29.19\0".as_ptr(),
                f_critical: 1,
                value: CryptDataBlob {
                    cb_data: bc_der.len() as u32,
                    pb_data: bc_der.as_mut_ptr(),
                },
            },
            CertExtension {
                psz_obj_id: b"2.5.29.37\0".as_ptr(),
                f_critical: 0,
                value: CryptDataBlob {
                    cb_data: eku_der.len() as u32,
                    pb_data: eku_der.as_mut_ptr(),
                },
            },
            CertExtension {
                psz_obj_id: b"2.5.29.17\0".as_ptr(),
                f_critical: 0,
                value: CryptDataBlob {
                    cb_data: san_der.len() as u32,
                    pb_data: san_der.as_mut_ptr(),
                },
            },
        ];
        let cert_exts = CertExtensions {
            c_extension: exts.len() as u32,
            rg_extension: exts.as_mut_ptr(),
        };

        let key_prov = CryptKeyProvInfo {
            pwsz_container_name: container.as_ptr(),
            pwsz_prov_name: ksp.as_ptr(),
            dw_prov_type: 0,
            dw_flags: 0,
            c_prov_param: 0,
            rg_prov_param: null_mut(),
            dw_key_spec: 0,
        };
        let sig_alg = CryptAlgorithmIdentifier {
            psz_obj_id: b"1.2.840.10045.4.3.2\0".as_ptr(), // szOID_ECDSA_SHA256
            parameters: CryptDataBlob {
                cb_data: 0,
                pb_data: null_mut(),
            },
        };

        let mut now: SystemTime = std::mem::zeroed();
        GetSystemTime(&mut now);
        let start = offset_system_time_days(now, -1); // 1 day clock-skew cushion
        let end = offset_system_time_days(now, 730); // <= 825 days (iOS compliant)

        let cert = CertCreateSelfSignCertificate(
            h_key,
            &subj_blob,
            0,
            &key_prov,
            &sig_alg,
            &start,
            &end,
            &cert_exts,
        );
        let _ = NCryptFreeObject(h_key);
        let _ = NCryptFreeObject(h_prov);

        if cert.is_null() {
            return Err(io::Error::other(format!(
                "CertCreateSelfSignCertificate failed err=0x{:08X}",
                GetLastError()
            )));
        }

        let der_bytes = std::slice::from_raw_parts(
            (*cert).pb_cert_encoded,
            (*cert).cb_cert_encoded as usize,
        )
        .to_vec();

        // Add to temporary memory store & export PFX (cert + private key)
        let store = CertOpenStore(
            CERT_STORE_PROV_MEMORY as *const u8,
            0,
            0,
            0,
            null(),
        );
        if store.is_null() {
            let _ = CertFreeCertificateContext(cert);
            return Err(io::Error::other("CertOpenStore(MEMORY) failed"));
        }
        let added = CertAddCertificateContextToStore(
            store,
            cert,
            CERT_STORE_ADD_REPLACE_EXISTING,
            null_mut(),
        );
        let _ = CertFreeCertificateContext(cert);
        if added == 0 {
            let _ = CertCloseStore(store, 0);
            return Err(io::Error::other("CertAddCertificateContextToStore failed"));
        }

        let pwd_w = to_wide(LOCAL_PFX_PASSWORD);
        let mut pfx_blob = CryptDataBlob {
            cb_data: 0,
            pb_data: null_mut(),
        };
        if PFXExportCertStoreEx(
            store,
            &mut pfx_blob,
            pwd_w.as_ptr(),
            null_mut(),
            EXPORT_PRIVATE_KEYS,
        ) == 0
            || pfx_blob.cb_data == 0
        {
            let err = GetLastError();
            let _ = CertCloseStore(store, 0);
            return Err(io::Error::other(format!(
                "PFXExportCertStoreEx(size) failed err=0x{err:08X}"
            )));
        }
        let mut pfx_buf = vec![0u8; pfx_blob.cb_data as usize];
        pfx_blob.pb_data = pfx_buf.as_mut_ptr();
        if PFXExportCertStoreEx(
            store,
            &mut pfx_blob,
            pwd_w.as_ptr(),
            null_mut(),
            EXPORT_PRIVATE_KEYS,
        ) == 0
        {
            let err = GetLastError();
            let _ = CertCloseStore(store, 0);
            return Err(io::Error::other(format!(
                "PFXExportCertStoreEx(data) failed err=0x{err:08X}"
            )));
        }
        let _ = CertCloseStore(store, 0);
        pfx_buf.truncate(pfx_blob.cb_data as usize);
        Ok((pfx_buf, der_bytes))
    }
}

/// Shared TLS server acceptor holding a Windows Schannel credential handle and certificate store.
pub struct TlsAcceptor {
    cred: SecHandle,
    cert: *const CertContext,
    store: *mut c_void,
    pub cert_der: Vec<u8>,
    pub cert_source: String,
}

unsafe impl Send for TlsAcceptor {}
unsafe impl Sync for TlsAcceptor {}

impl Drop for TlsAcceptor {
    fn drop(&mut self) {
        unsafe {
            if self.cred.is_valid() {
                let _ = FreeCredentialsHandle(&mut self.cred);
            }
            if !self.cert.is_null() {
                let _ = CertFreeCertificateContext(self.cert);
            }
            if !self.store.is_null() {
                let _ = CertCloseStore(self.store, 0);
            }
        }
    }
}

impl TlsAcceptor {
    /// Load custom `rust-kvm.pfx` if present in `base_dir`, otherwise load or auto-generate
    /// `rust-kvm-self.pfx` + `rust-kvm-cert.cer` with the supplied DNS/IP Subject Alternative Names.
    pub fn load_or_create(
        base_dir: &Path,
        custom_pfx_password: &str,
        dns_names: &[String],
        ip_addrs: &[IpAddr],
    ) -> io::Result<Arc<Self>> {
        let custom_pfx = base_dir.join("rust-kvm.pfx");
        if custom_pfx.is_file() {
            if let Ok(bytes) = fs::read(&custom_pfx) {
                match Self::from_pfx_bytes(
                    &bytes,
                    custom_pfx_password,
                    format!("custom PFX ({})", custom_pfx.display()),
                ) {
                    Ok(acc) => return Ok(Arc::new(acc)),
                    Err(e) => {
                        return Err(io::Error::other(format!(
                            "Failed to load custom certificate {}: {e}",
                            custom_pfx.display()
                        )));
                    }
                }
            }
        }

        // Fingerprint requested SANs so adding a DDNS domain or changing LAN IP regenerates cleanly.
        let mut san_sig = String::new();
        for d in dns_names {
            san_sig.push_str(d.trim());
            san_sig.push(';');
        }
        san_sig.push('|');
        for ip in ip_addrs {
            san_sig.push_str(&ip.to_string());
            san_sig.push(';');
        }

        let self_pfx = base_dir.join("rust-kvm-self.pfx");
        let self_cer = base_dir.join("rust-kvm-cert.cer");
        let self_meta = base_dir.join("rust-kvm-self.san");

        let meta_matches = fs::read_to_string(&self_meta)
            .map(|s| s.trim() == san_sig.trim())
            .unwrap_or(false);

        if meta_matches && self_pfx.is_file() {
            if let Ok(bytes) = fs::read(&self_pfx) {
                if let Ok(acc) = Self::from_pfx_bytes(
                    &bytes,
                    LOCAL_PFX_PASSWORD,
                    "auto self-signed ECDSA P-256 (cached)".to_string(),
                ) {
                    if !self_cer.is_file() {
                        let _ = fs::write(&self_cer, &acc.cert_der);
                    }
                    return Ok(Arc::new(acc));
                }
            }
        }

        let (pfx_bytes, cer_bytes) = generate_self_signed_cert(dns_names, ip_addrs)?;
        let _ = fs::write(&self_pfx, &pfx_bytes);
        let _ = fs::write(&self_cer, &cer_bytes);
        let _ = fs::write(&self_meta, &san_sig);

        let acc = Self::from_pfx_bytes(
            &pfx_bytes,
            LOCAL_PFX_PASSWORD,
            "auto self-signed ECDSA P-256 (fresh)".to_string(),
        )?;
        Ok(Arc::new(acc))
    }

    pub fn from_pfx_bytes(pfx_bytes: &[u8], password: &str, source: String) -> io::Result<Self> {
        unsafe {
            let mut copy = pfx_bytes.to_vec();
            let blob = CryptDataBlob {
                cb_data: copy.len() as u32,
                pb_data: copy.as_mut_ptr(),
            };
            let pwd_w = to_wide(password);
            let store = PFXImportCertStore(
                &blob,
                pwd_w.as_ptr(),
                CRYPT_USER_KEYSET | PKCS12_ALLOW_OVERWRITE_KEY,
            );
            if store.is_null() {
                return Err(io::Error::other(format!(
                    "PFXImportCertStore failed err=0x{:08X}",
                    GetLastError()
                )));
            }

            let cert = CertEnumCertificatesInStore(store, null());
            if cert.is_null() {
                let _ = CertCloseStore(store, 0);
                return Err(io::Error::other("PFX archive contains no certificate"));
            }

            let cert_der = std::slice::from_raw_parts(
                (*cert).pb_cert_encoded,
                (*cert).cb_cert_encoded as usize,
            )
            .to_vec();

            let cert_ptr = cert;
            let mut sch = SchannelCred {
                dw_version: SCHANNEL_CRED_VERSION,
                c_creds: 1,
                pa_cred: &cert_ptr,
                h_root_store: null_mut(),
                c_mappers: 0,
                aph_mappers: null_mut(),
                c_supported_algs: 0,
                palg_supported_algs: null_mut(),
                grbit_enabled_protocols: 0, // Let Windows Schannel negotiate TLS 1.3 / TLS 1.2
                dw_minimum_cipher_strength: 0,
                dw_maximum_cipher_strength: 0,
                dw_session_lifespan: 0,
                dw_flags: SCH_USE_STRONG_CRYPTO | SCH_CRED_NO_DEFAULT_CREDS,
                dw_cred_format: 0,
            };

            let pkg = to_wide("Microsoft Unified Security Protocol Provider");
            let mut cred = SecHandle::default();
            let mut expiry: i64 = 0;
            let st = AcquireCredentialsHandleW(
                null(),
                pkg.as_ptr(),
                SECPKG_CRED_INBOUND,
                null_mut(),
                (&mut sch as *mut SchannelCred).cast::<c_void>(),
                null_mut(),
                null_mut(),
                &mut cred,
                &mut expiry,
            );
            if st != SEC_E_OK {
                let _ = CertFreeCertificateContext(cert);
                let _ = CertCloseStore(store, 0);
                return Err(io::Error::other(format!(
                    "AcquireCredentialsHandleW(Schannel) failed: 0x{:08X}",
                    st as u32
                )));
            }

            Ok(Self {
                cred,
                cert,
                store,
                cert_der,
                cert_source: source,
            })
        }
    }

    /// Perform server-side TLS 1.2/1.3 handshake on `stream` (optionally feeding `prefetched`
    /// bytes already peeked/read from the socket).
    pub fn accept(self: &Arc<Self>, mut stream: TcpStream, prefetched: &[u8]) -> io::Result<TlsStream> {
        let mut enc_buf: Vec<u8> = Vec::with_capacity(16 * 1024);
        enc_buf.extend_from_slice(prefetched);
        let mut ctx = SecHandle::default();
        let mut has_ctx = false;
        let mut cred_handle = self.cred;

        let req_flags = ASC_REQ_SEQUENCE_DETECT
            | ASC_REQ_REPLAY_DETECT
            | ASC_REQ_CONFIDENTIALITY
            | ASC_REQ_EXTENDED_ERROR
            | ASC_REQ_ALLOCATE_MEMORY
            | ASC_REQ_STREAM;

        let mut tmp = [0u8; 16 * 1024];
        loop {
            if enc_buf.is_empty() {
                let n = stream.read(&mut tmp)?;
                if n == 0 {
                    if has_ctx {
                        unsafe {
                            let _ = DeleteSecurityContext(&mut ctx);
                        }
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF during TLS handshake",
                    ));
                }
                enc_buf.extend_from_slice(&tmp[..n]);
            }

            let mut in_bufs = [
                SecBuffer {
                    cb_buffer: enc_buf.len() as u32,
                    buffer_type: SECBUFFER_TOKEN,
                    pv_buffer: enc_buf.as_mut_ptr().cast::<c_void>(),
                },
                SecBuffer {
                    cb_buffer: 0,
                    buffer_type: SECBUFFER_EMPTY,
                    pv_buffer: null_mut(),
                },
            ];
            let mut in_desc = SecBufferDesc {
                ul_version: SECBUFFER_VERSION,
                c_buffers: 2,
                p_buffers: in_bufs.as_mut_ptr(),
            };

            let mut out_bufs = [SecBuffer {
                cb_buffer: 0,
                buffer_type: SECBUFFER_TOKEN,
                pv_buffer: null_mut(),
            }];
            let mut out_desc = SecBufferDesc {
                ul_version: SECBUFFER_VERSION,
                c_buffers: 1,
                p_buffers: out_bufs.as_mut_ptr(),
            };

            let mut out_attr: u32 = 0;
            let mut expiry: i64 = 0;
            let st = unsafe {
                AcceptSecurityContext(
                    &mut cred_handle,
                    if has_ctx { &mut ctx } else { null_mut() },
                    &mut in_desc,
                    req_flags,
                    SECURITY_NATIVE_DREP,
                    &mut ctx,
                    &mut out_desc,
                    &mut out_attr,
                    &mut expiry,
                )
            };

            if st == SEC_E_INCOMPLETE_MESSAGE {
                if enc_buf.len() > 256 * 1024 {
                    if has_ctx {
                        unsafe {
                            let _ = DeleteSecurityContext(&mut ctx);
                        }
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS handshake record too large",
                    ));
                }
                let n = stream.read(&mut tmp)?;
                if n == 0 {
                    if has_ctx {
                        unsafe {
                            let _ = DeleteSecurityContext(&mut ctx);
                        }
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF mid TLS handshake record",
                    ));
                }
                enc_buf.extend_from_slice(&tmp[..n]);
                continue;
            }

            if ctx.is_valid() {
                has_ctx = true;
            }

            // Always send any output token generated by Schannel (including TLS alerts on error)
            if out_bufs[0].cb_buffer > 0 && !out_bufs[0].pv_buffer.is_null() {
                let slice = unsafe {
                    std::slice::from_raw_parts(
                        out_bufs[0].pv_buffer.cast::<u8>(),
                        out_bufs[0].cb_buffer as usize,
                    )
                };
                let write_res = stream.write_all(slice);
                unsafe {
                    let _ = FreeContextBuffer(out_bufs[0].pv_buffer);
                }
                if let Err(e) = write_res {
                    if has_ctx {
                        unsafe {
                            let _ = DeleteSecurityContext(&mut ctx);
                        }
                    }
                    return Err(e);
                }
            }

            // Keep unconsumed trailing bytes (SECBUFFER_EXTRA) for next record / app data
            let extra_len = if in_bufs[1].buffer_type == SECBUFFER_EXTRA {
                in_bufs[1].cb_buffer as usize
            } else {
                0
            };
            if extra_len > 0 && extra_len <= enc_buf.len() {
                let start = enc_buf.len() - extra_len;
                enc_buf.copy_within(start.., 0);
                enc_buf.truncate(extra_len);
            } else {
                enc_buf.clear();
            }

            match st {
                SEC_E_OK => {
                    let mut sizes = SecPkgContextStreamSizes::default();
                    let qst = unsafe {
                        QueryContextAttributesW(
                            &mut ctx,
                            SECPKG_ATTR_STREAM_SIZES,
                            (&mut sizes as *mut SecPkgContextStreamSizes).cast::<c_void>(),
                        )
                    };
                    if qst != SEC_E_OK {
                        unsafe {
                            let _ = DeleteSecurityContext(&mut ctx);
                        }
                        return Err(io::Error::other(format!(
                            "QueryContextAttributesW(STREAM_SIZES) failed: 0x{:08X}",
                            qst as u32
                        )));
                    }
                    let shared = Arc::new(TlsContextShared {
                        _acceptor: Arc::clone(self),
                        ctx: Mutex::new(OwnedSecCtx(ctx)),
                        sizes,
                    });
                    return Ok(TlsStream {
                        stream,
                        shared,
                        enc_in: enc_buf,
                        dec_out: Vec::new(),
                        dec_pos: 0,
                        eof: false,
                    });
                }
                SEC_I_CONTINUE_NEEDED | SEC_I_COMPLETE_NEEDED | SEC_I_COMPLETE_AND_CONTINUE => {
                    continue;
                }
                other => {
                    if has_ctx {
                        unsafe {
                            let _ = DeleteSecurityContext(&mut ctx);
                        }
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("TLS handshake failed: 0x{:08X}", other as u32),
                    ));
                }
            }
        }
    }
}

struct OwnedSecCtx(SecHandle);

unsafe impl Send for OwnedSecCtx {}

impl Drop for OwnedSecCtx {
    fn drop(&mut self) {
        if self.0.is_valid() {
            unsafe {
                let _ = DeleteSecurityContext(&mut self.0);
            }
        }
    }
}

struct TlsContextShared {
    _acceptor: Arc<TlsAcceptor>,
    ctx: Mutex<OwnedSecCtx>,
    sizes: SecPkgContextStreamSizes,
}

/// Full-duplex TLS server stream implementing `Read` and `Write`, with zero-stall `split()`.
pub struct TlsStream {
    stream: TcpStream,
    shared: Arc<TlsContextShared>,
    enc_in: Vec<u8>,
    dec_out: Vec<u8>,
    dec_pos: usize,
    eof: bool,
}

/// Independent reader half of a split `TlsStream` (never holds the Schannel mutex while blocking in `read`).
pub struct TlsReader {
    stream: TcpStream,
    shared: Arc<TlsContextShared>,
    enc_in: Vec<u8>,
    dec_out: Vec<u8>,
    dec_pos: usize,
    eof: bool,
}

/// Independent writer half of a split `TlsStream` (serializes encrypt + socket write in strict TLS order).
pub struct TlsWriter {
    stream: TcpStream,
    shared: Arc<TlsContextShared>,
    scratch: Vec<u8>,
}

impl TlsStream {
    pub fn split(self) -> io::Result<(TlsReader, TlsWriter)> {
        let write_sock = self.stream.try_clone()?;
        let reader = TlsReader {
            stream: self.stream,
            shared: Arc::clone(&self.shared),
            enc_in: self.enc_in,
            dec_out: self.dec_out,
            dec_pos: self.dec_pos,
            eof: self.eof,
        };
        let writer = TlsWriter {
            stream: write_sock,
            shared: self.shared,
            scratch: Vec::with_capacity(20 * 1024),
        };
        Ok((reader, writer))
    }

    pub fn get_ref(&self) -> &TcpStream {
        &self.stream
    }
}

impl TlsReader {
    pub fn get_ref(&self) -> &TcpStream {
        &self.stream
    }
}

fn tls_read_impl(
    stream: &mut TcpStream,
    shared: &TlsContextShared,
    enc_in: &mut Vec<u8>,
    dec_out: &mut Vec<u8>,
    dec_pos: &mut usize,
    eof: &mut bool,
    out: &mut [u8],
) -> io::Result<usize> {
    if out.is_empty() {
        return Ok(0);
    }
    if *dec_pos < dec_out.len() {
        let avail = dec_out.len() - *dec_pos;
        let n = avail.min(out.len());
        out[..n].copy_from_slice(&dec_out[*dec_pos..*dec_pos + n]);
        *dec_pos += n;
        if *dec_pos == dec_out.len() {
            dec_out.clear();
            *dec_pos = 0;
        }
        return Ok(n);
    }
    if *eof {
        return Ok(0);
    }

    let mut raw_tmp = [0u8; 16 * 1024];
    loop {
        if enc_in.is_empty() {
            let n = stream.read(&mut raw_tmp)?;
            if n == 0 {
                *eof = true;
                return Ok(0);
            }
            enc_in.extend_from_slice(&raw_tmp[..n]);
        }

        let mut bufs = [
            SecBuffer {
                cb_buffer: enc_in.len() as u32,
                buffer_type: SECBUFFER_DATA,
                pv_buffer: enc_in.as_mut_ptr().cast::<c_void>(),
            },
            SecBuffer {
                cb_buffer: 0,
                buffer_type: SECBUFFER_EMPTY,
                pv_buffer: null_mut(),
            },
            SecBuffer {
                cb_buffer: 0,
                buffer_type: SECBUFFER_EMPTY,
                pv_buffer: null_mut(),
            },
            SecBuffer {
                cb_buffer: 0,
                buffer_type: SECBUFFER_EMPTY,
                pv_buffer: null_mut(),
            },
        ];
        let mut desc = SecBufferDesc {
            ul_version: SECBUFFER_VERSION,
            c_buffers: 4,
            p_buffers: bufs.as_mut_ptr(),
        };

        let st = {
            let mut guard = shared
                .ctx
                .lock()
                .map_err(|_| io::Error::other("TLS context poisoned"))?;
            unsafe { DecryptMessage(&mut guard.0, &mut desc, 0, null_mut()) }
        };

        if st == SEC_E_INCOMPLETE_MESSAGE {
            if enc_in.len() > 256 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS record exceeds limit",
                ));
            }
            let n = stream.read(&mut raw_tmp)?;
            if n == 0 {
                *eof = true;
                return Ok(0);
            }
            enc_in.extend_from_slice(&raw_tmp[..n]);
            continue;
        }

        if st == SEC_I_CONTEXT_EXPIRED {
            enc_in.clear();
            *eof = true;
            return Ok(0);
        }

        if st != SEC_E_OK && st != SEC_I_RENEGOTIATE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("TLS DecryptMessage failed: 0x{:08X}", st as u32),
            ));
        }

        // Extract decrypted DATA and leftover EXTRA bytes
        let base_ptr = enc_in.as_ptr() as usize;
        let mut data_range: Option<(usize, usize)> = None;
        let mut extra_range: Option<(usize, usize)> = None;
        for b in &bufs {
            if b.cb_buffer > 0 && !b.pv_buffer.is_null() {
                let off = (b.pv_buffer as usize).saturating_sub(base_ptr);
                let len = b.cb_buffer as usize;
                if off + len <= enc_in.len() {
                    if b.buffer_type == SECBUFFER_DATA {
                        data_range = Some((off, len));
                    } else if b.buffer_type == SECBUFFER_EXTRA {
                        extra_range = Some((off, len));
                    }
                }
            }
        }

        if let Some((off, len)) = data_range {
            dec_out.clear();
            dec_out.extend_from_slice(&enc_in[off..off + len]);
            *dec_pos = 0;
        }

        if let Some((off, len)) = extra_range {
            enc_in.copy_within(off..off + len, 0);
            enc_in.truncate(len);
        } else {
            enc_in.clear();
        }

        if !dec_out.is_empty() {
            let n = dec_out.len().min(out.len());
            out[..n].copy_from_slice(&dec_out[..n]);
            *dec_pos = n;
            if *dec_pos == dec_out.len() {
                dec_out.clear();
                *dec_pos = 0;
            }
            return Ok(n);
        }

        // Empty application record (e.g. TLS 1.3 post-handshake ticket) — keep reading next record.
    }
}

fn tls_write_impl(
    stream: &mut TcpStream,
    shared: &TlsContextShared,
    scratch: &mut Vec<u8>,
    data: &[u8],
) -> io::Result<usize> {
    if data.is_empty() {
        return Ok(0);
    }
    let hdr = shared.sizes.cb_header as usize;
    let trl = shared.sizes.cb_trailer as usize;
    let max_msg = (shared.sizes.cb_maximum_message as usize).clamp(1024, 16_384);

    let mut sent = 0usize;
    while sent < data.len() {
        let chunk_len = (data.len() - sent).min(max_msg);
        let total = hdr + chunk_len + trl;
        scratch.resize(total, 0);
        scratch[hdr..hdr + chunk_len].copy_from_slice(&data[sent..sent + chunk_len]);

        let mut bufs = [
            SecBuffer {
                cb_buffer: hdr as u32,
                buffer_type: SECBUFFER_STREAM_HEADER,
                pv_buffer: scratch.as_mut_ptr().cast::<c_void>(),
            },
            SecBuffer {
                cb_buffer: chunk_len as u32,
                buffer_type: SECBUFFER_DATA,
                pv_buffer: unsafe { scratch.as_mut_ptr().add(hdr) }.cast::<c_void>(),
            },
            SecBuffer {
                cb_buffer: trl as u32,
                buffer_type: SECBUFFER_STREAM_TRAILER,
                pv_buffer: unsafe { scratch.as_mut_ptr().add(hdr + chunk_len) }.cast::<c_void>(),
            },
            SecBuffer {
                cb_buffer: 0,
                buffer_type: SECBUFFER_EMPTY,
                pv_buffer: null_mut(),
            },
        ];
        let mut desc = SecBufferDesc {
            ul_version: SECBUFFER_VERSION,
            c_buffers: 4,
            p_buffers: bufs.as_mut_ptr(),
        };

        let st = {
            let mut guard = shared
                .ctx
                .lock()
                .map_err(|_| io::Error::other("TLS context poisoned"))?;
            unsafe { EncryptMessage(&mut guard.0, 0, &mut desc, 0) }
        };
        if st != SEC_E_OK {
            return Err(io::Error::other(format!(
                "TLS EncryptMessage failed: 0x{:08X}",
                st as u32
            )));
        }

        let enc_len =
            bufs[0].cb_buffer as usize + bufs[1].cb_buffer as usize + bufs[2].cb_buffer as usize;
        stream.write_all(&scratch[..enc_len])?;
        sent += chunk_len;
    }
    Ok(sent)
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        tls_read_impl(
            &mut self.stream,
            &self.shared,
            &mut self.enc_in,
            &mut self.dec_out,
            &mut self.dec_pos,
            &mut self.eof,
            buf,
        )
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut scratch = Vec::new();
        tls_write_impl(&mut self.stream, &self.shared, &mut scratch, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl Read for TlsReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        tls_read_impl(
            &mut self.stream,
            &self.shared,
            &mut self.enc_in,
            &mut self.dec_out,
            &mut self.dec_pos,
            &mut self.eof,
            buf,
        )
    }
}

impl Write for TlsWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        tls_write_impl(&mut self.stream, &self.shared, &mut self.scratch, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Default directory for certificates (next to `rust-kvm.exe`).
pub fn cert_base_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};
    use std::process::Command;
    use std::thread;

    #[test]
    fn test_self_signed_tls_handshake_and_large_payload() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "rustkvm_tls_test_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&tmp_dir);

        let acceptor = TlsAcceptor::load_or_create(
            &tmp_dir,
            "",
            &["localhost".to_string()],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .expect("TlsAcceptor::load_or_create failed");
        assert!(acceptor.cert_der.len() > 200, "DER cert unexpectedly short");
        assert!(tmp_dir.join("rust-kvm-cert.cer").is_file());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let acc_srv = Arc::clone(&acceptor);

        let srv_handle = thread::spawn(move || -> io::Result<String> {
            let (sock, _) = listener.accept()?;
            let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let _ = sock.set_write_timeout(Some(std::time::Duration::from_secs(5)));
            let tls = acc_srv.accept(sock, &[])?;
            let (mut r, mut w) = tls.split()?;
            let mut req = [0u8; 2048];
            let n = r.read(&mut req)?;
            let req_str = String::from_utf8_lossy(&req[..n]).to_string();
            // Send a 48 KiB body spanning multiple 16 KiB TLS records!
            let body = "A".repeat(48 * 1024);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            w.write_all(resp.as_bytes())?;
            w.flush()?;
            Ok(req_str)
        });

        // Verify interoperability with Windows .NET/Schannel real HTTPS client (curl.exe -k)
        let out = Command::new("curl.exe")
            .args([
                "-skS",
                "--noproxy",
                "*",
                "--max-time",
                "5",
                &format!("https://127.0.0.1:{port}/ping"),
            ])
            .output()
            .expect("failed to invoke curl.exe");
        assert!(
            out.status.success(),
            "curl TLS handshake failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout.len(), 48 * 1024);
        assert!(out.stdout.iter().all(|&b| b == b'A'));

        let req_seen = srv_handle.join().unwrap().unwrap();
        assert!(req_seen.starts_with("GET /ping HTTP/1.1"));

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
