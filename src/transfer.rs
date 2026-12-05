//! Bidirectional clipboard file (`CF_HDROP`), screenshot (`CF_DIB`), and text (`CF_UNICODETEXT`)
//! preparation, safe path sanitization, disk-backed chunked streaming, and temp staging cleanup.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::auth;
use crate::i18n::is_zh;
use crate::protocol::{
    FILE_BATCH_DROP_FLAG, MAX_CLIPBOARD_BYTES, MAX_FILE_CHUNK_BYTES, MAX_FILE_TRANSFER_BYTES,
    MAX_IMAGE_CLIP_BYTES, TcpMessage,
};
use crate::win32;

static NEXT_BATCH_ID: AtomicU32 = AtomicU32::new(1);

pub fn next_batch_id() -> u32 {
    (NEXT_BATCH_ID.fetch_add(1, Ordering::Relaxed) & 0x7FFF_FFFF).max(1)
}

#[derive(Debug, Clone)]
pub struct PreparedFile {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub enum ClipboardPayload {
    Files {
        fingerprint: [u8; 32],
        top_entries: Vec<String>,
        files: Vec<PreparedFile>,
        total_bytes: u64,
    },
    Text {
        fingerprint: [u8; 32],
        text: String,
    },
    Image {
        fingerprint: [u8; 32],
        dib: Vec<u8>,
    },
    TooLarge {
        total_bytes: u64,
    },
}

pub fn format_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

/// Inspect the local Windows clipboard (Files -> Text -> Image) and return a payload
/// ONLY if its content fingerprint differs from `last_hash`.
pub fn capture_changed_clipboard(last_hash: &[u8; 32]) -> Option<ClipboardPayload> {
    // 1. Check copied files / folders (CF_HDROP) first!
    if let Some(paths) = win32::get_clipboard_files() {
        return prepare_files_payload(&paths, Some(last_hash));
    }

    // 2. Check text (CF_UNICODETEXT)
    if let Some(text) = win32::get_clipboard_text()
        && !text.is_empty()
        && text.len() <= MAX_CLIPBOARD_BYTES
    {
        let mut buf = Vec::with_capacity(4 + text.len());
        buf.extend_from_slice(b"TXT:");
        buf.extend_from_slice(text.as_bytes());
        let fp = auth::sha256(&buf);
        if &fp != last_hash {
            return Some(ClipboardPayload::Text {
                fingerprint: fp,
                text,
            });
        }
        return None;
    }

    // 3. Check screenshot / bitmap image (CF_DIB)
    if let Some(dib) = win32::get_clipboard_dib(MAX_IMAGE_CLIP_BYTES) {
        let mut buf = Vec::with_capacity(4 + dib.len().min(65536) + 8);
        buf.extend_from_slice(b"DIB:");
        buf.extend_from_slice(&(dib.len() as u64).to_le_bytes());
        let fp = auth::sha256(&dib);
        buf.extend_from_slice(&fp);
        let full_fp = auth::sha256(&buf);
        if &full_fp != last_hash {
            return Some(ClipboardPayload::Image {
                fingerprint: full_fp,
                dib,
            });
        }
    }

    None
}

/// Prepare an explicit Drag-and-Drop list of local files/folders for direct copy to the Laptop Desktop.
/// Unlike clipboard polling, never skips duplicate fingerprints so re-dragging the same file always works.
pub fn prepare_dropped_files(paths: &[PathBuf]) -> Option<ClipboardPayload> {
    prepare_files_payload(paths, None)
}

fn prepare_files_payload(paths: &[PathBuf], last_hash: Option<&[u8; 32]>) -> Option<ClipboardPayload> {
    let mut top_entries = Vec::new();
    let mut files = Vec::new();
    let mut total_bytes: u64 = 0;

    for src in paths {
        let Some(name_os) = src.file_name() else {
            continue;
        };
        let top_name = name_os.to_string_lossy().to_string();
        if top_name.is_empty() || top_name.contains('/') || top_name.contains('\\') {
            continue;
        }
        let Ok(meta) = fs::metadata(src) else {
            continue;
        };
        if meta.is_file() {
            let sz = meta.len();
            total_bytes = total_bytes.saturating_add(sz);
            if total_bytes > MAX_FILE_TRANSFER_BYTES {
                return Some(ClipboardPayload::TooLarge { total_bytes });
            }
            top_entries.push(top_name.clone());
            files.push(PreparedFile {
                abs_path: src.clone(),
                rel_path: top_name,
                size: sz,
            });
        } else if meta.is_dir() {
            top_entries.push(top_name.clone());
            if let Err(oversize) = walk_dir_collect(src, &top_name, &mut files, &mut total_bytes) {
                return Some(ClipboardPayload::TooLarge {
                    total_bytes: oversize,
                });
            }
        }
    }

    if files.is_empty() {
        return None;
    }

    let fp = fingerprint_file_list(&files);
    if last_hash == Some(&fp) {
        return None;
    }

    Some(ClipboardPayload::Files {
        fingerprint: fp,
        top_entries,
        files,
        total_bytes,
    })
}

fn walk_dir_collect(
    dir: &Path,
    rel_prefix: &str,
    out: &mut Vec<PreparedFile>,
    total_bytes: &mut u64,
) -> Result<(), u64> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        if out.len() >= 2000 {
            break;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let rel = format!("{rel_prefix}/{name}");
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_file() {
            let sz = meta.len();
            *total_bytes = total_bytes.saturating_add(sz);
            if *total_bytes > MAX_FILE_TRANSFER_BYTES {
                return Err(*total_bytes);
            }
            out.push(PreparedFile {
                abs_path: path,
                rel_path: rel,
                size: sz,
            });
        } else if meta.is_dir() {
            walk_dir_collect(&path, &rel, out, total_bytes)?;
        }
    }
    Ok(())
}

/// Compute a stable fingerprint over relative paths + file sizes so echoing back from
/// the receiving PC's staging directory produces the EXACT SAME hash and never loops!
pub fn fingerprint_file_list(files: &[PreparedFile]) -> [u8; 32] {
    let mut data = Vec::with_capacity(files.len() * 48);
    data.extend_from_slice(b"FILES:");
    let mut sorted: Vec<(&str, u64)> = files.iter().map(|f| (f.rel_path.as_str(), f.size)).collect();
    sorted.sort_unstable();
    for (rel, sz) in sorted {
        data.extend_from_slice(rel.as_bytes());
        data.push(0);
        data.extend_from_slice(&sz.to_le_bytes());
    }
    auth::sha256(&data)
}

/// Sanitize a received relative path so it can NEVER escape the staging root directory.
pub fn sanitize_rel_path(rel: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for seg in rel.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains(':') {
            return None;
        }
        let p = Path::new(seg);
        let mut comps = p.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(os)), None) => out.push(os),
            _ => return None,
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

fn staging_root() -> PathBuf {
    // Use %PUBLIC%\RustKVM_Clip so files received by a LocalSystem service remain readable
    // by normal user Windows Explorer windows when pressing Ctrl+V!
    if let Ok(pub_dir) = std::env::var("PUBLIC")
        && !pub_dir.trim().is_empty()
    {
        return PathBuf::from(pub_dir).join("RustKVM_Clip");
    }
    std::env::temp_dir().join("RustKVM_Clip")
}

/// Keep at most the 2 newest staging folders so `%TEMP%\RustKVM_Clip` never accumulates bloat.
pub fn prune_old_staging_dirs(keep: usize) {
    let root = staging_root();
    let Ok(rd) = fs::read_dir(&root) else {
        return;
    };
    let mut dirs: Vec<(SystemTime, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.is_dir() {
                let m = e
                    .metadata()
                    .and_then(|md| md.modified())
                    .unwrap_or(UNIX_EPOCH);
                Some((m, p))
            } else {
                None
            }
        })
        .collect();
    dirs.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, old_dir) in dirs.into_iter().skip(keep) {
        let _ = fs::remove_dir_all(old_dir);
    }
}

/// Produce a stream of `TcpMessage` frames for a prepared `ClipboardPayload` (64 KiB chunks).
pub fn send_payload_chunks<F>(payload: ClipboardPayload, emit: F) -> io::Result<()>
where
    F: FnMut(TcpMessage) -> io::Result<()>,
{
    send_payload_chunks_inner(payload, false, emit)
}

/// Produce a stream of `TcpMessage` frames for an explicit Drag-and-Drop batch
/// (sets `FILE_BATCH_DROP_FLAG` on `batch_id` so receiver saves directly to the Laptop Desktop).
pub fn send_dropped_files_chunks<F>(payload: ClipboardPayload, emit: F) -> io::Result<()>
where
    F: FnMut(TcpMessage) -> io::Result<()>,
{
    send_payload_chunks_inner(payload, true, emit)
}

fn send_payload_chunks_inner<F>(
    payload: ClipboardPayload,
    is_drop: bool,
    mut emit: F,
) -> io::Result<()>
where
    F: FnMut(TcpMessage) -> io::Result<()>,
{
    match payload {
        ClipboardPayload::Text { text, .. } => emit(TcpMessage::ClipboardText(text)),
        ClipboardPayload::Image { dib, .. } => {
            let batch_id = next_batch_id();
            emit(TcpMessage::ImageStart {
                batch_id,
                total_bytes: dib.len() as u32,
            })?;
            for chunk in dib.chunks(MAX_FILE_CHUNK_BYTES) {
                emit(TcpMessage::ImageChunk {
                    batch_id,
                    data: chunk.to_vec(),
                })?;
            }
            emit(TcpMessage::ImageEnd { batch_id })
        }
        ClipboardPayload::Files {
            top_entries,
            files,
            total_bytes,
            ..
        } => {
            let mut batch_id = next_batch_id();
            if is_drop {
                batch_id |= FILE_BATCH_DROP_FLAG;
            }
            emit(TcpMessage::FileBatchStart {
                batch_id,
                total_files: files.len() as u32,
                total_bytes,
                top_entries,
            })?;
            let mut buf = vec![0u8; MAX_FILE_CHUNK_BYTES];
            for f in files {
                emit(TcpMessage::FileEntryStart {
                    batch_id,
                    rel_path: f.rel_path,
                    size: f.size,
                })?;
                let mut file = File::open(&f.abs_path)?;
                let mut remaining = f.size;
                while remaining > 0 {
                    let want = (remaining as usize).min(buf.len());
                    let n = file.read(&mut buf[..want])?;
                    if n == 0 {
                        break;
                    }
                    remaining -= n as u64;
                    emit(TcpMessage::FileChunk {
                        batch_id,
                        data: buf[..n].to_vec(),
                    })?;
                }
            }
            emit(TcpMessage::FileBatchEnd { batch_id })
        }
        ClipboardPayload::TooLarge { .. } => Ok(()),
    }
}

/// Choose a collision-safe path inside `dest_dir` (e.g. `report.pdf`, or `report (2).pdf` if taken).
pub fn unique_dest_path(dest_dir: &Path, name: &Path) -> PathBuf {
    let base = dest_dir.join(name);
    if !base.exists() {
        return base;
    }
    let stem = name
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.to_string_lossy().into_owned());
    let ext = name.extension().map(|e| e.to_string_lossy().into_owned());
    for n in 2..=999u32 {
        let candidate_name = match &ext {
            Some(e) if !e.is_empty() => format!("{stem} ({n}).{e}"),
            _ => format!("{stem} ({n})"),
        };
        let cand = dest_dir.join(candidate_name);
        if !cand.exists() {
            return cand;
        }
    }
    base
}

fn copy_path_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    let meta = fs::metadata(src)?;
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_path_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else {
        fs::copy(src, dst)?;
    }
    Ok(())
}

fn move_to_dest(src: &Path, dst: &Path) -> io::Result<()> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    copy_path_recursive(src, dst)?;
    if src.is_dir() {
        let _ = fs::remove_dir_all(src);
    } else {
        let _ = fs::remove_file(src);
    }
    Ok(())
}

/// Receiver state machine that reassembles incoming chunked file batches & images cleanly to disk.
#[derive(Default)]
pub struct IncomingTransfer {
    file_batch: Option<ActiveFileBatch>,
    image_batch: Option<ActiveImageBatch>,
}

struct ActiveFileBatch {
    batch_id: u32,
    staging_dir: PathBuf,
    top_entries: Vec<String>,
    total_files: u32,
    total_bytes: u64,
    received_files: Vec<PreparedFile>,
    current_file: Option<(File, String, u64)>,
}

struct ActiveImageBatch {
    batch_id: u32,
    expected: usize,
    data: Vec<u8>,
}

pub struct CompletedTransfer {
    pub fingerprint: [u8; 32],
    pub summary: String,
}

impl IncomingTransfer {
    pub fn on_file_batch_start(
        &mut self,
        batch_id: u32,
        total_files: u32,
        total_bytes: u64,
        top_entries: Vec<String>,
    ) {
        prune_old_staging_dirs(2);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let staging_dir = staging_root().join(format!("b_{ts}_{batch_id}"));
        let _ = fs::create_dir_all(&staging_dir);
        self.file_batch = Some(ActiveFileBatch {
            batch_id,
            staging_dir,
            top_entries,
            total_files,
            total_bytes,
            received_files: Vec::new(),
            current_file: None,
        });
    }

    pub fn on_file_entry_start(&mut self, batch_id: u32, rel_path: String, size: u64) {
        let Some(ref mut batch) = self.file_batch else {
            return;
        };
        if batch.batch_id != batch_id {
            return;
        }
        // Flush previous file if any
        if let Some((mut prev, prev_rel, prev_sz)) = batch.current_file.take() {
            let _ = prev.flush();
            batch.received_files.push(PreparedFile {
                abs_path: PathBuf::new(),
                rel_path: prev_rel,
                size: prev_sz,
            });
        }
        let Some(clean_rel) = sanitize_rel_path(&rel_path) else {
            return;
        };
        let full_path = batch.staging_dir.join(&clean_rel);
        if let Some(parent) = full_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(file) = File::create(&full_path) {
            batch.current_file = Some((file, rel_path, size));
        }
    }

    pub fn on_file_chunk(&mut self, batch_id: u32, data: &[u8]) {
        let Some(ref mut batch) = self.file_batch else {
            return;
        };
        if batch.batch_id != batch_id {
            return;
        }
        if let Some((ref mut file, _, _)) = batch.current_file {
            let _ = file.write_all(data);
        }
    }

    pub fn on_file_batch_end(&mut self, batch_id: u32) -> Option<CompletedTransfer> {
        let mut batch = self.file_batch.take()?;
        if batch.batch_id != batch_id {
            return None;
        }
        if let Some((mut prev, prev_rel, prev_sz)) = batch.current_file.take() {
            let _ = prev.flush();
            batch.received_files.push(PreparedFile {
                abs_path: PathBuf::new(),
                rel_path: prev_rel,
                size: prev_sz,
            });
        }

        let mut clip_paths = Vec::new();
        for top in &batch.top_entries {
            if let Some(clean) = sanitize_rel_path(top) {
                let p = batch.staging_dir.join(clean);
                if p.exists() {
                    clip_paths.push(p);
                }
            }
        }
        if clip_paths.is_empty() {
            return None;
        }

        let is_drop = (batch.batch_id & FILE_BATCH_DROP_FLAG) != 0;
        let fp = fingerprint_file_list(&batch.received_files);
        let first_name = batch
            .top_entries
            .first()
            .map(|s| s.as_str())
            .unwrap_or("file");
        let sz_str = format_size(batch.total_bytes);

        if is_drop {
            // Direct Drag-and-Drop: move straight onto the active interactive user's Desktop!
            let dest_root = win32::active_user_desktop_dir().unwrap_or_else(|| batch.staging_dir.clone());
            let _ = fs::create_dir_all(&dest_root);
            let mut final_paths = Vec::new();
            for src in &clip_paths {
                if let Some(name) = src.file_name() {
                    let dst = unique_dest_path(&dest_root, Path::new(name));
                    if move_to_dest(src, &dst).is_ok() {
                        final_paths.push(dst);
                    }
                }
            }
            if final_paths.is_empty() {
                return None;
            }
            let _ = fs::remove_dir_all(&batch.staging_dir);
            win32::notify_shell_dir_updated(&dest_root);
            // Also put onto clipboard so the user can immediately Ctrl+V into any open folder if desired
            let _ = win32::set_clipboard_files(&final_paths);

            let summary = if is_zh() {
                if final_paths.len() == 1 {
                    format!(
                        "[拖拽接收] 已将「{first_name}」({sz_str}) 直接拷贝到桌面（{}）！",
                        dest_root.display()
                    )
                } else {
                    format!(
                        "[拖拽接收] 已将 {} 项（共 {} 个文件，{sz_str}）直接拷贝到桌面！",
                        final_paths.len(),
                        batch.total_files
                    )
                }
            } else if final_paths.len() == 1 {
                format!(
                    "[Drop] Copied '{first_name}' ({sz_str}) directly to Desktop ({})!",
                    dest_root.display()
                )
            } else {
                format!(
                    "[Drop] Copied {} items ({} files, {sz_str}) directly to Desktop!",
                    final_paths.len(),
                    batch.total_files
                )
            };

            return Some(CompletedTransfer {
                fingerprint: fp,
                summary,
            });
        }

        let ok = win32::set_clipboard_files(&clip_paths);
        if !ok {
            return None;
        }

        let summary = if is_zh() {
            if batch.top_entries.len() == 1 {
                format!("[剪贴板] 已接收文件「{first_name}」({sz_str})，可直接 Ctrl+V 粘贴！")
            } else {
                format!(
                    "[剪贴板] 已接收 {} 项（共 {} 个文件，{sz_str}），可直接 Ctrl+V 粘贴！",
                    batch.top_entries.len(),
                    batch.total_files
                )
            }
        } else if batch.top_entries.len() == 1 {
            format!("[Clipboard] Received '{first_name}' ({sz_str}) — ready to Ctrl+V!")
        } else {
            format!(
                "[Clipboard] Received {} items ({} files, {sz_str}) — ready to Ctrl+V!",
                batch.top_entries.len(),
                batch.total_files
            )
        };

        Some(CompletedTransfer {
            fingerprint: fp,
            summary,
        })
    }

    pub fn on_image_start(&mut self, batch_id: u32, total_bytes: u32) {
        let cap = (total_bytes as usize).min(MAX_IMAGE_CLIP_BYTES);
        self.image_batch = Some(ActiveImageBatch {
            batch_id,
            expected: cap,
            data: Vec::with_capacity(cap),
        });
    }

    pub fn on_image_chunk(&mut self, batch_id: u32, chunk: &[u8]) {
        if let Some(ref mut img) = self.image_batch
            && img.batch_id == batch_id
            && img.data.len() + chunk.len() <= MAX_IMAGE_CLIP_BYTES
        {
            img.data.extend_from_slice(chunk);
        }
    }

    pub fn on_image_end(&mut self, batch_id: u32) -> Option<CompletedTransfer> {
        let img = self.image_batch.take()?;
        if img.batch_id != batch_id || img.data.len() < 40 {
            return None;
        }
        let _ = img.expected;
        let mut buf = Vec::with_capacity(44);
        buf.extend_from_slice(b"DIB:");
        buf.extend_from_slice(&(img.data.len() as u64).to_le_bytes());
        buf.extend_from_slice(&auth::sha256(&img.data));
        let fp = auth::sha256(&buf);

        if !win32::set_clipboard_dib(&img.data) {
            return None;
        }
        let sz_str = format_size(img.data.len() as u64);
        let summary = if is_zh() {
            format!("[剪贴板] 已接收截图/图片 ({sz_str})，可直接 Ctrl+V 粘贴！")
        } else {
            format!("[Clipboard] Received image ({sz_str}) — ready to Ctrl+V!")
        };
        Some(CompletedTransfer {
            fingerprint: fp,
            summary,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_rel_path_blocks_traversal() {
        assert!(sanitize_rel_path("../evil.exe").is_none());
        assert!(sanitize_rel_path("a/../../evil.exe").is_none());
        assert!(sanitize_rel_path("C:\\Windows\\cmd.exe").is_none());
        assert!(sanitize_rel_path("/abs/path").is_none());
        assert_eq!(
            sanitize_rel_path("MyApp/sub/rust-kvm.exe").unwrap(),
            PathBuf::from("MyApp").join("sub").join("rust-kvm.exe")
        );
    }

    #[test]
    fn test_chunked_file_stream_roundtrip() {
        let dir = std::env::temp_dir().join("rkvm_unit_test_src");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src_file = dir.join("sample_prog.bin");
        let payload_bytes: Vec<u8> = (0..(150_000usize)).map(|i| (i % 251) as u8).collect();
        fs::write(&src_file, &payload_bytes).unwrap();

        let prepared = prepare_files_payload(&[src_file.clone()], Some(&[0u8; 32])).unwrap();
        let ClipboardPayload::Files {
            fingerprint: orig_fp,
            ..
        } = &prepared
        else {
            panic!("expected Files payload");
        };
        let orig_fp = *orig_fp;
        let mut frames = Vec::new();
        send_payload_chunks(prepared, |m| {
            frames.push(m);
            Ok(())
        })
        .unwrap();

        // 150 KB -> 3 chunks (64K + 64K + ~22K) + BatchStart + EntryStart + BatchEnd = 6 frames
        assert_eq!(frames.len(), 6);

        // Verify reassembly into staging directory
        let mut rx = IncomingTransfer::default();
        for f in frames {
            match f {
                TcpMessage::FileBatchStart {
                    batch_id,
                    total_files,
                    total_bytes,
                    top_entries,
                } => rx.on_file_batch_start(batch_id, total_files, total_bytes, top_entries),
                TcpMessage::FileEntryStart {
                    batch_id,
                    rel_path,
                    size,
                } => rx.on_file_entry_start(batch_id, rel_path, size),
                TcpMessage::FileChunk { batch_id, data } => rx.on_file_chunk(batch_id, &data),
                TcpMessage::FileBatchEnd { batch_id } => {
                    let prev_clip = win32::get_clipboard_text();
                    let st_dir = rx.file_batch.as_ref().unwrap().staging_dir.clone();
                    let staged_file = st_dir.join("sample_prog.bin");
                    assert_eq!(fs::read(&staged_file).unwrap(), payload_bytes);
                    if let Some(done) = rx.on_file_batch_end(batch_id) {
                        let clip_files = win32::get_clipboard_files().unwrap();
                        assert_eq!(clip_files, vec![staged_file.clone()]);
                        assert_eq!(fs::read(&clip_files[0]).unwrap(), payload_bytes);
                        assert!(prepare_files_payload(&clip_files, Some(&done.fingerprint)).is_none());
                        assert!(prepare_dropped_files(&clip_files).is_some());
                    } else {
                        // Headless / sandboxed desktops (e.g. WinSta0\exebox) deny OpenClipboard(0);
                        // verify chunked staging + dedup/drop payload helpers directly.
                        assert!(prepare_files_payload(&[staged_file.clone()], Some(&orig_fp)).is_none());
                        assert!(prepare_dropped_files(&[staged_file]).is_some());
                    }
                    let _ = fs::remove_dir_all(st_dir);
                    if let Some(txt) = prev_clip {
                        let _ = win32::set_clipboard_text(&txt);
                    }
                }
                _ => {}
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_unique_dest_path_avoids_overwrite() {
        let dir = std::env::temp_dir().join("rkvm_unit_test_unique_dest");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let p1 = unique_dest_path(&dir, Path::new("report.pdf"));
        assert_eq!(p1, dir.join("report.pdf"));
        fs::write(&p1, b"v1").unwrap();

        let p2 = unique_dest_path(&dir, Path::new("report.pdf"));
        assert_eq!(p2, dir.join("report (2).pdf"));
        fs::write(&p2, b"v2").unwrap();

        let p3 = unique_dest_path(&dir, Path::new("report.pdf"));
        assert_eq!(p3, dir.join("report (3).pdf"));

        let d1 = unique_dest_path(&dir, Path::new("proj"));
        assert_eq!(d1, dir.join("proj"));
        fs::create_dir_all(&d1).unwrap();

        let d2 = unique_dest_path(&dir, Path::new("proj"));
        assert_eq!(d2, dir.join("proj (2)"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_dropped_files_sets_drop_flag() {
        let dir = std::env::temp_dir().join("rkvm_unit_test_drop_flag");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src_file = dir.join("hello.txt");
        fs::write(&src_file, b"rustkvm drag drop").unwrap();

        let prepared = prepare_dropped_files(&[src_file]).unwrap();
        let mut frames = Vec::new();
        send_dropped_files_chunks(prepared, |m| {
            frames.push(m);
            Ok(())
        })
        .unwrap();

        assert!(frames.len() >= 4);
        for f in frames {
            match f {
                TcpMessage::FileBatchStart { batch_id, .. }
                | TcpMessage::FileEntryStart { batch_id, .. }
                | TcpMessage::FileChunk { batch_id, .. }
                | TcpMessage::FileBatchEnd { batch_id } => {
                    assert_ne!(batch_id & FILE_BATCH_DROP_FLAG, 0);
                }
                _ => panic!("unexpected frame in drop stream"),
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
