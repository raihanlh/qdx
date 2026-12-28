//! Fast, zero-dependency local Postman data discovery and read-only cache extraction.
//!
//! Discovers:
//! 1. Automatic desktop backup dumps (`backup-*.json`) in the OS-standard Postman data dir
//! 2. Local Postman export files (`*.postman_*.json` and bulk export `.zip` archives) in
//!    `~/Postman` and `~/Downloads` (shallow, bounded, symlink-safe)
//! 3. Electron IndexedDB LevelDB caches (`*.indexeddb.leveldb`) under Postman's data dir
//!    and `Partitions/*` — read strictly read-only without touching `LOCK` files, `Cookies`,
//!    `Local Storage`, or session tokens.
//!
//! Security & performance invariants:
//! - Pure safe Rust (`0 unsafe`), zero new crate dependencies.
//! - Discovery is metadata-only and never parses file contents up front.
//! - Symlinks are always skipped via `fs::symlink_metadata`.
//! - Hard caps on scanned entries, LevelDB files, Snappy block size, and V8 clone depth/nodes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::ImportBundle;
use super::postman::{BundleParts, ingest_json_value, ingest_v1_collection_doc, push_warning};
use crate::error::{ApiError, Result};

/// Maximum directory entries inspected per scanned folder during discovery.
const MAX_SCAN_ENTRIES_PER_DIR: usize = 512;

/// Maximum discovered candidates returned to callers.
const MAX_DISCOVERED_SOURCES: usize = 32;

/// Maximum `.ldb`/`.sst`/`.log` files read from a single LevelDB directory.
const MAX_LEVELDB_FILES: usize = 32;

/// Maximum bytes read from any single `.ldb`/`.sst`/`.log` file (16 MiB).
const MAX_LEVELDB_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum cumulative bytes accumulated across a single LevelDB extraction (64 MiB).
const MAX_LEVELDB_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Maximum uncompressed size of any single Snappy-compressed LevelDB block (4 MiB).
const MAX_SNAPPY_BLOCK_BYTES: usize = 4 * 1024 * 1024;

/// Maximum nesting depth when decoding V8 structured-clone values.
const MAX_V8_DEPTH: usize = 24;

/// Maximum total AST/value nodes decoded from a single V8 structured-clone record.
const MAX_V8_NODES: usize = 8_192;

/// LevelDB SSTable footer magic (`kTableMagicNumber`).
const LEVELDB_TABLE_MAGIC: u64 = 0xdb47_7524_8b80_fb57;

/// LevelDB SSTable fixed footer length (two 20-byte handles + 8-byte magic).
const LEVELDB_FOOTER_LEN: usize = 48;

/// LevelDB write-ahead log fixed block size (32 KiB).
const LEVELDB_LOG_BLOCK_SIZE: usize = 32 * 1024;

/// LevelDB log record header length (`crc:4`, `len:2`, `type:1`).
const LEVELDB_LOG_HEADER_LEN: usize = 7;

/// Classification of a locally discovered Postman data source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PostmanSourceKind {
    BackupJson,
    ExportJson,
    ExportZip,
    IndexedDb,
}

impl PostmanSourceKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::BackupJson => "Backup",
            Self::ExportJson => "Export JSON",
            Self::ExportZip => "Export archive",
            Self::IndexedDb => "Local cache (best-effort)",
        }
    }

    const fn priority(self) -> u8 {
        match self {
            Self::BackupJson => 0,
            Self::ExportZip => 1,
            Self::ExportJson => 2,
            Self::IndexedDb => 3,
        }
    }
}

/// Metadata for one discovered local Postman data source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPostmanSource {
    pub kind: PostmanSourceKind,
    pub path: PathBuf,
    pub label: String,
    pub detail: String,
    pub modified_unix_secs: Option<u64>,
    pub size_bytes: u64,
}

/// Result of scanning the local machine for Postman backups, exports, and caches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostmanDiscoveryResult {
    pub app_dir_found: Option<PathBuf>,
    pub sources: Vec<DiscoveredPostmanSource>,
    pub notes: Vec<String>,
}

/// Returns OS-standard Postman Desktop data directories (deduplicated).
#[must_use]
pub fn default_postman_app_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = home_dir() {
        #[cfg(target_os = "macos")]
        {
            push_unique(&mut dirs, home.join("Library/Application Support/Postman"));
        }
        #[cfg(not(target_os = "macos"))]
        {
            if let Some(config) = config_dir() {
                push_unique(&mut dirs, config.join("Postman"));
            }
            push_unique(&mut dirs, home.join(".config/Postman"));
        }
    }
    dirs
}

/// Returns OS-standard folders where users commonly keep Postman exports.
#[must_use]
pub fn default_postman_export_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = home_dir() {
        push_unique(&mut dirs, home.join("Postman"));
        push_unique(&mut dirs, home.join("Postman/files"));
        push_unique(&mut dirs, home.join("Downloads"));
    }
    dirs
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

#[cfg(not(target_os = "macos"))]
fn config_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .or_else(|| std::env::var_os("APPDATA"))
        .map(PathBuf::from)
}

fn push_unique(list: &mut Vec<PathBuf>, path: PathBuf) {
    if !list.contains(&path) {
        list.push(path);
    }
}

/// Scans local Postman directories (or `override_dir`) using bounded, symlink-safe
/// metadata-only reads. Never reads file contents, `Cookies`, `Local Storage`, or session tokens.
#[must_use]
pub fn discover_postman_sources(override_dir: Option<&Path>) -> PostmanDiscoveryResult {
    let mut result = PostmanDiscoveryResult::default();
    let mut seen_paths = HashSet::new();

    if let Some(dir) = override_dir {
        if is_real_dir(dir) {
            result.app_dir_found = Some(dir.to_path_buf());
            scan_app_dir(dir, &mut seen_paths, &mut result.sources);
            scan_export_dir(dir, &mut seen_paths, &mut result.sources);
        }
    } else {
        for app_dir in default_postman_app_dirs() {
            if is_real_dir(&app_dir) {
                if result.app_dir_found.is_none() {
                    result.app_dir_found = Some(app_dir.clone());
                }
                scan_app_dir(&app_dir, &mut seen_paths, &mut result.sources);
            }
        }
        for export_dir in default_postman_export_dirs() {
            if is_real_dir(&export_dir) {
                scan_export_dir(&export_dir, &mut seen_paths, &mut result.sources);
            }
        }
    }

    result.sources.sort_by(|a, b| {
        a.kind
            .priority()
            .cmp(&b.kind.priority())
            .then_with(|| match a.kind {
                PostmanSourceKind::IndexedDb => b.size_bytes.cmp(&a.size_bytes),
                _ => b.modified_unix_secs.cmp(&a.modified_unix_secs),
            })
            .then_with(|| a.label.cmp(&b.label))
    });
    result.sources.truncate(MAX_DISCOVERED_SOURCES);

    let has_backup = result
        .sources
        .iter()
        .any(|s| s.kind == PostmanSourceKind::BackupJson);
    if result.app_dir_found.is_some() && !has_backup {
        result.notes.push(
            "Postman Desktop was detected without local backup-*.json files. Use the Postman API \
             tab or Postman Settings → Data → Export Data (.zip) to import cloud-synced \
             workspaces."
                .into(),
        );
    }

    result
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_dir())
        .unwrap_or(false)
}

fn is_real_file(path: &Path) -> Option<fs::Metadata> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_file() && meta.len() > 0 {
        Some(meta)
    } else {
        None
    }
}

fn modified_secs(meta: &fs::Metadata) -> Option<u64> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
}

fn scan_app_dir(
    app_dir: &Path,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<DiscoveredPostmanSource>,
) {
    let Ok(entries) = fs::read_dir(app_dir) else {
        return;
    };
    for entry in entries.take(MAX_SCAN_ENTRIES_PER_DIR).flatten() {
        let path = entry.path();
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        let lower = name.to_ascii_lowercase();

        if lower.starts_with("backup-")
            && lower.ends_with(".json")
            && let Some(meta) = is_real_file(&path)
            && seen.insert(path.clone())
        {
            out.push(DiscoveredPostmanSource {
                kind: PostmanSourceKind::BackupJson,
                path,
                label: name.into_owned(),
                detail: "Automatic Postman backup dump".into(),
                modified_unix_secs: modified_secs(&meta),
                size_bytes: meta.len(),
            });
        }
    }
}

fn scan_export_dir(
    dir: &Path,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<DiscoveredPostmanSource>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.take(MAX_SCAN_ENTRIES_PER_DIR).flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let lower = name.to_ascii_lowercase();
        let kind = if lower.contains(".postman_") && lower.ends_with(".json") {
            Some((PostmanSourceKind::ExportJson, "Postman export JSON"))
        } else if lower.contains("postman") && lower.ends_with(".zip") {
            Some((PostmanSourceKind::ExportZip, "Postman export archive"))
        } else {
            None
        };
        if let Some((kind, detail)) = kind
            && let Some(meta) = is_real_file(&path)
            && seen.insert(path.clone())
        {
            out.push(DiscoveredPostmanSource {
                kind,
                path,
                label: name,
                detail: detail.into(),
                modified_unix_secs: modified_secs(&meta),
                size_bytes: meta.len(),
            });
        }
    }
}

/// Returns `true` when `path` is a non-symlink directory resembling a LevelDB store.
#[must_use]
pub fn is_leveldb_dir(path: &Path) -> bool {
    if !is_real_dir(path) {
        return false;
    }
    let ends_leveldb = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().ends_with(".indexeddb.leveldb"));
    let has_current = is_real_file(&path.join("CURRENT")).is_some();
    if !ends_leveldb && !has_current {
        return false;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return false;
    };
    for entry in entries.take(MAX_SCAN_ENTRIES_PER_DIR).flatten() {
        let p = entry.path();
        if let Some(ext) = p.extension().and_then(|e| e.to_str())
            && matches!(ext.to_ascii_lowercase().as_str(), "ldb" | "sst" | "log")
            && is_real_file(&p).is_some()
        {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Bounded pure-Rust Snappy block decompression
// ---------------------------------------------------------------------------

/// Decompresses a Snappy-compressed block with a hard output size bound.
fn decompress_snappy_bounded(input: &[u8], max_out: usize) -> Result<Vec<u8>> {
    let (uncompressed_len_u64, mut pos) = decode_varint(input, 0)?;
    let uncompressed_len = usize::try_from(uncompressed_len_u64)
        .map_err(|_| ApiError::Import("snappy block length overflows usize".into()))?;
    if uncompressed_len > max_out {
        return Err(ApiError::Import(format!(
            "snappy block declares {uncompressed_len} bytes, exceeding limit {max_out}"
        )));
    }

    let mut out = Vec::with_capacity(uncompressed_len.min(64 * 1024));
    while pos < input.len() {
        let tag = input[pos];
        pos += 1;
        match tag & 0x03 {
            0 => {
                // Literal bytes.
                let short = (tag >> 2) as usize;
                let len = if short < 60 {
                    short + 1
                } else {
                    let extra = short - 59; // 1..=4 bytes
                    if pos + extra > input.len() {
                        return Err(ApiError::Import("truncated snappy literal length".into()));
                    }
                    let mut buf = [0u8; 4];
                    buf[..extra].copy_from_slice(&input[pos..pos + extra]);
                    pos += extra;
                    u32::from_le_bytes(buf) as usize + 1
                };
                if pos + len > input.len() {
                    return Err(ApiError::Import("truncated snappy literal payload".into()));
                }
                if out.len().saturating_add(len) > uncompressed_len {
                    return Err(ApiError::Import("snappy literal exceeds declared length".into()));
                }
                out.extend_from_slice(&input[pos..pos + len]);
                pos += len;
            }
            1 => {
                // Copy with 1-byte offset.
                if pos >= input.len() {
                    return Err(ApiError::Import("truncated snappy copy-1 offset".into()));
                }
                let len = (((tag >> 2) & 0x07) as usize) + 4;
                let offset = ((((tag & 0xe0) as usize) << 3) | (input[pos] as usize)) & 0x07ff;
                pos += 1;
                snappy_copy(&mut out, offset, len, uncompressed_len)?;
            }
            2 => {
                // Copy with 2-byte LE offset.
                if pos + 2 > input.len() {
                    return Err(ApiError::Import("truncated snappy copy-2 offset".into()));
                }
                let len = ((tag >> 2) as usize) + 1;
                let offset = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
                pos += 2;
                snappy_copy(&mut out, offset, len, uncompressed_len)?;
            }
            _ => {
                // Copy with 4-byte LE offset.
                if pos + 4 > input.len() {
                    return Err(ApiError::Import("truncated snappy copy-4 offset".into()));
                }
                let len = ((tag >> 2) as usize) + 1;
                let offset =
                    u32::from_le_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]])
                        as usize;
                pos += 4;
                snappy_copy(&mut out, offset, len, uncompressed_len)?;
            }
        }
    }

    if out.len() != uncompressed_len {
        return Err(ApiError::Import(
            "snappy decompressed length mismatch".into(),
        ));
    }
    Ok(out)
}

fn snappy_copy(out: &mut Vec<u8>, offset: usize, len: usize, max_len: usize) -> Result<()> {
    if offset == 0 || offset > out.len() {
        return Err(ApiError::Import("invalid snappy copy offset".into()));
    }
    if out.len().saturating_add(len) > max_len {
        return Err(ApiError::Import("snappy copy exceeds declared length".into()));
    }
    let start = out.len() - offset;
    for i in 0..len {
        let byte = out[start + i];
        out.push(byte);
    }
    Ok(())
}

fn decode_varint(bytes: &[u8], mut pos: usize) -> Result<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while pos < bytes.len() && shift < 64 {
        let b = bytes[pos];
        pos += 1;
        result |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok((result, pos));
        }
        shift += 7;
    }
    Err(ApiError::Import("invalid or truncated varint".into()))
}

// ---------------------------------------------------------------------------
// Read-only LevelDB SSTable (.ldb/.sst) & WAL (.log) reader
// ---------------------------------------------------------------------------

fn read_leveldb_block(table: &[u8], offset: usize, size: usize) -> Result<Vec<u8>> {
    // 5-byte trailer after block contents: 1-byte compression type + 4-byte CRC32.
    let end = offset
        .checked_add(size)
        .and_then(|e| e.checked_add(5))
        .ok_or_else(|| ApiError::Import("leveldb block handle overflow".into()))?;
    if end > table.len() {
        return Err(ApiError::Import("leveldb block extends past EOF".into()));
    }
    let raw = &table[offset..offset + size];
    let compression = table[offset + size];
    match compression {
        0 => {
            if raw.len() > MAX_SNAPPY_BLOCK_BYTES {
                return Err(ApiError::Import("leveldb raw block exceeds limit".into()));
            }
            Ok(raw.to_vec())
        }
        1 => decompress_snappy_bounded(raw, MAX_SNAPPY_BLOCK_BYTES),
        _ => Err(ApiError::Import(format!(
            "unsupported leveldb compression type {compression}"
        ))),
    }
}

fn iter_leveldb_block_entries(block: &[u8]) -> Vec<(&[u8], Vec<u8>)> {
    if block.len() < 4 {
        return Vec::new();
    }
    let num_restarts = u32::from_le_bytes([
        block[block.len() - 4],
        block[block.len() - 3],
        block[block.len() - 2],
        block[block.len() - 1],
    ]) as usize;
    let trailer_bytes = num_restarts.saturating_mul(4).saturating_add(4);
    if trailer_bytes > block.len() {
        return Vec::new();
    }
    let limit = block.len() - trailer_bytes;
    let mut pos = 0usize;
    let mut prev_key = Vec::new();
    let mut entries = Vec::new();

    while pos < limit {
        let Ok((shared, p1)) = decode_varint(block, pos) else {
            break;
        };
        let Ok((non_shared, p2)) = decode_varint(block, p1) else {
            break;
        };
        let Ok((val_len, p3)) = decode_varint(block, p2) else {
            break;
        };
        let (Ok(shared), Ok(non_shared), Ok(val_len)) = (
            usize::try_from(shared),
            usize::try_from(non_shared),
            usize::try_from(val_len),
        ) else {
            break;
        };
        if shared > prev_key.len() {
            break;
        }
        let val_start = match p3.checked_add(non_shared) {
            Some(s) if s <= limit => s,
            _ => break,
        };
        let val_end = match val_start.checked_add(val_len) {
            Some(e) if e <= limit => e,
            _ => break,
        };
        prev_key.truncate(shared);
        prev_key.extend_from_slice(&block[p3..val_start]);
        entries.push((&block[val_start..val_end], prev_key.clone()));
        pos = val_end;
    }
    entries
}

fn read_ldb_values(bytes: &[u8], out: &mut Vec<Vec<u8>>, budget: &mut usize) {
    if bytes.len() < LEVELDB_FOOTER_LEN {
        return;
    }
    let footer = &bytes[bytes.len() - LEVELDB_FOOTER_LEN..];
    let magic = u64::from_le_bytes([
        footer[40], footer[41], footer[42], footer[43], footer[44], footer[45], footer[46],
        footer[47],
    ]);
    if magic != LEVELDB_TABLE_MAGIC {
        return;
    }

    // Skip metaindex handle, decode index handle.
    let Ok((_, p1)) = decode_varint(footer, 0) else {
        return;
    };
    let Ok((_, p2)) = decode_varint(footer, p1) else {
        return;
    };
    let Ok((idx_off, p3)) = decode_varint(footer, p2) else {
        return;
    };
    let Ok((idx_size, _)) = decode_varint(footer, p3) else {
        return;
    };
    let (Ok(idx_off), Ok(idx_size)) = (usize::try_from(idx_off), usize::try_from(idx_size)) else {
        return;
    };

    let Ok(index_block) = read_leveldb_block(bytes, idx_off, idx_size) else {
        return;
    };

    for (handle_bytes, _) in iter_leveldb_block_entries(&index_block) {
        let Ok((blk_off, hp1)) = decode_varint(handle_bytes, 0) else {
            continue;
        };
        let Ok((blk_size, _)) = decode_varint(handle_bytes, hp1) else {
            continue;
        };
        let (Ok(blk_off), Ok(blk_size)) = (usize::try_from(blk_off), usize::try_from(blk_size))
        else {
            continue;
        };
        let Ok(data_block) = read_leveldb_block(bytes, blk_off, blk_size) else {
            continue;
        };
        for (val, _) in iter_leveldb_block_entries(&data_block) {
            if val.is_empty() {
                continue;
            }
            if val.len() > *budget {
                *budget = 0;
                return;
            }
            *budget -= val.len();
            out.push(val.to_vec());
        }
    }
}

fn read_log_values(bytes: &[u8], out: &mut Vec<Vec<u8>>, budget: &mut usize) {
    let mut block_start = 0usize;
    let mut assembled = Vec::new();
    let mut assembling = false;

    while block_start < bytes.len() {
        let block_end = (block_start + LEVELDB_LOG_BLOCK_SIZE).min(bytes.len());
        let mut pos = block_start;
        while pos + LEVELDB_LOG_HEADER_LEN <= block_end {
            let rec_len = u16::from_le_bytes([bytes[pos + 4], bytes[pos + 5]]) as usize;
            let rec_type = bytes[pos + 6];
            pos += LEVELDB_LOG_HEADER_LEN;
            if pos + rec_len > block_end {
                break;
            }
            let payload = &bytes[pos..pos + rec_len];
            pos += rec_len;
            match rec_type {
                1 => {
                    // Full record
                    assembling = false;
                    assembled.clear();
                    extract_write_batch_values(payload, out, budget);
                }
                2 => {
                    // First fragment
                    assembling = true;
                    assembled.clear();
                    if assembled.len().saturating_add(payload.len()) <= MAX_SNAPPY_BLOCK_BYTES {
                        assembled.extend_from_slice(payload);
                    } else {
                        assembling = false;
                    }
                }
                3 if assembling => {
                    // Middle fragment
                    if assembled.len().saturating_add(payload.len()) <= MAX_SNAPPY_BLOCK_BYTES {
                        assembled.extend_from_slice(payload);
                    } else {
                        assembling = false;
                        assembled.clear();
                    }
                }
                4 if assembling => {
                    // Last fragment
                    if assembled.len().saturating_add(payload.len()) <= MAX_SNAPPY_BLOCK_BYTES {
                        assembled.extend_from_slice(payload);
                        extract_write_batch_values(&assembled, out, budget);
                    }
                    assembling = false;
                    assembled.clear();
                }
                _ => {
                    assembling = false;
                    assembled.clear();
                }
            }
            if *budget == 0 {
                return;
            }
        }
        block_start += LEVELDB_LOG_BLOCK_SIZE;
    }
}

fn extract_write_batch_values(batch: &[u8], out: &mut Vec<Vec<u8>>, budget: &mut usize) {
    // 8-byte sequence number + 4-byte count
    if batch.len() < 12 {
        return;
    }
    let count = u32::from_le_bytes([batch[8], batch[9], batch[10], batch[11]]) as usize;
    let mut pos = 12usize;
    for _ in 0..count.min(100_000) {
        if pos >= batch.len() {
            break;
        }
        let kind = batch[pos];
        pos += 1;
        let Ok((klen, p1)) = decode_varint(batch, pos) else {
            break;
        };
        let Ok(klen) = usize::try_from(klen) else {
            break;
        };
        pos = match p1.checked_add(klen) {
            Some(p) if p <= batch.len() => p,
            _ => break,
        };
        if kind == 1 {
            // Put
            let Ok((vlen, vp1)) = decode_varint(batch, pos) else {
                break;
            };
            let Ok(vlen) = usize::try_from(vlen) else {
                break;
            };
            let vend = match vp1.checked_add(vlen) {
                Some(e) if e <= batch.len() => e,
                _ => break,
            };
            let val = &batch[vp1..vend];
            if !val.is_empty() {
                if val.len() > *budget {
                    *budget = 0;
                    return;
                }
                *budget -= val.len();
                out.push(val.to_vec());
            }
            pos = vend;
        } else if kind != 0 {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Bounded V8 structured-clone subset decoder
// ---------------------------------------------------------------------------

struct V8Decoder<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes_left: usize,
    refs: Vec<Value>,
}

impl<'a> V8Decoder<'a> {
    fn new(bytes: &'a [u8], pos: usize) -> Self {
        Self {
            bytes,
            pos,
            nodes_left: MAX_V8_NODES,
            refs: Vec::new(),
        }
    }

    fn read_byte(&mut self) -> Option<u8> {
        let b = *self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_varint_u64(&mut self) -> Option<u64> {
        let (val, next) = decode_varint(self.bytes, self.pos).ok()?;
        self.pos = next;
        Some(val)
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn decode(&mut self, depth: usize) -> Option<Value> {
        if depth > MAX_V8_DEPTH || self.nodes_left == 0 {
            return None;
        }
        self.nodes_left -= 1;

        let tag = loop {
            let b = self.read_byte()?;
            if b != 0 {
                break b;
            }
        };

        match tag {
            b'0' | b'_' => Some(Value::Null),
            b'T' => Some(Value::Bool(true)),
            b'F' => Some(Value::Bool(false)),
            b'I' => {
                let raw = self.read_varint_u64()? as u32;
                let signed = ((raw >> 1) as i32) ^ -((raw & 1) as i32);
                Some(Value::Number(signed.into()))
            }
            b'U' => {
                let raw = self.read_varint_u64()? as u32;
                Some(Value::Number(raw.into()))
            }
            b'N' => {
                let raw = self.read_bytes(8)?;
                let num = f64::from_le_bytes(raw.try_into().ok()?);
                serde_json::Number::from_f64(num).map(Value::Number).or(Some(Value::Null))
            }
            b'D' => {
                let raw = self.read_bytes(8)?;
                let ms = f64::from_le_bytes(raw.try_into().ok()?);
                serde_json::Number::from_f64(ms).map(Value::Number).or(Some(Value::Null))
            }
            b'"' => {
                let len = usize::try_from(self.read_varint_u64()?).ok()?;
                let raw = self.read_bytes(len)?;
                let s: String = raw.iter().map(|&b| char::from(b)).collect();
                Some(Value::String(s))
            }
            b'c' => {
                let len = usize::try_from(self.read_varint_u64()?).ok()?;
                if !len.is_multiple_of(2) {
                    return None;
                }
                let raw = self.read_bytes(len)?;
                let units: Vec<u16> = raw
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                Some(Value::String(String::from_utf16_lossy(&units)))
            }
            b'o' => {
                let mut map = Map::new();
                let ref_idx = self.refs.len();
                self.refs.push(Value::Null);
                while let Some(key) = self.decode(depth + 1) {
                    if let Value::String(ref k) = key
                        && k == "{"
                    {
                        break;
                    }
                    // Look for EndJSObject marker `{` directly when peeked before decode.
                    let val = self.decode(depth + 1)?;
                    if let Value::String(k) = key {
                        map.insert(k, val);
                    }
                    if self.bytes.get(self.pos) == Some(&b'{') {
                        self.pos += 1;
                        let _ = self.read_varint_u64(); // property count
                        break;
                    }
                }
                let obj = Value::Object(map);
                if let Some(slot) = self.refs.get_mut(ref_idx) {
                    *slot = obj.clone();
                }
                Some(obj)
            }
            b'A' => {
                let len = usize::try_from(self.read_varint_u64()?).ok()?.min(MAX_V8_NODES);
                let ref_idx = self.refs.len();
                self.refs.push(Value::Null);
                let mut arr = Vec::with_capacity(len.min(64));
                for _ in 0..len {
                    arr.push(self.decode(depth + 1)?);
                }
                // Trailing `$` (kEndDenseJSArray) + optional trailing properties skipped softly.
                if self.bytes.get(self.pos) == Some(&b'$') {
                    self.pos += 1;
                    let _ = self.read_varint_u64();
                    let _ = self.read_varint_u64();
                }
                let out = Value::Array(arr);
                if let Some(slot) = self.refs.get_mut(ref_idx) {
                    *slot = out.clone();
                }
                Some(out)
            }
            b'a' => {
                let len = usize::try_from(self.read_varint_u64()?).ok()?.min(MAX_V8_NODES);
                let ref_idx = self.refs.len();
                self.refs.push(Value::Null);
                let mut arr = vec![Value::Null; len.min(256)];
                while self.bytes.get(self.pos) != Some(&b'@') {
                    let key = self.decode(depth + 1)?;
                    let val = self.decode(depth + 1)?;
                    if let Some(i) = key.as_u64().and_then(|u| usize::try_from(u).ok())
                        && i < arr.len()
                    {
                        arr[i] = val;
                    }
                }
                if self.bytes.get(self.pos) == Some(&b'@') {
                    self.pos += 1;
                    let _ = self.read_varint_u64();
                    let _ = self.read_varint_u64();
                }
                let out = Value::Array(arr);
                if let Some(slot) = self.refs.get_mut(ref_idx) {
                    *slot = out.clone();
                }
                Some(out)
            }
            b'^' => {
                let id = usize::try_from(self.read_varint_u64()?).ok()?;
                self.refs.get(id).cloned()
            }
            _ => None,
        }
    }
}

/// Best-effort decoding of a raw IndexedDB value byte slice into a JSON `Value`.
fn decode_value_to_json(raw: &[u8]) -> Option<Value> {
    let trimmed = raw.iter().position(|&b| !b.is_ascii_whitespace()).map(|i| &raw[i..]);
    if let Some(slice) = trimmed
        && slice.first() == Some(&b'{')
        && let Ok(val) = serde_json::from_slice::<Value>(slice)
    {
        return Some(val);
    }

    // Search the first few bytes for a V8 kVersionTag (0xFF <version>).
    let search_limit = raw.len().min(32);
    for start in 0..search_limit {
        if raw[start] == 0xff && start + 2 < raw.len() {
            // Skip Blink wrapper tag (0xFF <blink_ver> 0xFF <v8_ver>) when present.
            let mut offset = start + 2;
            if raw.get(offset) == Some(&0xff) && offset + 2 < raw.len() {
                offset += 2;
            }
            let mut decoder = V8Decoder::new(raw, offset);
            if let Some(val) = decoder.decode(0)
                && val.is_object()
            {
                return Some(val);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// LevelDB directory -> ImportBundle reconstruction
// ---------------------------------------------------------------------------

/// Parses a Postman Electron `*.indexeddb.leveldb` directory strictly read-only.
///
/// Best-effort extraction: decodes cached collection, folder, request, environment,
/// and global records without touching `LOCK` files, `Cookies`, or session tokens.
pub fn parse_postman_leveldb_dir(dir: &Path) -> Result<ImportBundle> {
    if !is_real_dir(dir) {
        return Err(ApiError::Import(format!(
            "LevelDB path '{}' is not a readable directory",
            dir.display()
        )));
    }

    let entries = fs::read_dir(dir)
        .map_err(|err| ApiError::Import(format!("cannot read '{}': {err}", dir.display())))?;
    let mut ldb_files: Vec<(u64, PathBuf)> = Vec::new();
    let mut log_files: Vec<(u64, PathBuf)> = Vec::new();

    for entry in entries.take(MAX_SCAN_ENTRIES_PER_DIR).flatten() {
        let path = entry.path();
        if is_real_file(&path).is_none() {
            continue;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let num = path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        match ext.to_ascii_lowercase().as_str() {
            "ldb" | "sst" => ldb_files.push((num, path)),
            "log" => log_files.push((num, path)),
            _ => {}
        }
    }

    // Oldest SSTables first, then WAL logs so newer Put records overwrite older ones.
    ldb_files.sort_by_key(|(n, _)| *n);
    log_files.sort_by_key(|(n, _)| *n);

    let mut ordered_files: Vec<(bool, PathBuf)> = Vec::new();
    for (_, p) in ldb_files {
        ordered_files.push((false, p));
    }
    for (_, p) in log_files {
        ordered_files.push((true, p));
    }
    ordered_files.truncate(MAX_LEVELDB_FILES);

    let mut raw_values = Vec::new();
    let mut budget = MAX_LEVELDB_TOTAL_BYTES;
    for (is_log, path) in ordered_files {
        if budget == 0 {
            break;
        }
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let mut buf = Vec::new();
        if file
            .take((MAX_LEVELDB_FILE_BYTES as u64) + 1)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        if buf.len() > MAX_LEVELDB_FILE_BYTES {
            continue;
        }
        if is_log {
            read_log_values(&buf, &mut raw_values, &mut budget);
        } else {
            read_ldb_values(&buf, &mut raw_values, &mut budget);
        }
    }

    let mut parts = BundleParts::default();
    push_warning(
        &mut parts.warnings,
        "IndexedDB cache",
        "Extracted best-effort from Postman's local Electron IndexedDB cache. Cloud-only \
         workspaces may be incomplete; prefer Postman API or Export Data (.zip) when available.",
    );

    let mut v2_collections: BTreeMap<String, Value> = BTreeMap::new();
    let mut v1_collections: BTreeMap<String, Value> = BTreeMap::new();
    let mut standalone_folders: BTreeMap<String, Value> = BTreeMap::new();
    let mut standalone_requests: BTreeMap<String, Value> = BTreeMap::new();
    let mut environments: BTreeMap<String, Value> = BTreeMap::new();
    let mut globals: Option<Value> = None;

    for raw in raw_values {
        let Some(doc) = decode_value_to_json(&raw) else {
            continue;
        };
        let Some(obj) = doc.as_object() else {
            continue;
        };
        let is_deleted = obj.get("deleted").and_then(Value::as_bool) == Some(true)
            || obj.get("isDeleted").and_then(Value::as_bool) == Some(true);
        if is_deleted {
            continue;
        }

        // v2 collection
        if obj.contains_key("info") && obj.get("item").is_some_and(Value::is_array) {
            let id = doc
                .pointer("/info/_postman_id")
                .or_else(|| obj.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("v2")
                .to_string();
            v2_collections.insert(id, doc);
            continue;
        }

        // environment / globals
        if obj.get("values").is_some_and(Value::is_array) {
            let name_lower = obj
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            if name_lower.as_deref().is_some_and(|n| n.contains("globals")) || name_lower.is_none()
            {
                globals = Some(doc);
            } else {
                let id = obj
                    .get("id")
                    .and_then(Value::as_str)
                    .or_else(|| obj.get("name").and_then(Value::as_str))
                    .unwrap_or("env")
                    .to_string();
                environments.insert(id, doc);
            }
            continue;
        }

        let Some(id) = obj.get("id").and_then(Value::as_str).map(String::from) else {
            continue;
        };

        // v1 collection
        if obj.contains_key("name")
            && (obj.contains_key("order")
                || obj.contains_key("folders_order")
                || obj.get("requests").is_some_and(Value::is_array))
        {
            v1_collections.insert(id, doc);
            continue;
        }

        // standalone Postman request
        if obj.get("url").is_some_and(Value::is_string)
            && obj.get("method").is_some_and(Value::is_string)
        {
            standalone_requests.insert(id, doc);
            continue;
        }

        // standalone Postman folder
        if obj.contains_key("name")
            && (obj.contains_key("collection") || obj.contains_key("collection_id"))
        {
            standalone_folders.insert(id, doc);
        }
    }

    // Attach standalone folders & requests to matching v1 collections.
    let mut orphan_requests: Vec<Value> = Vec::new();
    let mut folders_by_col: HashMap<String, Vec<Value>> = HashMap::new();
    let mut requests_by_col: HashMap<String, Vec<Value>> = HashMap::new();

    for folder in standalone_folders.into_values() {
        if let Some(cid) = folder
            .get("collection")
            .or_else(|| folder.get("collection_id"))
            .and_then(Value::as_str)
        {
            folders_by_col.entry(cid.to_string()).or_default().push(folder);
        }
    }
    for req in standalone_requests.into_values() {
        if let Some(cid) = req
            .get("collection")
            .or_else(|| req.get("collectionId"))
            .and_then(Value::as_str)
            && v1_collections.contains_key(cid)
        {
            requests_by_col.entry(cid.to_string()).or_default().push(req);
        } else {
            orphan_requests.push(req);
        }
    }

    for doc in v2_collections.into_values() {
        ingest_json_value("collection.json", &doc, &mut parts);
    }
    for (cid, mut doc) in v1_collections {
        if let Some(obj) = doc.as_object_mut() {
            if let Some(fs) = folders_by_col.remove(&cid) {
                match obj.get_mut("folders").and_then(Value::as_array_mut) {
                    Some(existing) => existing.extend(fs),
                    None => {
                        obj.insert("folders".into(), Value::Array(fs));
                    }
                }
            }
            if let Some(rs) = requests_by_col.remove(&cid) {
                match obj.get_mut("requests").and_then(Value::as_array_mut) {
                    Some(existing) => existing.extend(rs),
                    None => {
                        obj.insert("requests".into(), Value::Array(rs));
                    }
                }
            }
        }
        ingest_v1_collection_doc(&doc, &mut parts);
    }
    if !orphan_requests.is_empty() {
        let synthetic = serde_json::json!({
            "name": "Extracted Local Requests",
            "requests": orphan_requests,
        });
        ingest_v1_collection_doc(&synthetic, &mut parts);
    }
    for env in environments.into_values() {
        ingest_json_value("environment.json", &env, &mut parts);
    }
    if let Some(g) = globals {
        ingest_json_value("globals.json", &g, &mut parts);
    }

    if parts.collections.is_empty() && parts.environments.is_empty() && parts.globals.is_none() {
        return Err(ApiError::Import(format!(
            "no Postman collections, requests, or environments found in local cache '{}'",
            dir.display()
        )));
    }

    let label = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Postman local cache");
    Ok(parts.into_bundle(label))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn snappy_compress_literal(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_varint(data.len() as u64, &mut out);
        if data.is_empty() {
            return out;
        }
        let len_minus_1 = data.len() - 1;
        if len_minus_1 < 60 {
            out.push((len_minus_1 as u8) << 2);
        } else if len_minus_1 <= u8::MAX as usize {
            out.push(60 << 2);
            out.push(len_minus_1 as u8);
        } else {
            out.push(61 << 2);
            out.extend_from_slice(&(len_minus_1 as u16).to_le_bytes());
        }
        out.extend_from_slice(data);
        out
    }

    fn build_leveldb_block(entries: &[(&[u8], &[u8])], compress: bool) -> Vec<u8> {
        let mut block = Vec::new();
        for (k, v) in entries {
            encode_varint(0, &mut block); // shared = 0
            encode_varint(k.len() as u64, &mut block);
            encode_varint(v.len() as u64, &mut block);
            block.extend_from_slice(k);
            block.extend_from_slice(v);
        }
        block.extend_from_slice(&0u32.to_le_bytes()); // 1 restart at 0
        block.extend_from_slice(&1u32.to_le_bytes()); // num_restarts = 1

        let (payload, kind) = if compress {
            (snappy_compress_literal(&block), 1u8)
        } else {
            (block, 0u8)
        };
        let mut out = payload;
        out.push(kind);
        out.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder (not validated read-only)
        out
    }

    fn build_ldb_table(entries: &[(&[u8], &[u8])], compress: bool) -> Vec<u8> {
        let data_blk = build_leveldb_block(entries, compress);
        let data_size = data_blk.len() - 5;
        let mut handle = Vec::new();
        encode_varint(0, &mut handle);
        encode_varint(data_size as u64, &mut handle);

        let index_blk = build_leveldb_block(&[(b"z", &handle)], false);
        let index_off = data_blk.len();
        let index_size = index_blk.len() - 5;

        let mut footer = Vec::new();
        encode_varint(0, &mut footer); // metaindex offset
        encode_varint(0, &mut footer); // metaindex size
        encode_varint(index_off as u64, &mut footer);
        encode_varint(index_size as u64, &mut footer);
        footer.resize(40, 0);
        footer.extend_from_slice(&LEVELDB_TABLE_MAGIC.to_le_bytes());

        let mut table = Vec::new();
        table.extend_from_slice(&data_blk);
        table.extend_from_slice(&index_blk);
        table.extend_from_slice(&footer);
        table
    }

    fn build_log_file(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut batch = Vec::new();
        batch.extend_from_slice(&1u64.to_le_bytes());
        batch.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for (k, v) in entries {
            batch.push(1); // Put
            encode_varint(k.len() as u64, &mut batch);
            batch.extend_from_slice(k);
            encode_varint(v.len() as u64, &mut batch);
            batch.extend_from_slice(v);
        }
        let mut log = Vec::new();
        log.extend_from_slice(&0u32.to_le_bytes()); // crc
        log.extend_from_slice(&(batch.len() as u16).to_le_bytes());
        log.push(1); // Full record
        log.extend_from_slice(&batch);
        log
    }

    fn v8_one_byte_str(s: &str, out: &mut Vec<u8>) {
        out.push(b'"');
        encode_varint(s.len() as u64, out);
        out.extend_from_slice(s.as_bytes());
    }

    fn v8_object(fields: &[(&str, &str)], out: &mut Vec<u8>) {
        out.push(0xff);
        out.push(15); // v8 version tag
        out.push(b'o');
        for (k, v) in fields {
            v8_one_byte_str(k, out);
            v8_one_byte_str(v, out);
        }
        out.push(b'{');
        encode_varint(fields.len() as u64, out);
    }

    #[test]
    fn snappy_roundtrip_and_bounds_check() {
        let msg = b"hello postman snappy block compression";
        let compressed = snappy_compress_literal(msg);
        assert_eq!(decompress_snappy_bounded(&compressed, 1024).unwrap(), msg);

        // Oversized declared length must fail closed immediately.
        let mut bad = Vec::new();
        encode_varint((MAX_SNAPPY_BLOCK_BYTES + 10) as u64, &mut bad);
        assert!(decompress_snappy_bounded(&bad, MAX_SNAPPY_BLOCK_BYTES).is_err());

        // Overlapping copy-1 RLE test: literal 'a', copy offset=1 len=5 -> "aaaaaa"
        let mut rle = Vec::new();
        encode_varint(6, &mut rle);
        rle.push(0x00); // literal len 1
        rle.push(b'a');
        rle.push((1 << 2) | 1); // copy-1, len = 1+4 = 5
        rle.push(1); // offset = 1
        assert_eq!(decompress_snappy_bounded(&rle, 64).unwrap(), b"aaaaaa");
    }

    #[test]
    fn reads_compressed_ldb_and_wal_log_and_extracts_secrets() {
        let dir = TempDir::new().unwrap();
        let db_dir = dir.path().join("https_go.postman.co_0.indexeddb.leveldb");
        fs::create_dir_all(&db_dir).unwrap();
        fs::write(db_dir.join("CURRENT"), "MANIFEST-000001\n").unwrap();

        let col_json = serde_json::json!({
            "id": "c1",
            "name": "Local Cache API",
            "requests": []
        })
        .to_string();
        let deleted_req = serde_json::json!({
            "id": "r-dead",
            "name": "Deleted Request",
            "method": "GET",
            "url": "https://dead.example.com",
            "collection": "c1",
            "deleted": true
        })
        .to_string();
        let mut v8_req = Vec::new();
        v8_object(
            &[
                ("id", "r1"),
                ("name", "V8 Cached Request"),
                ("method", "GET"),
                ("url", "https://api.example.com/v1/items"),
                ("collection", "c1"),
            ],
            &mut v8_req,
        );
        let env_json = serde_json::json!({
            "id": "e1",
            "name": "Local Env",
            "values": [
                { "key": "api_key", "value": "cache-secret-99", "type": "secret", "enabled": true }
            ]
        })
        .to_string();

        let ldb = build_ldb_table(
            &[
                (b"k1", col_json.as_bytes()),
                (b"k2", deleted_req.as_bytes()),
                (b"k3", &v8_req),
            ],
            true,
        );
        fs::write(db_dir.join("000005.ldb"), ldb).unwrap();

        let log = build_log_file(&[(b"k4", env_json.as_bytes())]);
        fs::write(db_dir.join("000006.log"), log).unwrap();

        let bundle = parse_postman_leveldb_dir(&db_dir).unwrap();
        assert_eq!(bundle.collections.len(), 1);
        assert_eq!(bundle.collections[0].collection.name, "Local Cache API");
        assert_eq!(bundle.collections[0].requests.len(), 1);
        assert_eq!(bundle.collections[0].requests[0].name, "V8 Cached Request");
        assert_eq!(bundle.environments.len(), 1);
        assert_eq!(bundle.extracted_secrets.len(), 1);
        assert!(!serde_json::to_string(&bundle.environments[0]).unwrap().contains("cache-secret-99"));
        assert!(
            bundle
                .preview
                .compatibility_warnings
                .iter()
                .any(|w| w.message.contains("best-effort"))
        );
    }

    #[test]
    fn discover_postman_sources_finds_backups_exports_and_leveldb_skipping_symlinks() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("backup-2026-12-28T01-00-00.json"), "{}").unwrap();
        fs::write(dir.path().join("pets.postman_collection.json"), "{}").unwrap();
        fs::write(dir.path().join("postman-export.zip"), "PK").unwrap();

        let idb = dir
            .path()
            .join("IndexedDB/https_desktop.postman.com_0.indexeddb.leveldb");
        fs::create_dir_all(&idb).unwrap();
        fs::write(idb.join("CURRENT"), "MANIFEST-1\n").unwrap();
        fs::write(idb.join("000001.ldb"), b"data").unwrap();

        #[cfg(unix)]
        {
            let target = dir.path().join("secret.json");
            fs::write(&target, "{}").unwrap();
            std::os::unix::fs::symlink(
                &target,
                dir.path().join("backup-symlink.json"),
            )
            .unwrap();
        }

        let res = discover_postman_sources(Some(dir.path()));
        assert_eq!(res.app_dir_found.as_deref(), Some(dir.path()));
        assert!(res.sources.iter().any(|s| s.kind == PostmanSourceKind::BackupJson));
        assert!(res.sources.iter().any(|s| s.kind == PostmanSourceKind::ExportZip));
        assert!(res.sources.iter().any(|s| s.kind == PostmanSourceKind::ExportJson));
        assert!(
            !res.sources.iter().any(|s| s.kind == PostmanSourceKind::IndexedDb),
            "IndexedDB caches must not appear in auto-discovery results"
        );
        assert!(
            !res.sources.iter().any(|s| s.label.contains("symlink")),
            "symlinks must be skipped"
        );
    }
}
