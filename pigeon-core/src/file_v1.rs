//! PigeonFile v1 chunk AEAD encryption and PF1 offline `.pigeon-file` container codec.
//!
//! Exact byte-for-byte parity with `src/lib/fileTransfer.ts`:
//! - `FILE_CHUNK_SIZE = 192 * 1024`, `MAX_FILE_CHUNKS = 1_000_000`
//! - Chunk AAD: `pigeon-file-v1:<fileId>:<idx>/<totalChunks>:<fileSha256_lowercase>`
//! - Per-chunk XChaCha20-Poly1305 encryption (`nonceB64` + `ctB64` and raw byte helpers)
//! - `PF1` streaming NDJSON `.pigeon-file` container (`{"kind":"pigeon-offline-stream","v":1,"manifestBlocks":[...]}\n`
//!   followed by `{"idx":...,"nonceB64":"...","ctB64":"..."}\n` lines) plus legacy single-JSON
//!   `{"kind":"pigeon-offline-file","v":1,"manifestBlocks":[...],"chunks":[...]}` decode compatibility
//!   with strict memory/line/chunk bounds against OOM and truncated/corrupted streams.

use std::io::{BufRead, Cursor, Read};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::pq::{aead_decrypt, aead_encrypt, random_array, sha256, AEAD_KEY_LEN, AEAD_NONCE_LEN, AEAD_TAG_LEN};
use crate::CoreError;

/// Plaintext chunk size for PigeonFile v1 streaming transfer (192 KiB).
pub const FILE_CHUNK_SIZE: usize = 192 * 1024;
/// Network outer-envelope block size used for file chunk transmission.
pub const NET_FILE_BLOCK_SIZE: usize = 6000;
/// Light prefix identifying an attachment descriptor JSON in chat message bodies.
pub const ATTACHMENT_MESSAGE_PREFIX: &str = "__PIGEON_ATTACHMENT_V1__:";
/// Maximum protocol-permitted chunk count (192 KiB × 1,000,000 ≈ 183.1 GiB).
pub const MAX_FILE_CHUNKS: u32 = 1_000_000;
/// Maximum allowed byte size for legacy single-object JSON `.pigeon-file` imports (32 MiB).
pub const MAX_LEGACY_OFFLINE_JSON_BYTES: usize = 32 * 1024 * 1024;
/// Maximum allowed single NDJSON line length during streaming PF1 decode (4 MiB).
pub const MAX_OFFLINE_STREAM_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Generate a random 16-byte lowercase-hex file identifier (32 hex chars).
pub fn generate_file_id() -> Result<String, CoreError> {
    let raw = random_array::<16>()?;
    Ok(hex::encode(raw.as_ref()))
}

/// Generate a random 32-byte zeroizing file encryption key.
pub fn generate_file_key() -> Result<Zeroizing<[u8; AEAD_KEY_LEN]>, CoreError> {
    random_array::<AEAD_KEY_LEN>()
}

/// Validate that `id` is 16..=64 lowercase hexadecimal characters (`^[0-9a-f]{16,64}$`).
pub fn is_valid_file_id(id: &str) -> bool {
    let len = id.len();
    (16..=64).contains(&len) && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Compute total chunk count for a file of `size` bytes with given `chunk_size` (0-byte files have 1 chunk).
pub fn total_chunks_for_size(size: u64, chunk_size: u64) -> Result<u32, CoreError> {
    if chunk_size == 0 {
        return Err(CoreError::InvalidInput("chunk_size must be > 0".into()));
    }
    if size == 0 {
        return Ok(1);
    }
    let count = size.div_ceil(chunk_size);
    if count > u64::from(MAX_FILE_CHUNKS) {
        return Err(CoreError::InvalidInput(format!(
            "chunk count {count} exceeds MAX_FILE_CHUNKS ({MAX_FILE_CHUNKS})"
        )));
    }
    Ok(count as u32)
}

/// Derive a 32-hex-char local isolated storage slot ID, matching `deriveLocalStorageId` in `src/lib/fileTransfer.ts`.
pub fn derive_local_storage_id(
    sender_fpr: &str,
    file_id: &str,
    conversation_key: Option<&str>,
    manifest_sha256: Option<&str>,
) -> String {
    let norm: String = sender_fpr
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(|c| c.to_lowercase())
        .collect();
    let has_conv = conversation_key.is_some_and(|s| !s.is_empty());
    let has_sha = manifest_sha256.is_some_and(|s| !s.is_empty());
    let input = if has_conv || has_sha {
        let conv = conversation_key.unwrap_or("").trim();
        let sha = manifest_sha256.unwrap_or("").trim().to_ascii_lowercase();
        format!("pigeon-att-slot-v2:{norm}:{conv}:{file_id}:{sha}")
    } else {
        format!("pigeon-att-slot-v1:{norm}:{file_id}")
    };
    let digest = hex::encode(sha256(input.as_bytes()));
    digest[..32].to_string()
}

/// Streaming SHA-256 hex digest over any `Read` source (constant memory).
pub fn sha256_hex_streaming<R: Read>(mut reader: R) -> Result<String, CoreError> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; FILE_CHUNK_SIZE];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CoreError::Io(e)),
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Build the exact AAD bytes bound to each PigeonFile v1 chunk:
/// `pigeon-file-v1:<fileId>:<idx>/<totalChunks>:<fileSha256_lowercase>`
pub fn file_chunk_aad(
    file_id: &str,
    idx: u32,
    total_chunks: u32,
    file_sha256: &str,
) -> Vec<u8> {
    format!(
        "pigeon-file-v1:{file_id}:{idx}/{total_chunks}:{}",
        file_sha256.to_ascii_lowercase()
    )
    .into_bytes()
}

/// Base64-encoded encrypted chunk matching `encryptFileChunk` output in `src/lib/fileTransfer.ts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedFileChunk {
    pub nonce_b64: String,
    pub ct_b64: String,
}

/// Encrypt a single PigeonFile v1 chunk, returning raw `(nonce, ciphertext)` bytes.
pub fn encrypt_file_chunk_raw(
    file_key: &[u8],
    file_id: &str,
    idx: u32,
    total_chunks: u32,
    file_sha256: &str,
    plaintext: &[u8],
) -> Result<([u8; AEAD_NONCE_LEN], Vec<u8>), CoreError> {
    if file_key.len() != AEAD_KEY_LEN {
        return Err(CoreError::InvalidLength {
            label: "file key",
            expected: AEAD_KEY_LEN,
            actual: file_key.len(),
        });
    }
    if total_chunks == 0 || total_chunks > MAX_FILE_CHUNKS || idx >= total_chunks {
        return Err(CoreError::InvalidInput(format!(
            "invalid chunk index {idx}/{total_chunks}"
        )));
    }
    let nonce = random_array::<AEAD_NONCE_LEN>()?;
    let aad = file_chunk_aad(file_id, idx, total_chunks, file_sha256);
    let ct = aead_encrypt(file_key, nonce.as_ref(), plaintext, Some(&aad))?;
    Ok((*nonce, ct))
}

/// Encrypt a single PigeonFile v1 chunk, returning `{ nonceB64, ctB64 }` matching TS `encryptFileChunk`.
pub fn encrypt_file_chunk(
    file_key: &[u8],
    file_id: &str,
    idx: u32,
    total_chunks: u32,
    file_sha256: &str,
    plaintext: &[u8],
) -> Result<EncryptedFileChunk, CoreError> {
    let (nonce, ct) =
        encrypt_file_chunk_raw(file_key, file_id, idx, total_chunks, file_sha256, plaintext)?;
    Ok(EncryptedFileChunk {
        nonce_b64: STANDARD.encode(nonce),
        ct_b64: STANDARD.encode(&ct),
    })
}

/// Decrypt a single PigeonFile v1 chunk from raw `nonce` and `ciphertext` bytes.
pub fn decrypt_file_chunk_raw(
    file_key: &[u8],
    file_id: &str,
    idx: u32,
    total_chunks: u32,
    file_sha256: &str,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if file_key.len() != AEAD_KEY_LEN {
        return Err(CoreError::InvalidLength {
            label: "file key",
            expected: AEAD_KEY_LEN,
            actual: file_key.len(),
        });
    }
    if nonce.len() != AEAD_NONCE_LEN {
        return Err(CoreError::InvalidLength {
            label: "file chunk nonce",
            expected: AEAD_NONCE_LEN,
            actual: nonce.len(),
        });
    }
    if total_chunks == 0 || total_chunks > MAX_FILE_CHUNKS || idx >= total_chunks {
        return Err(CoreError::InvalidInput(format!(
            "invalid chunk index {idx}/{total_chunks}"
        )));
    }
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(CoreError::AeadAuthFailed);
    }
    let aad = file_chunk_aad(file_id, idx, total_chunks, file_sha256);
    aead_decrypt(file_key, nonce, ciphertext, Some(&aad))
}

/// Decrypt a single Base64-encoded PigeonFile v1 chunk, matching TS `decryptFileChunk`.
pub fn decrypt_file_chunk(
    file_key: &[u8],
    file_id: &str,
    idx: u32,
    total_chunks: u32,
    file_sha256: &str,
    nonce_b64: &str,
    ct_b64: &str,
) -> Result<Vec<u8>, CoreError> {
    let nonce = STANDARD
        .decode(nonce_b64)
        .map_err(|e| CoreError::InvalidBase64(format!("file chunk nonce: {e}")))?;
    let ct = STANDARD
        .decode(ct_b64)
        .map_err(|e| CoreError::InvalidBase64(format!("file chunk ciphertext: {e}")))?;
    decrypt_file_chunk_raw(file_key, file_id, idx, total_chunks, file_sha256, &nonce, &ct)
}

// ---------- PF1 Offline `.pigeon-file` Container (Streaming NDJSON + Legacy Single-JSON) ----------

/// Single encrypted chunk entry stored inside a `.pigeon-file` offline container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfflineEncryptedChunk {
    pub idx: u32,
    pub nonce_b64: String,
    pub ct_b64: String,
}

/// Parsed offline `.pigeon-file` container envelope matching `OfflineEncryptedFileEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfflineEncryptedFileEnvelope {
    pub kind: String,
    pub v: u32,
    pub manifest_blocks: Vec<String>,
    pub chunks: Vec<OfflineEncryptedChunk>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OfflineStreamHeaderOut<'a> {
    kind: &'static str,
    v: u32,
    manifest_blocks: &'a [String],
}

/// Format the PF1 streaming NDJSON header line (exact key order matching `formatOfflineStreamHeader`).
pub fn format_offline_stream_header(manifest_blocks: &[String]) -> Result<String, CoreError> {
    if manifest_blocks.is_empty() {
        return Err(CoreError::InvalidInput(
            "manifestBlocks must be non-empty".into(),
        ));
    }
    let hdr = OfflineStreamHeaderOut {
        kind: "pigeon-offline-stream",
        v: 1,
        manifest_blocks,
    };
    let mut line = serde_json::to_string(&hdr)
        .map_err(|e| CoreError::Crypto(format!("serialize PF1 header: {e}")))?;
    line.push('\n');
    Ok(line)
}

/// Format a single PF1 streaming NDJSON chunk line (exact key order matching `formatOfflineStreamChunk`).
pub fn format_offline_stream_chunk(chunk: &OfflineEncryptedChunk) -> Result<String, CoreError> {
    if chunk.idx >= MAX_FILE_CHUNKS {
        return Err(CoreError::InvalidInput(format!(
            "chunk idx {} exceeds MAX_FILE_CHUNKS",
            chunk.idx
        )));
    }
    let mut line = serde_json::to_string(chunk)
        .map_err(|e| CoreError::Crypto(format!("serialize PF1 chunk: {e}")))?;
    line.push('\n');
    Ok(line)
}

/// Encode a complete PF1 streaming NDJSON `.pigeon-file` container matching `buildOfflineCipherFile`.
pub fn build_offline_cipher_file(
    manifest_blocks: &[String],
    chunks: &[OfflineEncryptedChunk],
) -> Result<String, CoreError> {
    if chunks.is_empty() {
        return Err(CoreError::InvalidInput("chunks must be non-empty".into()));
    }
    if chunks.len() > MAX_FILE_CHUNKS as usize {
        return Err(CoreError::InvalidInput(format!(
            "chunk count exceeds MAX_FILE_CHUNKS ({MAX_FILE_CHUNKS})"
        )));
    }
    let mut out = format_offline_stream_header(manifest_blocks)?;
    for c in chunks {
        out.push_str(&format_offline_stream_chunk(c)?);
    }
    Ok(out)
}

/// Parse an exact finite non-negative integer JSON number into `u32`, matching JS
/// `Number.isSafeInteger` semantics (accepting `1`, `1.0`, `1e0`, `0.0`, while rejecting
/// fractional values such as `1.5` / `0.5`, negatives, non-finite values, strings, and booleans).
fn json_exact_u32(val: &serde_json::Value) -> Option<u32> {
    if let Some(n) = val.as_u64() {
        return u32::try_from(n).ok();
    }
    if let Some(f) = val.as_f64() {
        if f.is_finite() && f >= 0.0 && f <= f64::from(u32::MAX) && f.fract() == 0.0 {
            return Some(f as u32);
        }
    }
    None
}

/// Trim only RFC 8259 ASCII JSON whitespace (` `, `\t`, `\r`, `\n`).
/// Never strips `U+FEFF` (BOM) so only a single file-initial BOM at byte offset 0 is tolerated.
fn trim_json_ws(s: &str) -> &str {
    s.trim_matches([' ', '\t', '\r', '\n'])
}

fn validate_chunk_value(val: &serde_json::Value) -> Result<OfflineEncryptedChunk, CoreError> {
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::Integrity("加密文件包含损坏的分片记录".into()))?;
    let idx = obj
        .get("idx")
        .and_then(json_exact_u32)
        .ok_or_else(|| CoreError::Integrity("加密文件包含损坏的分片记录".into()))?;
    if idx >= MAX_FILE_CHUNKS {
        return Err(CoreError::Integrity("加密文件包含损坏的分片记录".into()));
    }
    let nonce_b64 = obj
        .get("nonceB64")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::Integrity("加密文件包含损坏的分片记录".into()))?;
    let ct_b64 = obj
        .get("ctB64")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::Integrity("加密文件包含损坏的分片记录".into()))?;
    Ok(OfflineEncryptedChunk {
        idx,
        nonce_b64: nonce_b64.to_string(),
        ct_b64: ct_b64.to_string(),
    })
}

fn parse_manifest_blocks_field(val: Option<&serde_json::Value>) -> Result<Vec<String>, CoreError> {
    let arr = val
        .and_then(|v| v.as_array())
        .ok_or_else(|| CoreError::Integrity("离线加密文件头部缺少 manifestBlocks".into()))?;
    if arr.is_empty() {
        return Err(CoreError::Integrity("离线加密文件头部 manifestBlocks 为空".into()));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| CoreError::Integrity("离线加密文件 manifestBlocks 包含非字符串项".into()))?;
        out.push(s.to_string());
    }
    Ok(out)
}

/// Outcome of reading one line from a `BufRead` under a hard content-byte cap.
///
/// Line content bytes are measured BEFORE trimming whitespace, excluding only the terminating
/// `\n` and at most one `\r` immediately preceding that `\n` (`\r\n` strips both, `\n` strips
/// `\n`, and EOF without `\n` strips nothing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundedLineStatus {
    Eof,
    Line { saw_nl: bool, stripped_cr: bool },
    TooLong { saw_nl: bool },
}

/// Read one line from a `BufRead` into `buf` under `max_content_bytes`, preserving exact consumed
/// bytes for lossless legacy fallback replay.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_content_bytes: usize,
) -> Result<BoundedLineStatus, CoreError> {
    buf.clear();
    let max_before_nl = max_content_bytes.saturating_add(1);
    let max_capture = max_content_bytes.saturating_add(2);
    loop {
        let available = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CoreError::Io(e)),
        };
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(BoundedLineStatus::Eof);
            }
            // EOF without trailing '\n': do NOT strip any trailing '\r'.
            if buf.len() > max_content_bytes {
                return Ok(BoundedLineStatus::TooLong { saw_nl: false });
            }
            return Ok(BoundedLineStatus::Line {
                saw_nl: false,
                stripped_cr: false,
            });
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len().saturating_add(nl_pos) > max_before_nl {
                // Even after stripping a single '\r', content exceeds `max_content_bytes`.
                // Consume only up to `max_capture` total bytes (leaving '\n' unread for lossless replay).
                let take = max_capture.saturating_sub(buf.len()).min(nl_pos);
                buf.extend_from_slice(&available[..take]);
                reader.consume(take);
                return Ok(BoundedLineStatus::TooLong { saw_nl: false });
            }
            buf.extend_from_slice(&available[..nl_pos]);
            reader.consume(nl_pos + 1);
            let stripped_cr = if buf.last() == Some(&b'\r') {
                buf.pop();
                true
            } else {
                false
            };
            if buf.len() > max_content_bytes {
                // Exactly `max_content_bytes + 1` non-CR bytes followed by '\n' (`stripped_cr` is false).
                return Ok(BoundedLineStatus::TooLong { saw_nl: true });
            }
            return Ok(BoundedLineStatus::Line {
                saw_nl: true,
                stripped_cr,
            });
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_before_nl {
            let take = max_capture.saturating_sub(buf.len()).min(avail_len);
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(BoundedLineStatus::TooLong { saw_nl: false });
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

fn append_replayed_line(replay: &mut Vec<u8>, content: &[u8], saw_nl: bool, stripped_cr: bool) {
    replay.extend_from_slice(content);
    if stripped_cr {
        replay.push(b'\r');
    }
    if saw_nl {
        replay.push(b'\n');
    }
}

fn parse_legacy_offline_json_bytes(full: &[u8]) -> Result<OfflineEncryptedFileEnvelope, CoreError> {
    if full.len() > MAX_LEGACY_OFFLINE_JSON_BYTES {
        return Err(CoreError::Integrity(
            "旧版整包 JSON 格式离线文件超过 32 MiB 内存上限".into(),
        ));
    }
    let raw = std::str::from_utf8(full)
        .map_err(|_| CoreError::Integrity("离线加密文件包含非法 UTF-8 字节".into()))?;
    // Tolerate at most one file-initial UTF-8 BOM at byte 0 (raw byte count above is unchanged).
    let raw_no_bom = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let trimmed = trim_json_ws(raw_no_bom);
    if trimmed.is_empty() {
        return Err(CoreError::Integrity("加密文件内容为空".into()));
    }
    let val: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|_| CoreError::Integrity("不是有效的密鸽加密文件（JSON 格式损坏）".into()))?;
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::Integrity("加密文件格式无效或缺少必要密文分片".into()))?;
    if obj.get("kind").and_then(|v| v.as_str()) != Some("pigeon-offline-file")
        || obj.get("v").and_then(json_exact_u32) != Some(1)
    {
        return Err(CoreError::Integrity("加密文件格式无效或缺少必要密文分片".into()));
    }
    let manifest_blocks = parse_manifest_blocks_field(obj.get("manifestBlocks"))?;
    let raw_chunks = obj
        .get("chunks")
        .and_then(|v| v.as_array())
        .ok_or_else(|| CoreError::Integrity("加密文件格式无效或缺少必要密文分片".into()))?;
    if raw_chunks.is_empty() {
        return Err(CoreError::Integrity("加密文件格式无效或缺少必要密文分片".into()));
    }
    if raw_chunks.len() > MAX_FILE_CHUNKS as usize {
        return Err(CoreError::Integrity("加密文件分片数量超出协议上限".into()));
    }
    let mut chunks = Vec::with_capacity(raw_chunks.len());
    for entry in raw_chunks {
        chunks.push(validate_chunk_value(entry)?);
    }
    Ok(OfflineEncryptedFileEnvelope {
        kind: "pigeon-offline-file".to_string(),
        v: 1,
        manifest_blocks,
        chunks,
    })
}

/// Parse an offline `.pigeon-file` container (supports PF1 streaming NDJSON and legacy single-JSON).
///
/// Delegates directly to [`stream_parse_offline_cipher_file`] over `Cursor::new(raw.as_bytes())`
/// so in-memory and streaming parsers obey 100% identical format classification and byte-based
/// line-length limits:
/// - PF1 streaming NDJSON: classified strictly by parsed top-level JSON `"kind" == "pigeon-offline-stream"`
///   on the first non-blank line; every line's raw UTF-8 content (excluding only trailing `\n` and
///   an optional single `\r` immediately before `\n`, measured BEFORE trimming whitespace) must be
///   `<= MAX_OFFLINE_STREAM_LINE_BYTES` (4 MiB), and total chunks `<= MAX_FILE_CHUNKS`.
/// - Legacy single-object JSON: all consumed bytes are replayed losslessly and the entire document
///   must be `<= MAX_LEGACY_OFFLINE_JSON_BYTES` (32 MiB), whether single-line compact or pretty-printed.
pub fn parse_offline_cipher_file(raw: &str) -> Result<OfflineEncryptedFileEnvelope, CoreError> {
    let mut manifest_blocks = Vec::new();
    let mut chunks = Vec::new();
    stream_parse_offline_cipher_file(
        Cursor::new(raw.as_bytes()),
        |mb| {
            manifest_blocks = mb;
            Ok(())
        },
        |c| {
            chunks.push(c);
            Ok(())
        },
    )?;
    Ok(OfflineEncryptedFileEnvelope {
        kind: "pigeon-offline-file".to_string(),
        v: 1,
        manifest_blocks,
        chunks,
    })
}

fn try_parse_pf1_stream_header(trimmed: &str) -> Result<Option<Vec<String>>, CoreError> {
    let Ok(hdr_val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Ok(None);
    };
    let Some(obj) = hdr_val.as_object() else {
        return Ok(None);
    };
    if obj.get("kind").and_then(|v| v.as_str()) != Some("pigeon-offline-stream") {
        return Ok(None);
    }
    if obj.get("v").and_then(json_exact_u32) != Some(1) {
        return Err(CoreError::Integrity("不支持的离线加密文件版本".into()));
    }
    Ok(Some(parse_manifest_blocks_field(obj.get("manifestBlocks"))?))
}

/// Constant-memory streaming parser for PF1 NDJSON `.pigeon-file` containers with lossless
/// top-level JSON classification and legacy single-object JSON fallback (up to 32 MiB).
pub fn stream_parse_offline_cipher_file<R, FH, FC>(
    mut reader: R,
    mut on_header: FH,
    mut on_chunk: FC,
) -> Result<usize, CoreError>
where
    R: BufRead,
    FH: FnMut(Vec<String>) -> Result<(), CoreError>,
    FC: FnMut(OfflineEncryptedChunk) -> Result<(), CoreError>,
{
    let mut line_buf = Vec::new();
    let mut replay_buf = Vec::new();
    let mut pf1_header: Option<Vec<String>> = None;
    let mut is_first_line = true;

    // Phase 1: Losslessly scan leading blank lines and inspect the first non-blank line using
    // parsed top-level JSON `"kind"` (never substring probing within a fixed prefix).
    // Tolerates at most one file-initial UTF-8 BOM at byte offset 0 without changing raw byte limits.
    loop {
        match read_bounded_line(&mut reader, &mut line_buf, MAX_OFFLINE_STREAM_LINE_BYTES)? {
            BoundedLineStatus::Eof => {
                return Err(CoreError::Integrity("加密文件内容为空".into()));
            }
            BoundedLineStatus::TooLong { saw_nl } => {
                append_replayed_line(&mut replay_buf, &line_buf, saw_nl, false);
                break;
            }
            BoundedLineStatus::Line {
                saw_nl,
                stripped_cr,
            } => {
                let s = std::str::from_utf8(&line_buf)
                    .map_err(|_| CoreError::Integrity("离线加密文件包含非法 UTF-8 字节".into()))?;
                let s_no_bom = if is_first_line {
                    is_first_line = false;
                    s.strip_prefix('\u{FEFF}').unwrap_or(s)
                } else {
                    s
                };
                let trimmed = trim_json_ws(s_no_bom);
                if trimmed.is_empty() {
                    append_replayed_line(&mut replay_buf, &line_buf, saw_nl, stripped_cr);
                    if replay_buf.len() > MAX_LEGACY_OFFLINE_JSON_BYTES {
                        return Err(CoreError::Integrity(
                            "离线加密文件头部空白异常过大（超过 32 MiB）".into(),
                        ));
                    }
                    continue;
                }
                if let Some(manifest_blocks) = try_parse_pf1_stream_header(trimmed)? {
                    pf1_header = Some(manifest_blocks);
                    break;
                }
                // Not a PF1 streaming header: preserve exact raw bytes and fall back to legacy JSON.
                append_replayed_line(&mut replay_buf, &line_buf, saw_nl, stripped_cr);
                break;
            }
        }
    }

    if let Some(manifest_blocks) = pf1_header {
        drop(replay_buf);
        on_header(manifest_blocks)?;

        let mut chunk_count = 0usize;
        loop {
            match read_bounded_line(&mut reader, &mut line_buf, MAX_OFFLINE_STREAM_LINE_BYTES)? {
                BoundedLineStatus::Eof => break,
                BoundedLineStatus::TooLong { .. } => {
                    return Err(CoreError::Integrity(
                        "离线加密文件单行记录异常过大（超过 4 MiB）".into(),
                    ));
                }
                BoundedLineStatus::Line { .. } => {
                    let s = std::str::from_utf8(&line_buf).map_err(|_| {
                        CoreError::Integrity("离线加密文件包含非法 UTF-8 字节".into())
                    })?;
                    let trimmed = trim_json_ws(s);
                    if trimmed.is_empty() {
                        continue;
                    }
                    let val: serde_json::Value = serde_json::from_str(trimmed).map_err(|_| {
                        CoreError::Integrity("离线加密文件流包含损坏的 JSON 行".into())
                    })?;
                    let chunk = validate_chunk_value(&val)?;
                    chunk_count = chunk_count.saturating_add(1);
                    if chunk_count > MAX_FILE_CHUNKS as usize {
                        return Err(CoreError::Integrity(
                            "离线加密文件分片数量超出协议上限".into(),
                        ));
                    }
                    on_chunk(chunk)?;
                }
            }
        }

        if chunk_count == 0 {
            return Err(CoreError::Integrity(
                "离线加密文件不完整或缺少密文分片".into(),
            ));
        }
        return Ok(chunk_count);
    }

    // Phase 2 (Legacy fallback): replay all preserved raw bytes + remaining stream up to 32 MiB.
    if replay_buf.len() > MAX_LEGACY_OFFLINE_JSON_BYTES {
        return Err(CoreError::Integrity(
            "旧版整包 JSON 格式离线文件超过 32 MiB 内存上限".into(),
        ));
    }
    let remaining_cap = (MAX_LEGACY_OFFLINE_JSON_BYTES - replay_buf.len()) as u64 + 1;
    let mut full = replay_buf;
    reader.take(remaining_cap).read_to_end(&mut full)?;
    let env = parse_legacy_offline_json_bytes(&full)?;
    on_header(env.manifest_blocks)?;
    let count = env.chunks.len();
    for chunk in env.chunks {
        on_chunk(chunk)?;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    #[test]
    fn file_chunk_aead_and_tamper_rejection() {
        let file_id = generate_file_id().unwrap();
        assert!(is_valid_file_id(&file_id));
        let key = generate_file_key().unwrap();
        let data = b"classified report payload";
        let sha = hex::encode(sha256(data));

        let enc = encrypt_file_chunk(key.as_slice(), &file_id, 0, 2, &sha, data).unwrap();
        let dec =
            decrypt_file_chunk(key.as_slice(), &file_id, 0, 2, &sha, &enc.nonce_b64, &enc.ct_b64).unwrap();
        assert_eq!(dec, data);

        // Wrong index, wrong fileId, wrong totalChunks, wrong sha all fail
        assert!(decrypt_file_chunk(key.as_slice(), &file_id, 1, 2, &sha, &enc.nonce_b64, &enc.ct_b64).is_err());
        let other_id = generate_file_id().unwrap();
        assert!(decrypt_file_chunk(key.as_slice(), &other_id, 0, 2, &sha, &enc.nonce_b64, &enc.ct_b64).is_err());
        assert!(decrypt_file_chunk(key.as_slice(), &file_id, 0, 1, &sha, &enc.nonce_b64, &enc.ct_b64).is_err());
        assert!(decrypt_file_chunk(key.as_slice(), &file_id, 0, 2, &"0".repeat(64), &enc.nonce_b64, &enc.ct_b64).is_err());
    }

    #[test]
    fn pf1_container_roundtrip_streaming_and_bounds() {
        let file_id = generate_file_id().unwrap();
        let key = generate_file_key().unwrap();
        let sha = hex::encode(sha256(b"chunk0chunk1"));
        let c0 = encrypt_file_chunk(key.as_slice(), &file_id, 0, 2, &sha, b"chunk0").unwrap();
        let c1 = encrypt_file_chunk(key.as_slice(), &file_id, 1, 2, &sha, b"chunk1").unwrap();

        let chunks = vec![
            OfflineEncryptedChunk {
                idx: 0,
                nonce_b64: c0.nonce_b64,
                ct_b64: c0.ct_b64,
            },
            OfflineEncryptedChunk {
                idx: 1,
                nonce_b64: c1.nonce_b64,
                ct_b64: c1.ct_b64,
            },
        ];
        let pf1 = build_offline_cipher_file(&["BLOCK-A".into(), "BLOCK-B".into()], &chunks).unwrap();
        assert!(pf1.starts_with(r#"{"kind":"pigeon-offline-stream","v":1,"manifestBlocks":["BLOCK-A","BLOCK-B"]}"#));

        let parsed = parse_offline_cipher_file(&pf1).unwrap();
        assert_eq!(parsed.manifest_blocks, vec!["BLOCK-A", "BLOCK-B"]);
        assert_eq!(parsed.chunks, chunks);

        // Streaming parse matches
        let mut got_header = Vec::new();
        let mut got_chunks = Vec::new();
        let n = stream_parse_offline_cipher_file(
            BufReader::new(pf1.as_bytes()),
            |h| {
                got_header = h;
                Ok(())
            },
            |c| {
                got_chunks.push(c);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(n, 2);
        assert_eq!(got_header, vec!["BLOCK-A", "BLOCK-B"]);
        assert_eq!(got_chunks, chunks);

        // Legacy single-object JSON compatibility
        let legacy = serde_json::json!({
            "kind": "pigeon-offline-file",
            "v": 1,
            "manifestBlocks": ["LEGACY-BLOCK"],
            "chunks": chunks
        })
        .to_string();
        let parsed_legacy = parse_offline_cipher_file(&legacy).unwrap();
        assert_eq!(parsed_legacy.manifest_blocks, vec!["LEGACY-BLOCK"]);
        assert_eq!(parsed_legacy.chunks.len(), 2);

        // Truncated / empty / corrupted lines rejected
        assert!(parse_offline_cipher_file("").is_err());
        assert!(parse_offline_cipher_file(&format_offline_stream_header(&["B1".into()]).unwrap()).is_err());
        let corrupted = format!("{pf1}{{\"idx\":2,\"nonceB64\":\"AA==\"");
        assert!(parse_offline_cipher_file(&corrupted).is_err());
    }

    #[test]
    fn unified_classification_and_exact_byte_line_limits_parity() {
        let assert_both_rust_readers = |input: &str,
                                        expected_manifest: Option<&[&str]>,
                                        expected_chunks: Option<&[OfflineEncryptedChunk]>| {
            let mem_res = parse_offline_cipher_file(input);
            let mut stream_hdr = Vec::new();
            let mut stream_chunks = Vec::new();
            // Use a small prime BufReader capacity (4099) so \r\n boundaries split across fill_buf() refills.
            let stream_res = stream_parse_offline_cipher_file(
                BufReader::with_capacity(4099, input.as_bytes()),
                |mb| {
                    stream_hdr = mb;
                    Ok(())
                },
                |c| {
                    stream_chunks.push(c);
                    Ok(())
                },
            );
            match (expected_manifest, expected_chunks) {
                (Some(exp_mb), Some(exp_ch)) => {
                    let env = mem_res.expect("in-memory parser should accept");
                    let n = stream_res.expect("streaming parser should accept");
                    let exp_mb_vec: Vec<String> = exp_mb.iter().map(|s| (*s).to_string()).collect();
                    assert_eq!(env.manifest_blocks, exp_mb_vec);
                    assert_eq!(stream_hdr, exp_mb_vec);
                    assert_eq!(env.chunks, exp_ch);
                    assert_eq!(stream_chunks, exp_ch);
                    assert_eq!(n, exp_ch.len());
                }
                _ => {
                    assert!(mem_res.is_err(), "in-memory parser should reject");
                    assert!(stream_res.is_err(), "streaming parser should reject");
                }
            }
        };

        let file_id = generate_file_id().unwrap();
        let key = generate_file_key().unwrap();
        let sha = "a".repeat(64);
        let raw_chunk = vec![0x5Au8; FILE_CHUNK_SIZE];
        let enc0 = encrypt_file_chunk(key.as_slice(), &file_id, 0, 129, &sha, &raw_chunk).unwrap();

        // 1) Compact legacy JSON with 15 (< 4 MiB) and 17 (> 4 MiB) chunks, normal & late "kind",
        //    plus extra descriptive field containing "\"pigeon-offline-stream\"" and pretty-printed form.
        let mut chunks17 = Vec::with_capacity(17);
        for idx in 0..17u32 {
            let enc = encrypt_file_chunk(key.as_slice(), &file_id, idx, 17, &sha, &raw_chunk).unwrap();
            chunks17.push(OfflineEncryptedChunk {
                idx,
                nonce_b64: enc.nonce_b64,
                ct_b64: enc.ct_b64,
            });
        }
        let chunks15 = chunks17[..15].to_vec();

        let compact15 = serde_json::json!({
            "kind": "pigeon-offline-file",
            "v": 1,
            "manifestBlocks": ["LEGACY-15"],
            "chunks": chunks15,
        })
        .to_string();
        assert!(compact15.len() < MAX_OFFLINE_STREAM_LINE_BYTES);
        assert_both_rust_readers(&compact15, Some(&["LEGACY-15"]), Some(&chunks15));

        let compact17 = serde_json::json!({
            "kind": "pigeon-offline-file",
            "v": 1,
            "manifestBlocks": ["LEGACY-17"],
            "chunks": chunks17,
        })
        .to_string();
        assert!(compact17.len() > MAX_OFFLINE_STREAM_LINE_BYTES);
        assert!(compact17.len() < MAX_LEGACY_OFFLINE_JSON_BYTES);
        assert!(!compact17.contains('\n'));
        assert_both_rust_readers(&compact17, Some(&["LEGACY-17"]), Some(&chunks17));

        let late_kind_chunks17_json = serde_json::to_string(&chunks17).unwrap();
        let compact17_late_kind = format!(
            r#"{{"manifestBlocks":["LEGACY-LATE"],"chunks":{late_kind_chunks17_json},"v":1,"kind":"pigeon-offline-file"}}"#
        );
        assert_both_rust_readers(&compact17_late_kind, Some(&["LEGACY-LATE"]), Some(&chunks17));

        // Extra descriptive field containing the PF1 marker string in BOTH small & 17-chunk legacy JSON
        let legacy17_extra_marker = format!(
            r#"{{"note":"compare \"pigeon-offline-stream\" marker","kind":"pigeon-offline-file","v":1,"manifestBlocks":["LEGACY-EXTRA"],"chunks":{late_kind_chunks17_json}}}"#
        );
        assert_both_rust_readers(&legacy17_extra_marker, Some(&["LEGACY-EXTRA"]), Some(&chunks17));

        let small_chunk = [OfflineEncryptedChunk {
            idx: 0,
            nonce_b64: "AA==".into(),
            ct_b64: "BB==".into(),
        }];
        let pretty_legacy_extra = "{\n  \"note\": \"\\\"pigeon-offline-stream\\\"\",\n  \"kind\": \"pigeon-offline-file\",\n  \"v\": 1,\n  \"manifestBlocks\": [\"PRETTY-1\"],\n  \"chunks\": [{\"idx\":0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}]\n}\n";
        assert_both_rust_readers(pretty_legacy_extra, Some(&["PRETTY-1"]), Some(&small_chunk));

        // 2) Legacy JSON at exact 32 MiB (accept) vs 32 MiB + 1 (reject)
        let base32 = r#"{"kind":"pigeon-offline-file","v":1,"manifestBlocks":["EXACT-32M"],"chunks":[{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}]"#;
        let exact32 = format!(
            "{base32}{}}}",
            " ".repeat(MAX_LEGACY_OFFLINE_JSON_BYTES - base32.len() - 1)
        );
        assert_eq!(exact32.len(), MAX_LEGACY_OFFLINE_JSON_BYTES);
        assert_both_rust_readers(&exact32, Some(&["EXACT-32M"]), Some(&small_chunk));

        let over32 = format!(
            "{base32}{}}}",
            " ".repeat(MAX_LEGACY_OFFLINE_JSON_BYTES - base32.len())
        );
        assert_eq!(over32.len(), MAX_LEGACY_OFFLINE_JSON_BYTES + 1);
        assert_both_rust_readers(&over32, None, None);

        // 3) PF1 with late "kind" (> 7,400 bytes), Unicode-escaped "kind", and 5,000 leading spaces
        //    on BOTH small and > 32 MiB (129-chunk) PF1 files!
        let big_block = "X".repeat(7400);
        let pf1_late_kind_small = format!(
            "{{\"manifestBlocks\":[\"{big_block}\"],\"v\":1,\"kind\":\"pigeon-offline-stream\"}}\n{{\"idx\":0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}}\n"
        );
        assert_both_rust_readers(&pf1_late_kind_small, Some(&[big_block.as_str()]), Some(&small_chunk));

        let pf1_escaped_kind = "{\"kind\":\"\\u0070igeon-offline-stream\",\"v\":1,\"manifestBlocks\":[\"ESC-1\"]}\n{\"idx\":0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}\n";
        assert_both_rust_readers(pf1_escaped_kind, Some(&["ESC-1"]), Some(&small_chunk));

        let pf1_leading_spaces_small = format!(
            "{}{{\"kind\":\"pigeon-offline-stream\",\"v\":1,\"manifestBlocks\":[\"LEAD-S\"]}}\n{{\"idx\":0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}}\n",
            " ".repeat(5000)
        );
        assert_both_rust_readers(&pf1_leading_spaces_small, Some(&["LEAD-S"]), Some(&small_chunk));

        // Large (> 32 MiB, 129-chunk) PF1 with late "kind" AND with 5,000 leading spaces
        let mut large_chunks = Vec::with_capacity(129);
        let mut large_body = String::with_capacity(34 * 1024 * 1024);
        for idx in 0..129u32 {
            let c = OfflineEncryptedChunk {
                idx,
                nonce_b64: enc0.nonce_b64.clone(),
                ct_b64: enc0.ct_b64.clone(),
            };
            large_body.push_str(&format_offline_stream_chunk(&c).unwrap());
            large_chunks.push(c);
        }
        assert!(large_body.len() > MAX_LEGACY_OFFLINE_JSON_BYTES);

        let large_pf1_late_kind = format!(
            "{{\"manifestBlocks\":[\"{big_block}\"],\"v\":1,\"kind\":\"pigeon-offline-stream\"}}\n{large_body}"
        );
        assert_both_rust_readers(&large_pf1_late_kind, Some(&[big_block.as_str()]), Some(&large_chunks));

        let large_pf1_leading_spaces = format!(
            "{}{{\"kind\":\"pigeon-offline-stream\",\"v\":1,\"manifestBlocks\":[\"LEAD-L\"]}}\n{large_body}",
            " ".repeat(5000)
        );
        assert_both_rust_readers(&large_pf1_leading_spaces, Some(&["LEAD-L"]), Some(&large_chunks));

        // 4) Exact M = 4,194,304 vs M + 1 = 4,194,305 byte limits on header, middle, and final lines
        //    across LF, CRLF, EOF (no newline), trailing space before LF/CRLF/EOF, and lone \r at EOF.
        let m = MAX_OFFLINE_STREAM_LINE_BYTES;
        let make_header_of_len = |target: usize| -> String {
            let p = r#"{"kind":"pigeon-offline-stream","v":1,"manifestBlocks":["B1"]"#;
            format!("{p}{}}}", " ".repeat(target - p.len() - 1))
        };
        let make_chunk_of_len = |idx: u32, target: usize| -> String {
            let p = format!(r#"{{"idx":{idx},"nonceB64":"AA==","ctB64":"BB==""#);
            format!("{p}{}}}", " ".repeat(target - p.len() - 1))
        };
        let std_hdr = r#"{"kind":"pigeon-offline-stream","v":1,"manifestBlocks":["B1"]}"#;
        let std_c0 = r#"{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}"#;
        let std_c1 = r#"{"idx":1,"nonceB64":"AA==","ctB64":"BB=="}"#;
        let two_chunks = [
            OfflineEncryptedChunk { idx: 0, nonce_b64: "AA==".into(), ct_b64: "BB==".into() },
            OfflineEncryptedChunk { idx: 1, nonce_b64: "AA==".into(), ct_b64: "BB==".into() },
        ];

        for ending in ["\n", "\r\n"] {
            // Header: M-1 and M accepted; M+1 rejected
            let h_m_minus_1 = format!("{}{ending}{std_c0}{ending}", make_header_of_len(m - 1));
            assert_both_rust_readers(&h_m_minus_1, Some(&["B1"]), Some(&small_chunk));
            let h_m = format!("{}{ending}{std_c0}{ending}", make_header_of_len(m));
            assert_both_rust_readers(&h_m, Some(&["B1"]), Some(&small_chunk));
            let h_m_plus_1 = format!("{}{ending}{std_c0}{ending}", make_header_of_len(m + 1));
            assert_both_rust_readers(&h_m_plus_1, None, None);

            // Middle chunk line: M-1 and M accepted; M+1 rejected
            let mid_m = format!("{std_hdr}{ending}{}{ending}{std_c1}{ending}", make_chunk_of_len(0, m));
            assert_both_rust_readers(&mid_m, Some(&["B1"]), Some(&two_chunks));
            let mid_m_plus_1 = format!("{std_hdr}{ending}{}{ending}{std_c1}{ending}", make_chunk_of_len(0, m + 1));
            assert_both_rust_readers(&mid_m_plus_1, None, None);

            // Final chunk line with LF / CRLF: M accepted; M+1 and M+space rejected
            let fin_m = format!("{std_hdr}{ending}{std_c0}{ending}{}{ending}", make_chunk_of_len(1, m));
            assert_both_rust_readers(&fin_m, Some(&["B1"]), Some(&two_chunks));
            let fin_m_plus_1 = format!("{std_hdr}{ending}{std_c0}{ending}{}{ending}", make_chunk_of_len(1, m + 1));
            assert_both_rust_readers(&fin_m_plus_1, None, None);
            let fin_m_plus_space = format!("{std_hdr}{ending}{std_c0}{ending}{} {ending}", make_chunk_of_len(1, m));
            assert_both_rust_readers(&fin_m_plus_space, None, None);
        }

        // Final chunk line at EOF (no trailing newline): M accepted; M+1, M+space, and M+\r rejected
        let fin_eof_m = format!("{std_hdr}\n{std_c0}\n{}", make_chunk_of_len(1, m));
        assert_both_rust_readers(&fin_eof_m, Some(&["B1"]), Some(&two_chunks));
        let fin_eof_m_plus_1 = format!("{std_hdr}\n{std_c0}\n{}", make_chunk_of_len(1, m + 1));
        assert_both_rust_readers(&fin_eof_m_plus_1, None, None);
        let fin_eof_m_plus_space = format!("{std_hdr}\n{std_c0}\n{} ", make_chunk_of_len(1, m));
        assert_both_rust_readers(&fin_eof_m_plus_space, None, None);
        let fin_eof_m_plus_cr = format!("{std_hdr}\n{std_c0}\n{}\r", make_chunk_of_len(1, m));
        assert_both_rust_readers(&fin_eof_m_plus_cr, None, None);
    }
}
