//! Local at-rest encryption for strings (`__PIGEON_LOCAL_V1__:`) and framed attachments (`PGA2` / `PGA1`).
//!
//! Exact byte-for-byte parity with `src/lib/localCrypto.ts`:
//! - `derive_local_dek(ed_sk, mldsa_sk)`: HKDF-SHA256 with salt `"pigeon-local-at-rest-salt-v1"`
//!   and info `"pigeon-local-dek-v1"`, wrapped in `Zeroizing<[u8; 32]>`
//! - Fail-closed DEK validation rejecting wrong length or all-zero bytes (constant-time)
//! - `__PIGEON_LOCAL_V1__:` + Base64(24B nonce || XChaCha20-Poly1305 ct) with AAD `pigeon-local-str-v1:<scope>`
//! - `PGA2` 17-byte header: `[4B "PGA2"][1B flags][4B chunkIdx BE][4B totalChunks BE][4B bodyLen BE][24B nonce][ct]`
//!   with AAD `pigeon-local-att-v2:<storageId>:<chunkIdx>:<totalChunks>:<flags>`
//! - `PGA1` 8-byte header decrypt compatibility: `[4B "PGA1"][4B bodyLen BE][24B nonce][ct]`
//!   with AAD `pigeon-local-att-v1:<storageId>:<chunkIdx>`
//! - Streaming decryption with frame-bound checks, final-frame & trailing-garbage rejection,
//!   expected total chunks / plain size checks, and streaming SHA-256 verification
//! - Memory ownership scope: local DEKs, HKDF IKM buffers, per-chunk `PGA2`/`PGA1` plaintext buffers,
//!   the stream format probe buffer, the 256 KiB legacy plaintext read buffer, and failed UTF-8 string
//!   decrypt buffers are wrapped in `Zeroizing` / explicitly zeroized on error. Caller-owned returned
//!   `String` / `Vec<u8>` values, callback-copied slices, prior heap allocations if a growing output
//!   `Vec` reallocates in `decrypt_local_attachment_bytes`, and allocator/panic history live outside
//!   Rust `Zeroizing`.

use std::fmt;
use std::io::{Cursor, Read};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::pq::{aead_decrypt, aead_encrypt, derive_key_bytes, random_array, AEAD_NONCE_LEN, AEAD_TAG_LEN};
use crate::CoreError;

/// Prefix identifying locally encrypted string records.
pub const LOCAL_ENC_PREFIX: &str = "__PIGEON_LOCAL_V1__:";
/// Legacy v1 attachment frame magic (`"PGA1"`).
pub const ATT_MAGIC_V1: [u8; 4] = *b"PGA1";
/// Current v2 authenticated attachment frame magic (`"PGA2"`).
pub const ATT_MAGIC_V2: [u8; 4] = *b"PGA2";
/// `PGA2` header size in bytes (4B magic + 1B flags + 4B chunkIdx + 4B totalChunks + 4B bodyLen).
pub const ATT_V2_HEADER_LEN: usize = 17;
/// `PGA1` header size in bytes (4B magic + 4B bodyLen).
pub const ATT_V1_HEADER_LEN: usize = 8;
/// `PGA2` flag bit marking the final chunk of an attachment.
pub const ATT_FLAG_FINAL: u8 = 0x01;
/// Minimum body length in a `PGA1`/`PGA2` frame (24B nonce + 16B Poly1305 tag).
pub const MIN_AT_REST_FRAME_BODY_BYTES: usize = AEAD_NONCE_LEN + AEAD_TAG_LEN;
/// Maximum allowed frame body size (2 MiB) to prevent OOM on corrupted/malicious length fields.
pub const MAX_AT_REST_FRAME_BODY_BYTES: usize = 2 * 1024 * 1024;
/// HKDF salt for deriving the local at-rest DEK.
pub const LOCAL_DEK_SALT: &[u8] = b"pigeon-local-at-rest-salt-v1";
/// HKDF info for deriving the local at-rest DEK.
pub const LOCAL_DEK_INFO: &[u8] = b"pigeon-local-dek-v1";

/// Storage format of a local attachment chunk or file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalAttachmentFormat {
    Pga2,
    Pga1,
    Plain,
}

/// Validate that a DEK is exactly 32 bytes and not all-zero (fail-closed, constant-time).
pub fn require_valid_dek(dek: &[u8]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    if dek.len() != 32 {
        return Err(CoreError::LocalCryptoUnavailable(
            "本地数据密钥未解锁，已拒绝写入明文".into(),
        ));
    }
    if bool::from(dek.ct_eq(&[0u8; 32])) {
        return Err(CoreError::LocalCryptoUnavailable(
            "本地数据密钥已清除，请重新解锁".into(),
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(dek);
    Ok(out)
}

/// Derive the 32-byte local at-rest DEK from long-term Ed25519 + ML-DSA-65 secret keys.
///
/// Exact parity with `deriveLocalDek` in `src/lib/localCrypto.ts`.
pub fn derive_local_dek(ed_sk: &[u8], mldsa_sk: &[u8]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    if ed_sk.is_empty() || mldsa_sk.is_empty() {
        return Err(CoreError::InvalidInput(
            "Ed25519 and ML-DSA-65 secret keys must be non-empty".into(),
        ));
    }
    let mut ikm = Zeroizing::new(Vec::with_capacity(ed_sk.len().saturating_add(mldsa_sk.len())));
    ikm.extend_from_slice(ed_sk);
    ikm.extend_from_slice(mldsa_sk);
    let derived = derive_key_bytes(&ikm, LOCAL_DEK_SALT, LOCAL_DEK_INFO, 32)?;
    require_valid_dek(&derived)
}

/// Check whether a string carries the `__PIGEON_LOCAL_V1__:` ciphertext prefix.
pub fn is_local_encrypted_string(raw: &str) -> bool {
    raw.starts_with(LOCAL_ENC_PREFIX)
}

/// Encrypt a UTF-8 string for local at-rest persistence. Fail-closed if `dek` is invalid/zeroized.
pub fn encrypt_local_string(dek: &[u8], plain: &str, aad_scope: &str) -> Result<String, CoreError> {
    let key = require_valid_dek(dek)?;
    let nonce = random_array::<AEAD_NONCE_LEN>()?;
    let aad = format!("pigeon-local-str-v1:{aad_scope}");
    let ct = aead_encrypt(key.as_ref(), nonce.as_ref(), plain.as_bytes(), Some(aad.as_bytes()))?;
    let mut packed = Vec::with_capacity(AEAD_NONCE_LEN + ct.len());
    packed.extend_from_slice(nonce.as_ref());
    packed.extend_from_slice(&ct);
    Ok(format!("{LOCAL_ENC_PREFIX}{}", STANDARD.encode(&packed)))
}

/// Decrypt a locally persisted string.
///
/// - When `stored` starts with `__PIGEON_LOCAL_V1__:`, a valid DEK is mandatory.
/// - Plaintext records are only accepted when `allow_legacy_plaintext` is `true`.
pub fn decrypt_local_string(
    dek: Option<&[u8]>,
    stored: &str,
    aad_scope: &str,
    allow_legacy_plaintext: bool,
) -> Result<String, CoreError> {
    let Some(b64_part) = stored.strip_prefix(LOCAL_ENC_PREFIX) else {
        if !allow_legacy_plaintext {
            return Err(CoreError::Integrity(format!(
                "预期加密记录（{aad_scope}），但读取到未加密内容"
            )));
        }
        return Ok(stored.to_string());
    };

    let raw_dek = dek.ok_or_else(|| {
        CoreError::LocalCryptoUnavailable("本地数据密钥未解锁，无法解密记录".into())
    })?;
    let key = require_valid_dek(raw_dek)?;
    let packed = STANDARD
        .decode(b64_part)
        .map_err(|_| CoreError::Integrity("本地加密记录 Base64 损坏".into()))?;
    if packed.len() < MIN_AT_REST_FRAME_BODY_BYTES {
        return Err(CoreError::Integrity("本地加密记录长度损坏".into()));
    }
    let (nonce, ct) = packed.split_at(AEAD_NONCE_LEN);
    let aad = format!("pigeon-local-str-v1:{aad_scope}");
    let plain_bytes = aead_decrypt(key.as_ref(), nonce, ct, Some(aad.as_bytes()))
        .map_err(|_| CoreError::Integrity("本地加密记录 AEAD 认证失败".into()))?;
    // Move ownership directly into the caller-owned String without an extra copy;
    // zeroize the buffer immediately if UTF-8 validation fails.
    String::from_utf8(plain_bytes).map_err(|err| {
        let mut raw = err.into_bytes();
        raw.zeroize();
        CoreError::Integrity("本地加密记录 UTF-8 编码损坏".into())
    })
}

/// Check if bytes start with the 4-byte `PGA2` magic and are at least header length.
pub fn has_local_attachment_magic_v2(bytes: &[u8]) -> bool {
    bytes.len() >= ATT_V2_HEADER_LEN && bytes[..4] == ATT_MAGIC_V2
}

/// Check if bytes start with the 4-byte `PGA1` magic and are at least header length.
pub fn has_local_attachment_magic_v1(bytes: &[u8]) -> bool {
    bytes.len() >= ATT_V1_HEADER_LEN && bytes[..4] == ATT_MAGIC_V1
}

/// Check if bytes carry either `PGA2` or `PGA1` framing magic.
pub fn has_local_attachment_magic(bytes: &[u8]) -> bool {
    has_local_attachment_magic_v2(bytes) || has_local_attachment_magic_v1(bytes)
}

/// Encrypt a single plaintext attachment chunk into a self-delimiting `PGA2` authenticated frame:
///
/// `[4B "PGA2"][1B flags][4B u32_be chunkIdx][4B u32_be totalChunks][4B u32_be bodyLen][24B nonce][ct]`
pub fn encrypt_local_attachment_chunk(
    dek: &[u8],
    storage_id: &str,
    chunk_idx: u32,
    plain_bytes: &[u8],
    total_chunks: u32,
) -> Result<Vec<u8>, CoreError> {
    let key = require_valid_dek(dek)?;
    let flags: u8 = if total_chunks > 0 && chunk_idx == total_chunks - 1 {
        ATT_FLAG_FINAL
    } else {
        0
    };
    let nonce = random_array::<AEAD_NONCE_LEN>()?;
    let aad = format!("pigeon-local-att-v2:{storage_id}:{chunk_idx}:{total_chunks}:{flags}");
    let ct = aead_encrypt(key.as_ref(), nonce.as_ref(), plain_bytes, Some(aad.as_bytes()))?;
    let body_len = AEAD_NONCE_LEN.saturating_add(ct.len());
    if body_len > MAX_AT_REST_FRAME_BODY_BYTES {
        return Err(CoreError::Integrity("单分片密文超出最大帧长限制".into()));
    }
    let body_len_u32 = u32::try_from(body_len)
        .map_err(|_| CoreError::Integrity("单分片密文帧长溢出".into()))?;

    let mut frame = Vec::with_capacity(ATT_V2_HEADER_LEN + body_len);
    frame.extend_from_slice(&ATT_MAGIC_V2);
    frame.push(flags);
    frame.extend_from_slice(&chunk_idx.to_be_bytes());
    frame.extend_from_slice(&total_chunks.to_be_bytes());
    frame.extend_from_slice(&body_len_u32.to_be_bytes());
    frame.extend_from_slice(nonce.as_ref());
    frame.extend_from_slice(&ct);
    Ok(frame)
}

/// Encrypt an entire attachment byte slice into concatenated `PGA2` frames (including a 57-byte
/// authenticated final frame for 0-byte empty attachments).
pub fn encrypt_local_attachment_frames(
    dek: &[u8],
    storage_id: &str,
    plain: &[u8],
    chunk_size: usize,
) -> Result<Vec<u8>, CoreError> {
    if chunk_size == 0 {
        return Err(CoreError::InvalidInput("chunk_size must be > 0".into()));
    }
    let total_chunks_usize = plain.len().div_ceil(chunk_size).max(1);
    let total_chunks = u32::try_from(total_chunks_usize)
        .map_err(|_| CoreError::Integrity("附件总片数超出 u32 范围".into()))?;
    let mut out = Vec::new();
    for idx in 0..total_chunks {
        let start = (idx as usize).saturating_mul(chunk_size);
        let end = start.saturating_add(chunk_size).min(plain.len());
        let slice = if start <= plain.len() {
            &plain[start..end]
        } else {
            &[]
        };
        let frame = encrypt_local_attachment_chunk(dek, storage_id, idx, slice, total_chunks)?;
        out.extend_from_slice(&frame);
    }
    Ok(out)
}

/// Options for decrypting a single local attachment chunk frame.
#[derive(Debug, Clone, Copy, Default)]
pub struct DecryptChunkOptions {
    pub require_encrypted: bool,
    pub expected_total_chunks: Option<u32>,
}

/// Decrypted chunk payload alongside authenticated frame metadata.
///
/// Implements redacted `Debug` so decrypted attachment bytes are never logged.
#[derive(Clone, PartialEq, Eq)]
pub struct DecryptedChunkMeta {
    pub plain: Vec<u8>,
    pub format: LocalAttachmentFormat,
    pub is_final: bool,
    pub total_chunks: u32,
}

impl fmt::Debug for DecryptedChunkMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedChunkMeta")
            .field("plain_len", &self.plain.len())
            .field("plain", &"[REDACTED]")
            .field("format", &self.format)
            .field("is_final", &self.is_final)
            .field("total_chunks", &self.total_chunks)
            .finish()
    }
}

/// Authenticate and decrypt a single `PGA2` or `PGA1` attachment frame (or pass through plain
/// bytes only when `opts.require_encrypted == false`).
pub fn decrypt_local_attachment_chunk_detailed(
    dek: Option<&[u8]>,
    storage_id: &str,
    chunk_idx: u32,
    stored_bytes: &[u8],
    opts: DecryptChunkOptions,
) -> Result<DecryptedChunkMeta, CoreError> {
    if stored_bytes.len() >= 4 && stored_bytes[..4] == ATT_MAGIC_V2 {
        let raw_dek = dek.ok_or_else(|| {
            CoreError::LocalCryptoUnavailable("本地数据密钥未解锁，无法解密附件".into())
        })?;
        let key = require_valid_dek(raw_dek)?;
        if stored_bytes.len() < ATT_V2_HEADER_LEN + MIN_AT_REST_FRAME_BODY_BYTES {
            return Err(CoreError::Integrity(format!(
                "本地加密附件分片 #{chunk_idx} PGA2 帧头不完整"
            )));
        }
        let flags = stored_bytes[4];
        let frame_idx = u32::from_be_bytes([
            stored_bytes[5],
            stored_bytes[6],
            stored_bytes[7],
            stored_bytes[8],
        ]);
        let frame_total = u32::from_be_bytes([
            stored_bytes[9],
            stored_bytes[10],
            stored_bytes[11],
            stored_bytes[12],
        ]);
        let body_len = u32::from_be_bytes([
            stored_bytes[13],
            stored_bytes[14],
            stored_bytes[15],
            stored_bytes[16],
        ]) as usize;

        if frame_idx != chunk_idx {
            return Err(CoreError::Integrity(format!(
                "本地加密附件分片序号不匹配：预期 {chunk_idx}，实际 {frame_idx}"
            )));
        }
        let expected_len = ATT_V2_HEADER_LEN
            .checked_add(body_len)
            .ok_or_else(|| CoreError::Integrity("PGA2 帧长溢出".into()))?;
        if !(MIN_AT_REST_FRAME_BODY_BYTES..=MAX_AT_REST_FRAME_BODY_BYTES).contains(&body_len)
            || stored_bytes.len() != expected_len
        {
            return Err(CoreError::Integrity(format!(
                "本地加密附件分片 #{chunk_idx} PGA2 帧长异常"
            )));
        }
        if let Some(exp_total) = opts.expected_total_chunks {
            if exp_total > 0 && frame_total > 0 && frame_total != exp_total {
                return Err(CoreError::Integrity(format!(
                    "本地加密附件总片数不匹配：预期 {exp_total}，实际 {frame_total}"
                )));
            }
        }
        let nonce = &stored_bytes[ATT_V2_HEADER_LEN..ATT_V2_HEADER_LEN + AEAD_NONCE_LEN];
        let ct = &stored_bytes[ATT_V2_HEADER_LEN + AEAD_NONCE_LEN..expected_len];
        let aad = format!("pigeon-local-att-v2:{storage_id}:{frame_idx}:{frame_total}:{flags}");
        let plain = aead_decrypt(key.as_ref(), nonce, ct, Some(aad.as_bytes())).map_err(|_| {
            CoreError::Integrity(format!("本地加密附件分片 #{chunk_idx} AEAD 认证失败"))
        })?;
        return Ok(DecryptedChunkMeta {
            plain,
            format: LocalAttachmentFormat::Pga2,
            is_final: (flags & ATT_FLAG_FINAL) != 0,
            total_chunks: frame_total,
        });
    }

    if stored_bytes.len() >= 4 && stored_bytes[..4] == ATT_MAGIC_V1 {
        let raw_dek = dek.ok_or_else(|| {
            CoreError::LocalCryptoUnavailable("本地数据密钥未解锁，无法解密附件".into())
        })?;
        let key = require_valid_dek(raw_dek)?;
        if stored_bytes.len() < ATT_V1_HEADER_LEN + MIN_AT_REST_FRAME_BODY_BYTES {
            return Err(CoreError::Integrity(format!(
                "本地加密附件分片 #{chunk_idx} PGA1 帧头不完整"
            )));
        }
        let body_len = u32::from_be_bytes([
            stored_bytes[4],
            stored_bytes[5],
            stored_bytes[6],
            stored_bytes[7],
        ]) as usize;
        let expected_len = ATT_V1_HEADER_LEN
            .checked_add(body_len)
            .ok_or_else(|| CoreError::Integrity("PGA1 帧长溢出".into()))?;
        if !(MIN_AT_REST_FRAME_BODY_BYTES..=MAX_AT_REST_FRAME_BODY_BYTES).contains(&body_len)
            || stored_bytes.len() != expected_len
        {
            return Err(CoreError::Integrity(format!(
                "本地加密附件分片 #{chunk_idx} 帧结构损坏"
            )));
        }
        let nonce = &stored_bytes[ATT_V1_HEADER_LEN..ATT_V1_HEADER_LEN + AEAD_NONCE_LEN];
        let ct = &stored_bytes[ATT_V1_HEADER_LEN + AEAD_NONCE_LEN..expected_len];
        let aad = format!("pigeon-local-att-v1:{storage_id}:{chunk_idx}");
        let plain = aead_decrypt(key.as_ref(), nonce, ct, Some(aad.as_bytes())).map_err(|_| {
            CoreError::Integrity(format!("本地加密附件分片 #{chunk_idx} AEAD 认证失败"))
        })?;
        return Ok(DecryptedChunkMeta {
            plain,
            format: LocalAttachmentFormat::Pga1,
            is_final: false,
            total_chunks: 0,
        });
    }

    if opts.require_encrypted {
        return Err(CoreError::Integrity(format!(
            "本地加密附件分片 #{chunk_idx} 魔数缺失或已损坏，拒绝回落明文"
        )));
    }
    Ok(DecryptedChunkMeta {
        plain: stored_bytes.to_vec(),
        format: LocalAttachmentFormat::Plain,
        is_final: false,
        total_chunks: 0,
    })
}

/// Convenience wrapper returning only the decrypted chunk bytes.
pub fn decrypt_local_attachment_chunk(
    dek: Option<&[u8]>,
    storage_id: &str,
    chunk_idx: u32,
    stored_bytes: &[u8],
    opts: DecryptChunkOptions,
) -> Result<Vec<u8>, CoreError> {
    Ok(decrypt_local_attachment_chunk_detailed(dek, storage_id, chunk_idx, stored_bytes, opts)?.plain)
}

/// Verification options for streaming multi-frame attachment decryption.
#[derive(Debug, Clone, Default)]
pub struct StreamDecryptOptions {
    pub format: Option<LocalAttachmentFormat>,
    pub require_encrypted: bool,
    pub expected_plain_size: Option<u64>,
    pub expected_sha256: Option<String>,
    pub expected_total_chunks: Option<u32>,
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, CoreError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CoreError::Io(e)),
        }
    }
    Ok(filled)
}

/// Stream-decrypt a `PGA2` / `PGA1` / legacy plain local attachment with constant memory,
/// enforcing frame bounds, sequential indices, final-frame presence, no trailing bytes,
/// expected plain length, and streaming SHA-256 verification.
pub fn stream_decrypt_local_attachment<R, F>(
    storage_id: &str,
    dek: Option<&[u8]>,
    mut reader: R,
    total_size: u64,
    opts: &StreamDecryptOptions,
    mut on_plain_chunk: F,
) -> Result<u64, CoreError>
where
    R: Read,
    F: FnMut(&[u8], u32) -> Result<(), CoreError>,
{
    let require_encrypted = opts.require_encrypted
        || matches!(
            opts.format,
            Some(LocalAttachmentFormat::Pga2 | LocalAttachmentFormat::Pga1)
        );
    let mut hasher = opts.expected_sha256.as_ref().map(|_| Sha256::new());

    if total_size == 0 {
        if require_encrypted {
            return Err(CoreError::Integrity(
                "本地加密附件缺少认证帧（文件为空或遭整体截断）".into(),
            ));
        }
        if let Some(exp) = opts.expected_plain_size {
            if exp != 0 {
                return Err(CoreError::Integrity(format!(
                    "本地附件长度为 0，与预期 {exp} 字节不符（可能已被截断）"
                )));
            }
        }
        if let (Some(h), Some(exp_sha)) = (hasher, opts.expected_sha256.as_deref()) {
            let actual_hex = hex::encode(h.finalize());
            if !actual_hex.eq_ignore_ascii_case(exp_sha) {
                return Err(CoreError::Integrity("空附件 SHA-256 校验不匹配".into()));
            }
        }
        return Ok(0);
    }

    // Probe initial up to 17 bytes to determine format (wrapped in Zeroizing so legacy plain bytes wipe on drop)
    let probe_target = (ATT_V2_HEADER_LEN as u64).min(total_size) as usize;
    let mut probe_buf = Zeroizing::new(vec![0u8; probe_target]);
    let probe_len = read_exact_or_eof(&mut reader, &mut probe_buf)?;
    probe_buf.truncate(probe_len);

    let mode = if opts.format == Some(LocalAttachmentFormat::Plain) {
        LocalAttachmentFormat::Plain
    } else if probe_buf.len() >= 4 && probe_buf[..4] == ATT_MAGIC_V2 {
        LocalAttachmentFormat::Pga2
    } else if probe_buf.len() >= 4 && probe_buf[..4] == ATT_MAGIC_V1 {
        if opts.format == Some(LocalAttachmentFormat::Pga2) {
            return Err(CoreError::Integrity(
                "附件格式降级：预期 PGA2，实际读取到 PGA1".into(),
            ));
        }
        LocalAttachmentFormat::Pga1
    } else {
        if require_encrypted {
            return Err(CoreError::Integrity(
                "本地加密附件帧头损坏或魔数无效，已拒绝降级为明文".into(),
            ));
        }
        LocalAttachmentFormat::Plain
    };

    // Chain the already-read probe bytes back in front of the underlying reader
    let mut stream = Cursor::new(probe_buf).chain(reader);

    if mode == LocalAttachmentFormat::Plain {
        let mut buf = Zeroizing::new(vec![0u8; 256 * 1024]);
        let mut offset = 0u64;
        let mut idx = 0u32;
        while offset < total_size {
            let want = (total_size - offset).min(buf.len() as u64) as usize;
            let n = read_exact_or_eof(&mut stream, &mut buf[..want])?;
            if n == 0 {
                break;
            }
            if let Some(h) = hasher.as_mut() {
                h.update(&buf[..n]);
            }
            on_plain_chunk(&buf[..n], idx)?;
            offset = offset.saturating_add(n as u64);
            idx = idx.saturating_add(1);
        }
        if offset != total_size {
            return Err(CoreError::Integrity(format!(
                "本地附件读取不完整：预期 {total_size} 字节，实际 {offset} 字节"
            )));
        }
        if let Some(exp) = opts.expected_plain_size {
            if offset != exp {
                return Err(CoreError::Integrity(format!(
                    "本地附件长度不符：预期 {exp} 字节，实际 {offset} 字节"
                )));
            }
        }
        if let (Some(h), Some(exp_sha)) = (hasher, opts.expected_sha256.as_deref()) {
            let actual_hex = hex::encode(h.finalize());
            if !actual_hex.eq_ignore_ascii_case(exp_sha) {
                return Err(CoreError::Integrity("本地附件 SHA-256 完整性校验失败".into()));
            }
        }
        return Ok(offset);
    }

    let raw_dek = dek.ok_or_else(|| {
        CoreError::LocalCryptoUnavailable("本地数据密钥未解锁，无法解密附件".into())
    })?;
    let key = require_valid_dek(raw_dek)?;

    let mut offset = 0u64;
    let mut idx = 0u32;
    let mut plain_total = 0u64;
    let mut seen_final = false;
    let mut declared_total_chunks = 0u32;

    while offset < total_size {
        if mode == LocalAttachmentFormat::Pga2 {
            if seen_final {
                return Err(CoreError::Integrity(format!(
                    "本地加密附件末帧之后存在多余尾随数据（offset={offset}）"
                )));
            }
            let mut hdr = [0u8; ATT_V2_HEADER_LEN];
            let read_hdr = read_exact_or_eof(&mut stream, &mut hdr)?;
            if read_hdr < ATT_V2_HEADER_LEN || hdr[..4] != ATT_MAGIC_V2 {
                return Err(CoreError::Integrity(format!(
                    "本地附件 PGA2 帧头损坏（offset={offset}）"
                )));
            }
            let flags = hdr[4];
            let frame_idx = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
            let frame_total = u32::from_be_bytes([hdr[9], hdr[10], hdr[11], hdr[12]]);
            let body_len = u32::from_be_bytes([hdr[13], hdr[14], hdr[15], hdr[16]]) as usize;

            if frame_idx != idx {
                return Err(CoreError::Integrity(format!(
                    "本地附件帧序号错乱：预期 {idx}，实际 {frame_idx}"
                )));
            }
            if idx == 0 {
                declared_total_chunks = frame_total;
            } else if frame_total != declared_total_chunks {
                return Err(CoreError::Integrity(format!(
                    "本地附件总片数声明不一致（index={idx}）"
                )));
            }
            let frame_bytes = (ATT_V2_HEADER_LEN as u64)
                .checked_add(body_len as u64)
                .ok_or_else(|| CoreError::Integrity("帧长溢出".into()))?;
            let next_offset = offset
                .checked_add(frame_bytes)
                .ok_or_else(|| CoreError::Integrity("流偏移溢出".into()))?;
            if !(MIN_AT_REST_FRAME_BODY_BYTES..=MAX_AT_REST_FRAME_BODY_BYTES).contains(&body_len)
                || next_offset > total_size
            {
                return Err(CoreError::Integrity(format!(
                    "本地附件帧长度异常或超出限制（index={idx}, bodyLen={body_len}）"
                )));
            }
            let mut body = vec![0u8; body_len];
            let got = read_exact_or_eof(&mut stream, &mut body)?;
            if got != body_len {
                return Err(CoreError::Integrity("本地附件读取提前结束".into()));
            }
            let (nonce, ct) = body.split_at(AEAD_NONCE_LEN);
            let aad = format!("pigeon-local-att-v2:{storage_id}:{frame_idx}:{frame_total}:{flags}");
            let plain = Zeroizing::new(
                aead_decrypt(key.as_ref(), nonce, ct, Some(aad.as_bytes())).map_err(|_| {
                    CoreError::Integrity(format!("本地加密附件分片 #{idx} AEAD 认证失败"))
                })?,
            );
            if let Some(h) = hasher.as_mut() {
                h.update(&plain);
            }
            on_plain_chunk(&plain, idx)?;
            plain_total = plain_total.saturating_add(plain.len() as u64);
            offset = next_offset;
            if (flags & ATT_FLAG_FINAL) != 0 {
                seen_final = true;
            }
            idx = idx
                .checked_add(1)
                .ok_or_else(|| CoreError::Integrity("本地附件帧数量溢出".into()))?;
        } else {
            // PGA1 compatibility decrypt path
            let mut hdr = [0u8; ATT_V1_HEADER_LEN];
            let read_hdr = read_exact_or_eof(&mut stream, &mut hdr)?;
            if read_hdr < ATT_V1_HEADER_LEN || hdr[..4] != ATT_MAGIC_V1 {
                return Err(CoreError::Integrity(format!(
                    "本地附件帧头损坏（offset={offset}）"
                )));
            }
            let body_len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            let frame_bytes = (ATT_V1_HEADER_LEN as u64)
                .checked_add(body_len as u64)
                .ok_or_else(|| CoreError::Integrity("PGA1 帧长溢出".into()))?;
            let next_offset = offset
                .checked_add(frame_bytes)
                .ok_or_else(|| CoreError::Integrity("流偏移溢出".into()))?;
            if !(MIN_AT_REST_FRAME_BODY_BYTES..=MAX_AT_REST_FRAME_BODY_BYTES).contains(&body_len)
                || next_offset > total_size
            {
                return Err(CoreError::Integrity(format!(
                    "本地附件帧长度异常（index={idx}）"
                )));
            }
            let mut body = vec![0u8; body_len];
            let got = read_exact_or_eof(&mut stream, &mut body)?;
            if got != body_len {
                return Err(CoreError::Integrity("本地附件读取提前结束".into()));
            }
            let (nonce, ct) = body.split_at(AEAD_NONCE_LEN);
            let aad = format!("pigeon-local-att-v1:{storage_id}:{idx}");
            let plain = Zeroizing::new(
                aead_decrypt(key.as_ref(), nonce, ct, Some(aad.as_bytes())).map_err(|_| {
                    CoreError::Integrity(format!("本地加密附件分片 #{idx} AEAD 认证失败"))
                })?,
            );
            if let Some(h) = hasher.as_mut() {
                h.update(&plain);
            }
            on_plain_chunk(&plain, idx)?;
            plain_total = plain_total.saturating_add(plain.len() as u64);
            offset = next_offset;
            idx = idx
                .checked_add(1)
                .ok_or_else(|| CoreError::Integrity("本地附件帧数量溢出".into()))?;
        }
    }

    if mode == LocalAttachmentFormat::Pga2 {
        if !seen_final {
            return Err(CoreError::Integrity(format!(
                "本地加密附件缺少认证终帧（仅读到 {idx} 帧）"
            )));
        }
        if declared_total_chunks > 0 && idx != declared_total_chunks {
            return Err(CoreError::Integrity(format!(
                "本地加密附件遭整帧截断：预期 {declared_total_chunks} 帧，仅读到 {idx} 帧"
            )));
        }
        if let Some(exp_chunks) = opts.expected_total_chunks {
            if idx != exp_chunks {
                return Err(CoreError::Integrity(format!(
                    "本地加密附件帧数不完整：预期 {exp_chunks} 帧，仅读到 {idx} 帧"
                )));
            }
        }
    } else if let Some(exp_chunks) = opts.expected_total_chunks {
        if idx != exp_chunks {
            return Err(CoreError::Integrity(format!(
                "本地加密附件帧数不完整：预期 {exp_chunks} 帧，仅读到 {idx} 帧"
            )));
        }
    }

    if let Some(exp_plain) = opts.expected_plain_size {
        if plain_total != exp_plain {
            return Err(CoreError::Integrity(format!(
                "本地加密附件明文长度不符：预期 {exp_plain} 字节，实际 {plain_total} 字节"
            )));
        }
    }
    if let (Some(h), Some(exp_sha)) = (hasher, opts.expected_sha256.as_deref()) {
        let actual_hex = hex::encode(h.finalize());
        if !actual_hex.eq_ignore_ascii_case(exp_sha) {
            return Err(CoreError::Integrity(
                "本地加密附件整文件 SHA-256 校验失败".into(),
            ));
        }
    }
    Ok(plain_total)
}

/// Convenience wrapper over [`stream_decrypt_local_attachment`] for in-memory byte slices.
///
/// On stream error, the current allocation of `out` is zeroized before returning (note: prior
/// heap allocations from earlier `Vec` growth reallocations, as well as caller-owned bytes on
/// success, are outside Rust `Zeroizing`).
pub fn decrypt_local_attachment_bytes(
    storage_id: &str,
    dek: Option<&[u8]>,
    stored_bytes: &[u8],
    opts: &StreamDecryptOptions,
) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::new();
    let res = stream_decrypt_local_attachment(
        storage_id,
        dek,
        Cursor::new(stored_bytes),
        stored_bytes.len() as u64,
        opts,
        |chunk, _| {
            out.extend_from_slice(chunk);
            Ok(())
        },
    );
    if let Err(err) = res {
        out.zeroize();
        return Err(err);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::sha256;

    #[test]
    fn dek_validation_and_local_string_roundtrip() {
        assert!(require_valid_dek(&[0u8; 32]).is_err());
        assert!(require_valid_dek(&[1u8; 31]).is_err());
        assert!(require_valid_dek(&[1u8; 33]).is_err());

        let dek = derive_local_dek(&[0x11u8; 32], &[0x22u8; 4032]).unwrap();
        let enc = encrypt_local_string(dek.as_slice(), "hello 密鸽", "msg:1").unwrap();
        assert!(is_local_encrypted_string(&enc));
        assert_eq!(
            decrypt_local_string(Some(dek.as_slice()), &enc, "msg:1", false).unwrap(),
            "hello 密鸽"
        );
        // Wrong scope fails
        assert!(decrypt_local_string(Some(dek.as_slice()), &enc, "msg:2", false).is_err());
        // Missing/zeroized DEK fails
        assert!(decrypt_local_string(None, &enc, "msg:1", false).is_err());
        assert!(decrypt_local_string(Some(&[0u8; 32]), &enc, "msg:1", false).is_err());
        // Legacy plaintext flag
        assert_eq!(
            decrypt_local_string(None, "plain", "msg:1", true).unwrap(),
            "plain"
        );
        // Leading UTF-8 BOM preserved verbatim as content; invalid UTF-8 rejected
        let bom_plain = "\u{FEFF}hello 密鸽";
        let bom_enc = encrypt_local_string(dek.as_slice(), bom_plain, "msg:bom").unwrap();
        let bom_dec = decrypt_local_string(Some(dek.as_slice()), &bom_enc, "msg:bom", false).unwrap();
        assert_eq!(bom_dec, bom_plain);
        assert_eq!(bom_dec.chars().count(), 9);

        let nonce = [0x12u8; 24];
        let invalid_utf8 = [0xffu8, 0xfe, 0xfd];
        let aad = b"pigeon-local-str-v1:msg:badutf8";
        let ct = aead_encrypt(dek.as_slice(), &nonce, &invalid_utf8, Some(aad)).unwrap();
        let mut packed = Vec::with_capacity(24 + ct.len());
        packed.extend_from_slice(&nonce);
        packed.extend_from_slice(&ct);
        let bad_utf8_stored = format!("{LOCAL_ENC_PREFIX}{}", STANDARD.encode(&packed));
        assert!(decrypt_local_string(Some(dek.as_slice()), &bad_utf8_stored, "msg:badutf8", false).is_err());

        // DecryptedChunkMeta Debug output redacts plaintext bytes
        let frame = encrypt_local_attachment_chunk(dek.as_slice(), "abcdef0123456789abcdef0123456789", 0, b"SECRET_BYTES", 1).unwrap();
        let meta = decrypt_local_attachment_chunk_detailed(
            Some(dek.as_slice()),
            "abcdef0123456789abcdef0123456789",
            0,
            &frame,
            DecryptChunkOptions {
                require_encrypted: true,
                expected_total_chunks: Some(1),
            },
        )
        .unwrap();
        let dbg_str = format!("{meta:?}");
        assert!(!dbg_str.contains("SECRET_BYTES"));
        assert!(dbg_str.contains("[REDACTED]"));
    }

    #[test]
    fn pga2_multi_chunk_zero_byte_and_tamper_rejection() {
        let dek = derive_local_dek(&[0x33u8; 32], &[0x44u8; 4032]).unwrap();
        let storage_id = "abcdef0123456789abcdef0123456789";

        // Multi-chunk roundtrip with SHA-256 verification
        let plain: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
        let plain_sha = hex::encode(sha256(&plain));
        let framed = encrypt_local_attachment_frames(dek.as_slice(), storage_id, &plain, 2000).unwrap();
        let opts = StreamDecryptOptions {
            format: Some(LocalAttachmentFormat::Pga2),
            require_encrypted: true,
            expected_plain_size: Some(plain.len() as u64),
            expected_sha256: Some(plain_sha.clone()),
            expected_total_chunks: Some(3),
        };
        let dec = decrypt_local_attachment_bytes(storage_id, Some(dek.as_slice()), &framed, &opts).unwrap();
        assert_eq!(dec, plain);

        // Trailing garbage after final frame rejected
        let mut with_trailing = framed.clone();
        with_trailing.extend_from_slice(b"junk");
        assert!(decrypt_local_attachment_bytes(storage_id, Some(dek.as_slice()), &with_trailing, &opts).is_err());

        // Whole-frame truncation (missing final frame) rejected
        let f0 = encrypt_local_attachment_chunk(dek.as_slice(), storage_id, 0, &plain[..2000], 3).unwrap();
        assert!(decrypt_local_attachment_bytes(
            storage_id,
            Some(dek.as_slice()),
            &f0,
            &StreamDecryptOptions {
                require_encrypted: true,
                ..Default::default()
            }
        )
        .is_err());

        // Magic tamper rejected (never falls back to plaintext)
        let mut bad_magic = framed.clone();
        bad_magic[0..4].copy_from_slice(b"XXXX");
        assert!(decrypt_local_attachment_bytes(storage_id, Some(dek.as_slice()), &bad_magic, &opts).is_err());

        // 0-byte attachment -> 57B authenticated PGA2 final frame
        let empty_framed = encrypt_local_attachment_frames(dek.as_slice(), storage_id, b"", 192 * 1024).unwrap();
        assert_eq!(empty_framed.len(), 57);
        let empty_dec = decrypt_local_attachment_bytes(
            storage_id,
            Some(dek.as_slice()),
            &empty_framed,
            &StreamDecryptOptions {
                format: Some(LocalAttachmentFormat::Pga2),
                require_encrypted: true,
                expected_plain_size: Some(0),
                expected_sha256: Some(hex::encode(sha256(b""))),
                expected_total_chunks: Some(1),
            },
        )
        .unwrap();
        assert!(empty_dec.is_empty());

        // 0-byte raw file rejected when encrypted is required
        assert!(decrypt_local_attachment_bytes(
            storage_id,
            Some(dek.as_slice()),
            b"",
            &StreamDecryptOptions {
                format: Some(LocalAttachmentFormat::Pga2),
                require_encrypted: true,
                ..Default::default()
            }
        )
        .is_err());
    }

    #[test]
    fn pga1_compatibility_and_downgrade_rejection() {
        let dek = derive_local_dek(&[0x55u8; 32], &[0x66u8; 4032]).unwrap();
        let storage_id = "0123456789abcdef0123456789abcdef";
        let nonce = [0x99u8; 24];
        let aad = format!("pigeon-local-att-v1:{storage_id}:0");
        let ct = aead_encrypt(dek.as_slice(), &nonce, b"legacy pga1 bytes", Some(aad.as_bytes())).unwrap();
        let body_len = (24 + ct.len()) as u32;
        let mut pga1 = Vec::new();
        pga1.extend_from_slice(&ATT_MAGIC_V1);
        pga1.extend_from_slice(&body_len.to_be_bytes());
        pga1.extend_from_slice(&nonce);
        pga1.extend_from_slice(&ct);

        let dec = decrypt_local_attachment_bytes(
            storage_id,
            Some(dek.as_slice()),
            &pga1,
            &StreamDecryptOptions {
                format: Some(LocalAttachmentFormat::Pga1),
                require_encrypted: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(dec, b"legacy pga1 bytes");

        // Downgrade from expected PGA2 to PGA1 must fail
        assert!(decrypt_local_attachment_bytes(
            storage_id,
            Some(dek.as_slice()),
            &pga1,
            &StreamDecryptOptions {
                format: Some(LocalAttachmentFormat::Pga2),
                require_encrypted: true,
                ..Default::default()
            },
        )
        .is_err());
    }
}
