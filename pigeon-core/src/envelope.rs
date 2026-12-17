//! Reliable text envelope protocol (`BEGIN PIGEON MESSAGE` / `END PIGEON MESSAGE`).
//!
//! Exact parity with `src/lib/envelope.ts`:
//! - Crockford Base32 8-char `random_msg_id`
//! - `split_message` with 76-column Base64 line wrapping and uppercase 8-char IEEE CRC32
//! - `max_raw_chunk_for_block_limit` and `split_message_for_network` budget solver
//! - `parse_blocks` tolerant of surrounding text & CRLF, detecting `bad-header`, `bad-base64`, `crc-mismatch`
//! - `reassemble_blocks` (alias `assemble`) preserving corrupt/duplicate/missing/inconsistent detection

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::crc32::crc32_hex;
use crate::pq::random_array;
use crate::CoreError;

/// Envelope opening marker.
pub const BEGIN: &str = "-----BEGIN PIGEON MESSAGE-----";
/// Envelope closing marker.
pub const END: &str = "-----END PIGEON MESSAGE-----";
/// Base64 payload line-wrap width.
pub const WRAP: usize = 76;
/// Default raw payload chunk size in bytes.
pub const DEFAULT_CHUNK_SIZE: usize = 1200;
/// Minimum raw payload chunk size in bytes.
pub const MIN_CHUNK_SIZE: usize = 64;
/// Upper bound on declared block count in untrusted envelope headers (prevents OOM DoS).
pub const MAX_ENVELOPE_BLOCKS: usize = 100_000;

/// Crockford Base32 alphabet (omits confusing `I`, `L`, `O`, `U`).
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Generate an 8-character Crockford Base32 message ID (~40 bits of entropy).
pub fn random_msg_id() -> Result<String, CoreError> {
    let raw = random_array::<8>()?;
    let mut out = String::with_capacity(8);
    for &b in raw.as_ref() {
        out.push(CROCKFORD[(b % 32) as usize] as char);
    }
    Ok(out)
}

fn wrap_lines(s: &str, width: usize) -> String {
    if s.is_empty() || width == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(s.len() + s.len() / width);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i > 0 {
            out.push('\n');
        }
        let end = (i + width).min(bytes.len());
        out.push_str(&s[i..end]);
        i = end;
    }
    out
}

fn is_valid_b64_chars(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut eq_count = 0usize;
    for &b in bytes {
        if b == b'=' {
            eq_count += 1;
            if eq_count > 2 {
                return false;
            }
        } else {
            if eq_count > 0 {
                return false;
            }
            if !(b.is_ascii_alphanumeric() || b == b'+' || b == b'/') {
                return false;
            }
        }
    }
    true
}

/// A single copy-pasteable text envelope block produced by [`split_message`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockDraft {
    pub index: usize,
    pub total: usize,
    pub msg_id: String,
    pub text: String,
}

/// Split binary ciphertext into numbered, CRC32-authenticated text envelope blocks.
///
/// Enforces the same [`MAX_ENVELOPE_BLOCKS`] (100,000) ceiling as [`parse_blocks`] and
/// [`reassemble_blocks`] so the sender never emits block counts the reader refuses.
pub fn split_message(
    binary: &[u8],
    chunk_size: Option<usize>,
    msg_id: Option<&str>,
) -> Result<Vec<BlockDraft>, CoreError> {
    let chunk_size = chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE).max(MIN_CHUNK_SIZE);
    let total = binary.len().div_ceil(chunk_size).max(1);
    if total > MAX_ENVELOPE_BLOCKS {
        return Err(CoreError::EnvelopeLimitExceeded(format!(
            "消息分块数（{total}）超过协议上限（{MAX_ENVELOPE_BLOCKS}）"
        )));
    }
    let msg_id = match msg_id {
        Some(id) => id.to_string(),
        None => random_msg_id()?,
    };
    let mut drafts = Vec::with_capacity(total);
    for i in 0..total {
        let start = i.saturating_mul(chunk_size);
        let end = start.saturating_add(chunk_size).min(binary.len());
        let chunk = if start <= binary.len() {
            &binary[start..end]
        } else {
            &[]
        };
        let crc = crc32_hex(chunk);
        let body = wrap_lines(&STANDARD.encode(chunk), WRAP);
        let text = format!(
            "{BEGIN}\nID: {msg_id}\nBLOCK: {}/{total}\nCRC: {crc}\n\n{body}\n{END}",
            i + 1
        );
        drafts.push(BlockDraft {
            index: i + 1,
            total,
            msg_id: msg_id.clone(),
            text,
        });
    }
    Ok(drafts)
}

/// Server-side block count / block byte / request body byte limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkBlockLimits {
    pub max_blocks: usize,
    pub max_block_bytes: usize,
    #[serde(default)]
    pub max_body_bytes: Option<usize>,
}

/// Compute the maximum raw payload bytes per block that still fits within `max_block_bytes`
/// after accounting for envelope headers/footers, Base64 4/3 expansion, and 76-col newlines.
pub fn max_raw_chunk_for_block_limit(max_block_bytes: usize) -> usize {
    let available_encoded = max_block_bytes.saturating_sub(180).max(256) as u128;
    let max_b64_chars = (available_encoded * (WRAP as u128)) / ((WRAP + 1) as u128);
    let raw = ((max_b64_chars / 4) * 3) as usize;
    raw.max(MIN_CHUNK_SIZE)
}

/// Automatically tune chunk size to fit server `max_blocks`, `max_block_bytes`, and optional `max_body_bytes`.
pub fn split_message_for_network(
    binary: &[u8],
    limits: NetworkBlockLimits,
    preferred_chunk_size: Option<usize>,
    msg_id: Option<&str>,
) -> Result<Vec<BlockDraft>, CoreError> {
    if limits.max_blocks == 0 || limits.max_block_bytes == 0 {
        return Err(CoreError::EnvelopeLimitExceeded(
            "invalid network block limits (maxBlocks/maxBlockBytes must be > 0)".into(),
        ));
    }
    let safe_max_chunk = max_raw_chunk_for_block_limit(limits.max_block_bytes);
    let min_needed_chunk = binary.len().max(1).div_ceil(limits.max_blocks.max(1));
    if min_needed_chunk > safe_max_chunk {
        return Err(CoreError::EnvelopeLimitExceeded(format!(
            "消息密文体积过大（{:.1} KB），超过服务端容量上限（最多 {} 块 × {} B）",
            (binary.len() as f64) / 1024.0,
            limits.max_blocks,
            limits.max_block_bytes
        )));
    }
    let mut chunk_size = preferred_chunk_size
        .unwrap_or(DEFAULT_CHUNK_SIZE)
        .max(MIN_CHUNK_SIZE)
        .min(safe_max_chunk);
    if chunk_size < min_needed_chunk {
        chunk_size = min_needed_chunk;
    }

    let stable_msg_id = match msg_id {
        Some(id) => id.to_string(),
        None => random_msg_id()?,
    };
    let mut drafts = split_message(binary, Some(chunk_size), Some(&stable_msg_id))?;

    // Defensive refinement: shrink chunk size if any serialized block exceeds max_block_bytes
    while drafts.iter().any(|d| d.text.len() > limits.max_block_bytes) && chunk_size > MIN_CHUNK_SIZE
    {
        chunk_size = chunk_size.saturating_sub(64).max(MIN_CHUNK_SIZE);
        drafts = split_message(binary, Some(chunk_size), Some(&stable_msg_id))?;
    }

    if drafts.iter().any(|d| d.text.len() > limits.max_block_bytes) {
        return Err(CoreError::EnvelopeLimitExceeded(format!(
            "单块编码长度超过服务端上限（{} B）",
            limits.max_block_bytes
        )));
    }
    if drafts.len() > limits.max_blocks {
        return Err(CoreError::EnvelopeLimitExceeded(format!(
            "消息分块数（{}）超过服务端上限（{}）",
            drafts.len(),
            limits.max_blocks
        )));
    }
    if let Some(max_body_bytes) = limits.max_body_bytes {
        if max_body_bytes > 0 {
            #[derive(Serialize)]
            struct BodyPayload<'a> {
                blocks: Vec<&'a str>,
            }
            let payload = BodyPayload {
                blocks: drafts.iter().map(|d| d.text.as_str()).collect(),
            };
            let json = serde_json::to_string(&payload)
                .map_err(|e| CoreError::Crypto(format!("serialize envelope body: {e}")))?;
            let json_bytes = json.len().saturating_add(512);
            if json_bytes > max_body_bytes {
                return Err(CoreError::EnvelopeLimitExceeded(format!(
                    "消息体编码后体积（{:.1} KB）超过服务端请求体上限（{:.0} KB）",
                    (json_bytes as f64) / 1024.0,
                    (max_body_bytes as f64) / 1024.0
                )));
            }
        }
    }
    Ok(drafts)
}

/// Reason a parsed envelope block failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockParseError {
    #[serde(rename = "bad-header")]
    BadHeader,
    #[serde(rename = "bad-base64")]
    BadBase64,
    #[serde(rename = "crc-mismatch")]
    CrcMismatch,
}

/// Result of parsing a single `BEGIN PIGEON MESSAGE` ... `END PIGEON MESSAGE` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBlock {
    pub msg_id: String,
    pub index: usize,
    pub total: usize,
    pub payload: Option<Vec<u8>>,
    pub ok: bool,
    pub error: Option<BlockParseError>,
    pub expected_crc: String,
    pub actual_crc: Option<String>,
}

/// Result of scanning arbitrary pasted text for envelope blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseResult {
    pub blocks: Vec<ParsedBlock>,
    pub garbage_count: usize,
}

/// Extract and validate all envelope blocks embedded in arbitrary text (CRLF- and noise-tolerant).
pub fn parse_blocks(text: &str) -> ParseResult {
    let mut blocks = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel_begin) = text[cursor..].find(BEGIN) {
        let after_begin = cursor + rel_begin + BEGIN.len();
        let Some(rel_end) = text[after_begin..].find(END) else {
            break;
        };
        let inner = text[after_begin..after_begin + rel_end].trim();
        blocks.push(parse_envelope(inner));
        cursor = after_begin + rel_end + END.len();
    }
    ParseResult {
        blocks,
        garbage_count: 0,
    }
}

fn parse_header_kv(line: &str) -> Option<(&str, &str)> {
    let (k, v) = line.split_once(':')?;
    let key = k.trim_end();
    if matches!(key, "ID" | "BLOCK" | "CRC") {
        let val = v.trim();
        if !val.is_empty() {
            return Some((key, val));
        }
    }
    None
}

fn parse_block_ratio(val: &str) -> Option<(usize, usize)> {
    let (a, b) = val.split_once('/')?;
    if a.is_empty() || b.is_empty() || !a.bytes().all(|c| c.is_ascii_digit()) || !b.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let idx = a.parse::<usize>().ok()?;
    let tot = b.parse::<usize>().ok()?;
    Some((idx, tot))
}

fn parse_envelope(inner: &str) -> ParsedBlock {
    let mut msg_id = String::new();
    let mut index = 0usize;
    let mut total = 0usize;
    let mut expected_crc = String::new();
    let mut header_ok = true;
    let mut payload_lines: Vec<&str> = Vec::new();

    let mut in_payload = false;
    for raw_line in inner.split('\n') {
        let line = raw_line.trim();
        if !in_payload {
            if line.is_empty() {
                if !msg_id.is_empty() && total > 0 {
                    in_payload = true;
                }
                continue;
            }
            if let Some((k, v)) = parse_header_kv(line) {
                match k {
                    "ID" => msg_id = v.to_string(),
                    "CRC" => expected_crc = v.to_ascii_uppercase(),
                    "BLOCK" => {
                        if let Some((idx, tot)) = parse_block_ratio(v) {
                            index = idx;
                            total = tot;
                        }
                    }
                    _ => {}
                }
                continue;
            }
            header_ok = false;
            continue;
        }
        if !line.is_empty() {
            payload_lines.push(line);
        }
    }

    if msg_id.is_empty()
        || total == 0
        || total > MAX_ENVELOPE_BLOCKS
        || index < 1
        || index > total
        || !header_ok
    {
        return ParsedBlock {
            msg_id,
            index,
            total,
            payload: None,
            ok: false,
            error: Some(BlockParseError::BadHeader),
            expected_crc,
            actual_crc: None,
        };
    }

    let b64: String = payload_lines.concat();
    if !is_valid_b64_chars(&b64) {
        return ParsedBlock {
            msg_id,
            index,
            total,
            payload: None,
            ok: false,
            error: Some(BlockParseError::BadBase64),
            expected_crc,
            actual_crc: None,
        };
    }

    let Ok(payload) = STANDARD.decode(&b64) else {
        return ParsedBlock {
            msg_id,
            index,
            total,
            payload: None,
            ok: false,
            error: Some(BlockParseError::BadBase64),
            expected_crc,
            actual_crc: None,
        };
    };

    let actual_crc = crc32_hex(&payload);
    if actual_crc != expected_crc {
        return ParsedBlock {
            msg_id,
            index,
            total,
            payload: None,
            ok: false,
            error: Some(BlockParseError::CrcMismatch),
            expected_crc,
            actual_crc: Some(actual_crc),
        };
    }

    ParsedBlock {
        msg_id,
        index,
        total,
        payload: Some(payload),
        ok: true,
        error: None,
        expected_crc,
        actual_crc: None,
    }
}

/// Reassembly status and reconstructed payload for a message's blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assembly {
    pub msg_id: String,
    pub total: usize,
    pub have: Vec<usize>,
    pub missing: Vec<usize>,
    pub corrupt: Vec<usize>,
    pub inconsistent: bool,
    pub complete: bool,
    pub binary: Option<Vec<u8>>,
}

/// Reassemble parsed blocks belonging to a message.
///
/// Preserves duplicate suppression (first valid copy wins), corrupt-block healing when a valid
/// retransmission is present, missing-block reporting, and `total` consistency checking.
pub fn reassemble_blocks(blocks: &[ParsedBlock]) -> Assembly {
    if blocks.is_empty() {
        return Assembly {
            msg_id: String::new(),
            total: 0,
            have: Vec::new(),
            missing: Vec::new(),
            corrupt: Vec::new(),
            inconsistent: true,
            complete: false,
            binary: None,
        };
    }

    let mut totals = BTreeSet::new();
    for b in blocks {
        totals.insert(b.total);
    }
    let total = totals.iter().copied().max().unwrap_or(0);
    let inconsistent = totals.len() != 1 || total == 0 || total > MAX_ENVELOPE_BLOCKS;
    let msg_id = blocks
        .iter()
        .find(|b| !b.msg_id.is_empty())
        .map(|b| b.msg_id.clone())
        .unwrap_or_default();

    let mut by_index: BTreeMap<usize, &[u8]> = BTreeMap::new();
    let mut corrupt_set: BTreeSet<usize> = BTreeSet::new();
    for b in blocks {
        if !b.ok {
            if b.index >= 1 && b.index <= total {
                corrupt_set.insert(b.index);
            }
            continue;
        }
        if let Some(payload) = b.payload.as_deref() {
            by_index.entry(b.index).or_insert(payload);
        }
    }

    for &idx in by_index.keys() {
        corrupt_set.remove(&idx);
    }

    let have: Vec<usize> = by_index.keys().copied().collect();
    let corrupt: Vec<usize> = corrupt_set.into_iter().collect();

    let mut missing = Vec::new();
    if total <= MAX_ENVELOPE_BLOCKS {
        for i in 1..=total {
            if !by_index.contains_key(&i) {
                missing.push(i);
            }
        }
    }

    let complete = !inconsistent && missing.is_empty() && corrupt.is_empty();
    let binary = if complete {
        let total_len: usize = (1..=total)
            .filter_map(|i| by_index.get(&i).map(|p| p.len()))
            .sum();
        let mut out = Vec::with_capacity(total_len);
        for i in 1..=total {
            if let Some(p) = by_index.get(&i) {
                out.extend_from_slice(p);
            }
        }
        Some(out)
    } else {
        None
    };

    Assembly {
        msg_id,
        total,
        have,
        missing,
        corrupt,
        inconsistent,
        complete,
        binary,
    }
}

/// Alias for [`reassemble_blocks`] matching TypeScript `assemble`.
pub fn assemble(blocks: &[ParsedBlock]) -> Assembly {
    reassemble_blocks(blocks)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 7 + 13) % 256) as u8).collect()
    }

    #[test]
    fn roundtrip_out_of_order_duplicates_and_empty() {
        let data = sample_bytes(2500);
        let drafts = split_message(&data, Some(1000), Some("TESTID01")).unwrap();
        assert_eq!(drafts.len(), 3);

        // Out-of-order + duplicate + surrounding noise
        let noisy = format!(
            "hello\r\n{}\r\nnoise\n{}\n{}\n{}\nbye",
            drafts[2].text, drafts[0].text, drafts[1].text, drafts[0].text
        );
        let parsed = parse_blocks(&noisy);
        assert_eq!(parsed.blocks.len(), 4);
        let asm = reassemble_blocks(&parsed.blocks);
        assert!(asm.complete);
        assert_eq!(asm.have, vec![1, 2, 3]);
        assert_eq!(asm.binary.as_deref(), Some(data.as_slice()));

        // Empty payload
        let empty_drafts = split_message(b"", None, Some("EMPTY001")).unwrap();
        assert_eq!(empty_drafts.len(), 1);
        let empty_asm = reassemble_blocks(&parse_blocks(&empty_drafts[0].text).blocks);
        assert!(empty_asm.complete);
        assert_eq!(empty_asm.binary.as_deref(), Some(&[][..]));
    }

    #[test]
    fn corrupt_missing_and_network_limits() {
        let data = sample_bytes(2500);
        let drafts = split_message(&data, Some(1000), Some("TESTID02")).unwrap();

        // Missing block 2
        let asm_missing = reassemble_blocks(
            &parse_blocks(&format!("{}\n{}", drafts[0].text, drafts[2].text)).blocks,
        );
        assert!(!asm_missing.complete);
        assert_eq!(asm_missing.missing, vec![2]);

        // Corrupt block 2 payload (flip first b64 char)
        let body_pos = drafts[1].text.find("\n\n").unwrap() + 2;
        let first_ch = drafts[1].text.as_bytes()[body_pos] as char;
        let repl = if first_ch == 'A' { 'B' } else { 'A' };
        let mut tampered = drafts[1].text.clone();
        tampered.replace_range(body_pos..body_pos + 1, &repl.to_string());
        let parsed = parse_blocks(&format!("{}\n{}\n{}", drafts[0].text, tampered, drafts[2].text));
        assert!(!parsed.blocks[1].ok);
        assert_eq!(parsed.blocks[1].error, Some(BlockParseError::CrcMismatch));
        let asm = reassemble_blocks(&parsed.blocks);
        assert!(!asm.complete);
        assert_eq!(asm.corrupt, vec![2]);

        // Tight 160-byte per-block cap must reject even 64B / 128B payloads (matches TS splitMessageForNetwork)
        let tight = NetworkBlockLimits {
            max_blocks: 8,
            max_block_bytes: 160,
            max_body_bytes: None,
        };
        assert!(split_message_for_network(&sample_bytes(64), tight, Some(64), Some("TIGHT001")).is_err());
        assert!(split_message_for_network(&sample_bytes(128), tight, Some(64), Some("TIGHT001")).is_err());

        // Sender enforces MAX_ENVELOPE_BLOCKS symmetrically with reader
        let too_many_payload = vec![0u8; (MAX_ENVELOPE_BLOCKS + 1) * MIN_CHUNK_SIZE];
        assert!(split_message(&too_many_payload, Some(MIN_CHUNK_SIZE), Some("LIMIT001")).is_err());

        // Huge untrusted total does not panic or OOM
        let dos_env = format!(
            "{BEGIN}\nID: DOS00001\nBLOCK: 1/999999999\nCRC: 00000000\n\n\n{END}"
        );
        let dos_parsed = parse_blocks(&dos_env);
        assert_eq!(dos_parsed.blocks[0].error, Some(BlockParseError::BadHeader));
        let dos_asm = reassemble_blocks(&dos_parsed.blocks);
        assert!(!dos_asm.complete);
        assert!(dos_asm.inconsistent);

        // Network auto-chunking
        let big = sample_bytes(80_000);
        let limits = NetworkBlockLimits {
            max_blocks: 20,
            max_block_bytes: 8000,
            max_body_bytes: Some(200_000),
        };
        let net_drafts =
            split_message_for_network(&big, limits, Some(1200), Some("NETID001")).unwrap();
        assert!(net_drafts.len() <= limits.max_blocks);
        assert!(net_drafts.iter().all(|d| d.text.len() <= limits.max_block_bytes));
        let joined = net_drafts
            .iter()
            .map(|d| d.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let asm_net = reassemble_blocks(&parse_blocks(&joined).blocks);
        assert!(asm_net.complete);
        assert_eq!(asm_net.binary.as_deref(), Some(big.as_slice()));
    }

    #[test]
    fn random_msg_id_crockford() {
        for _ in 0..50 {
            let id = random_msg_id().unwrap();
            assert_eq!(id.len(), 8);
            assert!(id.bytes().all(|b| CROCKFORD.contains(&b)));
        }
    }
}
