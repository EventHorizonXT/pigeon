//! Pure-Rust OpenPGP engine (`rPGP`) and Rust-resident unlocked private key session store.
//!
//! Wire-compatible with `src/lib/pgp.ts` (`openpgp.js` v6) and `pigeon-relay/src/auth.rs`:
//! - Curves: `curve25519` (v4 Ed25519 signing primary + X25519 encryption subkey) and
//!   `p256` (v4 NIST P-256 ECDSA signing primary + NIST P-256 ECDH encryption subkey)
//! - Key inspection & binary↔armored conversion (v4 40-hex & RFC 9580 v6 64-hex, rejecting
//!   private keys in public-key slots and matching `openpgp.js` v6 UserID parsing)
//! - Structured `PgpUnlockOutcome<T>` (`Ok` / `PassphraseMismatch` / `Corrupted`) preserving
//!   `P0-01` fail-closed separation between wrong passphrases and malformed/truncated/CRC-damaged,
//!   checksum-damaged, algebraically inconsistent, or subkey-stripped keys
//! - Single-recipient & multi-recipient OpenPGP encrypt+sign (Binary UTF-8 framing) and
//!   decrypt+verify (full backward compatibility for legacy `Text`/`Utf8` packets including lone
//!   `\r`), detached binary signatures, key revocation/expiration/flag enforcement, verified
//!   signer attribution, `peek_signer_key_id`, `PIGEON_CTX_V1`, and Safety Number v1
//! - Race-free, monotonic-generation `PgpSessionStore` with renderer-bound handshake,
//!   `session_rev` / `stage_seq` / `commit_token` ordering, in-flight stage slot reservation,
//!   opaque pending key handles, and Rust-resident zeroization on drop/lock/reset
//! - Memory ownership scope: unlocked secret key packets (`pgp::packet::SecretKey` / `SecretSubkey`)
//!   are zeroized in `UnlockedSecretKey::drop`; passphrases, dearmored binary key buffers, dearmor
//!   read chunks, decompressed message buffers, literal payload scratch buffers, and pending armored
//!   keys are wrapped in `Zeroizing`. `rPGP` password closures (`FnOnce() -> String`), intermediate
//!   allocator copies, caller-owned return values, Tauri IPC JSON, and WebView JS strings live
//!   outside Rust `Zeroizing`.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::io::{Cursor, Read};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use pgp::armor::{self, BlockType};
use pgp::composed::{
    Deserializable, Edata, Esk, Message, PlainSessionKey, SecretKeyParamsBuilder, SignedPublicKey,
    SignedPublicKeyParser, SignedPublicSubKey, SignedSecretKey, SignedSecretKeyParser,
    StandaloneSignature, SubkeyParamsBuilder,
};
use pgp::crypto::aead::AeadAlgorithm;
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{
    self, CompressedData, KeyFlags, LiteralData, OnePassSignature, OpsVersionSpecific, Packet,
    PacketParser, PublicKeyEncryptedSessionKey, Signature, SignatureType, SignatureVersion,
    SignatureVersionSpecific, SymEncryptedProtectedData,
};
use pgp::ser::Serialize as PgpSerialize;
use pgp::types::{
    EcdhPublicParams, EskType, Fingerprint, KeyId, KeyVersion, PlainSecretParams, PublicKeyTrait,
    PublicParams, S2kParams, SecretKeyTrait, SecretParams, SignedUser, StringToKey, Tag,
};
use pgp::{ArmorOptions, KeyType};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::bundle::{
    decode_strict_b64 as bundle_decode_strict_b64, json_exact_i64, json_exact_u32, normalize_fpr,
    trim_ecmascript_whitespace,
};
use crate::canonical_json::cmp_utf16;
use crate::pq::{random_array, sha256};
use crate::ram_seal::RamSealedSecret;
use crate::CoreError;

/// Context payload magic tag matching `PGP_CTX_MAGIC` in `src/lib/pgp.ts`.
pub const PGP_CTX_MAGIC: &str = "PIGEON_CTX_V1";
/// Opaque prefix for Rust-resident pending armored private key handles (native IPC never exposes usable armor).
pub const PENDING_KEY_HANDLE_PREFIX: &str = "__PIGEON_PGP_HANDLE__:";
/// Non-secret sentinel representing the identity private key persisted in local native SQLite.
pub const STORED_KEY_SENTINEL: &str = "__PIGEON_PGP_STORED__";
/// Maximum accepted UTF-8 byte length of an ASCII-armored OpenPGP key block (2 MiB).
pub const MAX_PGP_ARMOR_BYTES: usize = 2 * 1024 * 1024;
/// Maximum accepted raw binary OpenPGP key byte length (2 MiB).
pub const MAX_PGP_BINARY_KEY_BYTES: usize = 2 * 1024 * 1024;
/// Maximum accepted plaintext UTF-8 byte length for OpenPGP encryption (24 MiB, ensuring ciphertext <= 32 MiB).
pub const MAX_PGP_PLAINTEXT_BYTES: usize = 24 * 1024 * 1024;
/// Maximum accepted binary OpenPGP encrypted/signed message size (32 MiB).
pub const MAX_PGP_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum accepted binary detached OpenPGP signature size (256 KiB).
pub const MAX_PGP_SIGNATURE_BYTES: usize = 256 * 1024;
/// Maximum recipients accepted in a single multi-recipient encryption call.
pub const MAX_PGP_RECIPIENTS: usize = 256;
/// Maximum concurrent uncommitted staged private key handles (including in-flight decrypts) held by [`PgpSessionStore`].
pub const MAX_STAGED_KEYS: usize = 32;
/// Maximum concurrent pending armored private keys held behind opaque handles in [`PgpSessionStore`].
pub const MAX_PENDING_KEYS: usize = 64;
/// Maximum UTF-8 byte length of an OpenPGP User ID string (matching `openpgp.js` default).
pub const MAX_PGP_USER_ID_BYTES: usize = 5120;
/// Maximum UTF-8 byte length of a passphrase passed to OpenPGP S2K.
pub const MAX_PGP_PASSPHRASE_BYTES: usize = 64 * 1024;
const MAX_DECOMPRESS_DEPTH: usize = 2;
const MAX_DECOMPRESS_TOTAL_BYTES: usize = MAX_PGP_MESSAGE_BYTES * 2;
const MAX_DECOMPRESS_RATIO: usize = 64;
const MIN_DECOMPRESS_FLOOR_BYTES: usize = 1024 * 1024;
const MAX_NESTED_SIG_DEPTH: usize = 16;
const MIN_ARGON2_M_ENC: u8 = 3;
const MAX_ARGON2_M_ENC: u8 = 18; // 2^18 KiB = 256 MiB mobile safety ceiling
const MAX_ARGON2_T: u8 = 16;
const MAX_ARGON2_P: u8 = 16;
const MAX_JS_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const MIN_JS_SAFE_INTEGER: i64 = -9_007_199_254_740_991;

type UnwrappedMessage = (LiteralData, Vec<(Signature, Option<OnePassSignature>)>);

/// Encode raw bytes as strict canonical standard Base64 (with padding, no whitespace).
pub fn encode_b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Decode strict canonical standard Base64 (rejecting whitespace, missing padding, or non-zero trailing bits).
pub fn decode_strict_b64(raw: &str, label: &'static str) -> Result<Vec<u8>, CoreError> {
    bundle_decode_strict_b64(raw, label)
}

/// Decode strict canonical standard Base64 after enforcing an encoded-length preflight bound BEFORE allocation.
pub fn decode_strict_b64_bounded(
    raw: &str,
    label: &'static str,
    max_decoded_bytes: usize,
) -> Result<Vec<u8>, CoreError> {
    let max_b64_len = max_decoded_bytes.div_ceil(3).saturating_mul(4);
    if raw.len() > max_b64_len {
        return Err(CoreError::InvalidInput(format!(
            "{label} exceeds maximum size ({max_decoded_bytes} bytes)"
        )));
    }
    let decoded = bundle_decode_strict_b64(raw, label)?;
    if decoded.len() > max_decoded_bytes {
        return Err(CoreError::InvalidInput(format!(
            "{label} exceeds maximum size ({max_decoded_bytes} bytes)"
        )));
    }
    Ok(decoded)
}

/// Supported elliptic-curve profiles for OpenPGP identity generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CurveId {
    #[serde(rename = "curve25519")]
    Curve25519,
    #[serde(rename = "p256")]
    P256,
}

/// Generated OpenPGP identity keypair (ASCII armored or opaque handle over native IPC).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedKey {
    pub public_key: String,
    pub private_key: String,
    pub fingerprint: String,
}

impl fmt::Debug for GeneratedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedKey")
            .field("fingerprint", &self.fingerprint)
            .field("public_key_len", &self.public_key.len())
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

/// Public OpenPGP key metadata extracted by [`inspect_public_key`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyInfo {
    pub fingerprint: String,
    pub name: String,
    pub email: String,
    pub key_id: String,
}

/// Imported OpenPGP identity metadata returned by [`import_identity`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedIdentity {
    pub public_key: String,
    pub private_key: String,
    pub fingerprint: String,
    pub name: String,
    pub email: String,
    pub has_passphrase: bool,
}

impl fmt::Debug for ImportedIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportedIdentity")
            .field("fingerprint", &self.fingerprint)
            .field("name", &self.name)
            .field("email", &self.email)
            .field("has_passphrase", &self.has_passphrase)
            .field("public_key_len", &self.public_key.len())
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

/// Decrypted OpenPGP message payload and signature verification status.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptResult {
    pub text: String,
    pub signature_ok: bool,
    pub signer_key_id: Option<String>,
}

impl fmt::Debug for DecryptResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptResult")
            .field("text", &"[REDACTED]")
            .field("signature_ok", &self.signature_ok)
            .field("signer_key_id", &self.signer_key_id)
            .finish()
    }
}

/// Structured context payload embedded in classic PGP messages (`PIGEON_CTX_V1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PgpMessageContext {
    pub v: u32,
    pub magic: String,
    pub text: String,
    pub ts: i64,
    pub from: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub room_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub msg_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipients: Option<Vec<String>>,
}

/// Result of decoding a plaintext message that may contain a `PIGEON_CTX_V1` JSON envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedPgpContext {
    pub text: String,
    pub ctx: Option<PgpMessageContext>,
}

/// Structured outcome distinguishing valid unlock, wrong passphrase, and corrupted/malformed key data (`P0-01`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PgpUnlockOutcome<T> {
    Ok { value: T },
    PassphraseMismatch { reason: String },
    Corrupted { reason: String },
}

impl<T> fmt::Debug for PgpUnlockOutcome<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok { .. } => f
                .debug_struct("PgpUnlockOutcome::Ok")
                .field("value", &"[REDACTED]")
                .finish(),
            Self::PassphraseMismatch { reason } => f
                .debug_struct("PgpUnlockOutcome::PassphraseMismatch")
                .field("reason", reason)
                .finish(),
            Self::Corrupted { reason } => f
                .debug_struct("PgpUnlockOutcome::Corrupted")
                .field("reason", reason)
                .finish(),
        }
    }
}

/// Handshake result returned by [`PgpSessionStore::init_session`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInitResult {
    pub renderer_id: String,
    pub floor: u64,
    pub session_rev: u64,
}

/// Authoritative commit metadata returned by [`PgpSessionStore::commit_staged`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitResult {
    pub fingerprint: String,
    pub session_rev: u64,
}

/// Authoritative lock metadata returned by [`PgpSessionStore::lock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockResult {
    pub floor: u64,
    pub session_rev: u64,
}

/// Opaque metadata for a staged (unlocked, uncommitted) private key inside [`PgpSessionStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagedKeyInfo {
    pub handle_id: String,
    pub fingerprint: String,
    pub lock_gen: u64,
    pub stage_seq: u64,
}

/// Non-secret status snapshot of [`PgpSessionStore`] (for diagnostics and tests; never exposes key bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PgpSessionStatus {
    pub unlocked: bool,
    pub fingerprint: Option<String>,
    pub min_valid_gen: u64,
    pub session_rev: u64,
    pub staged_count: usize,
    pub pending_key_count: usize,
    pub active_renderer_id: Option<String>,
}

/// In-memory unlocked OpenPGP secret key (primary + all subkeys unlocked, zeroized on drop).
#[derive(Clone)]
pub struct UnlockedSecretKey {
    inner: SignedSecretKey,
    fingerprint: String,
}

impl UnlockedSecretKey {
    /// Lowercase hex fingerprint (40-hex for v4, 64-hex for v6).
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Uppercase 16-hex OpenPGP key ID of the primary key.
    pub fn key_id(&self) -> String {
        format_key_id(&self.inner.primary_key.key_id())
    }

    /// Serialize this unlocked secret key into an ephemeral RAM-sealed blob (`RamSealedSecret`)
    /// bound to `aad`, immediately zeroizing the plaintext serialization and dropping `self`.
    fn into_ram_sealed(self, aad: &[u8]) -> Result<(Arc<RamSealedSecret>, String), CoreError> {
        let fingerprint = self.fingerprint.clone();
        let raw_bytes = Zeroizing::new(
            self.inner
                .to_bytes()
                .map_err(|e| CoreError::Crypto(format!("serialize unlocked secret key: {e}")))?,
        );
        let sealed = RamSealedSecret::seal(raw_bytes.as_slice(), aad)?;
        drop(raw_bytes);
        drop(self);
        Ok((Arc::new(sealed), fingerprint))
    }

    /// Temporarily unseal `sealed` into a short-lived `UnlockedSecretKey`, run `f`, and
    /// unconditionally zeroize both the key and serialized plaintext buffer before returning.
    fn open_from_ram_sealed<T, F>(
        sealed: &RamSealedSecret,
        fingerprint: &str,
        f: F,
    ) -> Result<T, CoreError>
    where
        F: FnOnce(&UnlockedSecretKey) -> Result<T, CoreError>,
    {
        sealed.open_with(|plain| {
            let sk = parse_secret_key_from_bytes_strict(plain).map_err(CoreError::InvalidKey)?;
            let unlocked = UnlockedSecretKey {
                inner: sk,
                fingerprint: fingerprint.to_string(),
            };
            f(&unlocked)
        })
    }
}

impl Drop for UnlockedSecretKey {
    fn drop(&mut self) {
        self.inner.primary_key.zeroize();
        for sub in &mut self.inner.secret_subkeys {
            sub.key.zeroize();
        }
    }
}

impl fmt::Debug for UnlockedSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedSecretKey")
            .field("fingerprint", &self.fingerprint)
            .field("subkey_count", &self.inner.secret_subkeys.len())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

// ---------- Internal parsing, formatting, and validation helpers ----------

/// Zero-copy ASCII case-insensitive substring check.
fn contains_ascii_case_insensitive(haystack: &str, needle_ascii: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_ascii.as_bytes();
    if n.is_empty() {
        return true;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn format_fingerprint(fp: &Fingerprint) -> Result<String, CoreError> {
    let hex_str = hex::encode(fp.as_bytes()).to_ascii_lowercase();
    if hex_str.len() != 40 && hex_str.len() != 64 {
        return Err(CoreError::InvalidKey(format!(
            "unsupported OpenPGP fingerprint length: {} hex chars",
            hex_str.len()
        )));
    }
    Ok(hex_str)
}

fn format_key_id(kid: &KeyId) -> String {
    hex::encode(kid.as_ref()).to_ascii_uppercase()
}

fn key_id_from_fingerprint(fp: &Fingerprint) -> Option<String> {
    let bytes = fp.as_bytes();
    match fp {
        Fingerprint::V4(_) if bytes.len() >= 8 => {
            Some(hex::encode(&bytes[bytes.len() - 8..]).to_ascii_uppercase())
        }
        Fingerprint::V6(_) if bytes.len() >= 8 => {
            Some(hex::encode(&bytes[..8]).to_ascii_uppercase())
        }
        _ => None,
    }
}

fn format_user_id(name: &str, email: &str) -> Result<String, CoreError> {
    let mut parts = Vec::with_capacity(2);
    if !name.is_empty() {
        parts.push(name.to_string());
    }
    if !email.is_empty() {
        parts.push(format!("<{email}>"));
    }
    let out = parts.join(" ");
    if out.len() > MAX_PGP_USER_ID_BYTES {
        return Err(CoreError::InvalidInput(format!(
            "User ID exceeds maximum length ({MAX_PGP_USER_ID_BYTES} bytes)"
        )));
    }
    Ok(out)
}

/// Exact parity with `openpgp.js` v6 `UserIDPacket.prototype.read`:
/// `const isEmail = s => /^[^\s@]+@[^\s@]+$/.test(s)`.
fn is_openpgp_email(s: &str) -> bool {
    let mut parts = s.split('@');
    let Some(local) = parts.next() else {
        return false;
    };
    let Some(domain) = parts.next() else {
        return false;
    };
    if parts.next().is_some() || local.is_empty() || domain.is_empty() {
        return false;
    }
    !local.chars().any(crate::bundle::is_ecmascript_whitespace)
        && !domain.chars().any(crate::bundle::is_ecmascript_whitespace)
}

/// Parse OpenPGP User ID (`name`, `email`).
/// Keeps `openpgp.js` v6 semantics for `Name (Comment) <email>` and bare `user@example.com`,
/// while also preserving no-email nicknames (e.g. `"小明"`, `"Alice (phone)"`) instead of returning empty strings.
fn parse_user_id(raw: &str) -> (String, String) {
    match (raw.find('<'), raw.rfind('>')) {
        (Some(lt), Some(gt)) if gt > lt => {
            let inside = &raw[lt + 1..gt];
            if is_openpgp_email(inside) {
                let email = inside.to_string();
                let before = trim_ecmascript_whitespace(&raw[..lt]);
                let name = match (before.find('('), before.rfind(')')) {
                    (Some(lp), Some(rp)) if rp > lp => {
                        trim_ecmascript_whitespace(&before[..lp]).to_string()
                    }
                    _ => before.to_string(),
                };
                return (name, email);
            }
        }
        _ => {}
    }
    let trimmed = trim_ecmascript_whitespace(raw);
    if trimmed.is_empty() {
        return (String::new(), String::new());
    }
    if is_openpgp_email(trimmed) {
        return (String::new(), trimmed.to_string());
    }
    if trimmed.ends_with(')') {
        if let Some(lp) = trimmed.find('(') {
            let before = trim_ecmascript_whitespace(&trimmed[..lp]);
            if !before.is_empty() {
                return (before.to_string(), String::new());
            }
        }
    }
    (trimmed.to_string(), String::new())
}

fn extract_first_user_id(users: &[SignedUser]) -> (String, String) {
    let Some(first) = users.first() else {
        return (String::new(), String::new());
    };
    let raw = String::from_utf8_lossy(first.id.id());
    parse_user_id(&raw)
}

/// Strictly parse ONE single ASCII-armored OpenPGP block with whitespace-only before/after,
/// rejecting trailing non-whitespace junk, concatenated armor blocks, header/footer mismatch,
/// and corrupted CRC-24 checksums.
fn dearmor_strict(
    armored: &str,
    expected_block: BlockType,
    max_decoded_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if armored.len() > MAX_PGP_ARMOR_BYTES {
        return Err("ASCII Armor 数据超过长度上限".to_string());
    }
    let trimmed = trim_ecmascript_whitespace(armored);
    if trimmed.is_empty() {
        return Err("ASCII Armor 数据为空".to_string());
    }

    let expected_header = format!("-----BEGIN {expected_block}-----");
    let expected_footer = format!("-----END {expected_block}-----");
    let Some(after_header) = trimmed.strip_prefix(&expected_header) else {
        return Err(format!(
            "ASCII Armor 头部不匹配或含前置非空白内容（预期 {expected_header}）"
        ));
    };
    if !after_header.starts_with('\n') && !after_header.starts_with("\r\n") {
        return Err("ASCII Armor 头部行尾包含非法附加字符".to_string());
    }
    if after_header.contains("-----BEGIN ") {
        return Err("检测到多个拼接的 ASCII Armor 块，请仅提供单个密钥".to_string());
    }
    let Some(footer_pos) = after_header.find(&expected_footer) else {
        return Err(format!("ASCII Armor 缺少匹配的尾部标记 ({expected_footer})"));
    };
    // Ensure the footer starts on its own line
    if footer_pos > 0 && after_header.as_bytes()[footer_pos - 1] != b'\n' {
        return Err("ASCII Armor 尾部标记前缺少换行符".to_string());
    }
    let after_footer = &after_header[footer_pos + expected_footer.len()..];
    if !trim_ecmascript_whitespace(after_footer).is_empty() {
        return Err("ASCII Armor 尾部后存在非法附加内容".to_string());
    }

    let mut dearmor = armor::Dearmor::new(Cursor::new(trimmed.as_bytes()));
    dearmor
        .read_header()
        .map_err(|e| format!("无法解析 ASCII Armor 头部: {e}"))?;
    if dearmor.typ != Some(expected_block) {
        return Err(format!(
            "ASCII Armor 类型不匹配：预期 {expected_block}，实际 {:?}",
            dearmor.typ
        ));
    }
    let mut decoded = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let n = dearmor
            .read(chunk.as_mut())
            .map_err(|e| format!("ASCII Armor 解码或 CRC-24 校验失败: {e}"))?;
        if n == 0 {
            break;
        }
        if decoded.len().saturating_add(n) > max_decoded_bytes {
            return Err("解码后的 OpenPGP 数据超过长度上限".to_string());
        }
        decoded.extend_from_slice(&chunk[..n]);
    }
    if decoded.is_empty() {
        return Err("ASCII Armor 主体为空".to_string());
    }
    Ok(decoded)
}

/// Strictly walk raw OpenPGP packet frames (`(tag_id, body_slice)`), rejecting reserved tag 0,
/// truncated headers, partial-length or old-format indeterminate-length key packets, or trailing unframed bytes.
fn walk_raw_key_packets(bytes: &[u8]) -> Result<Vec<(u8, &[u8])>, String> {
    let mut pos = 0usize;
    let mut frames = Vec::new();
    while pos < bytes.len() {
        let first = bytes[pos];
        if (first & 0x80) == 0 {
            return Err("OpenPGP 数据包头标记位无效".to_string());
        }
        pos += 1;
        let (tag_id, body_len) = if (first & 0x40) != 0 {
            // New packet format (RFC 4880/9580 §4.2.2)
            let tag = first & 0x3F;
            if pos >= bytes.len() {
                return Err("OpenPGP 新格式包长度被截断".to_string());
            }
            let b0 = bytes[pos];
            pos += 1;
            let len = if b0 < 192 {
                usize::from(b0)
            } else if b0 <= 223 {
                if pos >= bytes.len() {
                    return Err("OpenPGP 两字节包长度被截断".to_string());
                }
                let b1 = bytes[pos];
                pos += 1;
                ((usize::from(b0) - 192) << 8) + usize::from(b1) + 192
            } else if b0 == 255 {
                if pos + 4 > bytes.len() {
                    return Err("OpenPGP 五字节包长度被截断".to_string());
                }
                let l = u32::from_be_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]) as usize;
                pos += 4;
                l
            } else {
                return Err("密钥包不支持分片长度编码".to_string());
            };
            (tag, len)
        } else {
            // Old packet format (RFC 4880 §4.2.1)
            let tag = (first >> 2) & 0x0F;
            let len_type = first & 0x03;
            let len = match len_type {
                0 => {
                    if pos >= bytes.len() {
                        return Err("OpenPGP 旧格式一字节包长度被截断".to_string());
                    }
                    let l = usize::from(bytes[pos]);
                    pos += 1;
                    l
                }
                1 => {
                    if pos + 2 > bytes.len() {
                        return Err("OpenPGP 旧格式两字节包长度被截断".to_string());
                    }
                    let l = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
                    pos += 2;
                    l
                }
                2 => {
                    if pos + 4 > bytes.len() {
                        return Err("OpenPGP 旧格式四字节包长度被截断".to_string());
                    }
                    let l = u32::from_be_bytes([
                        bytes[pos],
                        bytes[pos + 1],
                        bytes[pos + 2],
                        bytes[pos + 3],
                    ]) as usize;
                    pos += 4;
                    l
                }
                _ => return Err("密钥包不支持不定长旧格式编码".to_string()),
            };
            (tag, len)
        };

        if tag_id == 0 {
            return Err("OpenPGP 数据包标签 0 为保留值，禁止出现在密钥流中".to_string());
        }

        let end = pos
            .checked_add(body_len)
            .ok_or_else(|| "OpenPGP 数据包长度溢出".to_string())?;
        if end > bytes.len() {
            return Err("OpenPGP 数据包主体被截断".to_string());
        }
        // Skip Marker packet (tag 10) consistently with parse_packets_strict
        if tag_id != u8::from(Tag::Marker) {
            frames.push((tag_id, &bytes[pos..end]));
        }
        pos = end;
    }
    Ok(frames)
}

/// Strictly parse ALL packets from raw OpenPGP bytes, failing on ANY malformed or truncated packet
/// (unlike rPGP's default `Deserializable::from_bytes`, which skips `PacketIncomplete`).
fn parse_packets_strict(bytes: &[u8]) -> Result<Vec<Packet>, String> {
    if bytes.is_empty() {
        return Err("OpenPGP 二进制数据为空".to_string());
    }
    let mut packets = Vec::new();
    for item in PacketParser::new(Cursor::new(bytes)) {
        match item {
            Ok(Packet::Marker(_)) => {}
            Ok(pkt) => packets.push(pkt),
            Err(e) => return Err(format!("OpenPGP 数据包损坏或被截断: {e}")),
        }
    }
    if packets.is_empty() {
        return Err("未找到有效的 OpenPGP 数据包".to_string());
    }
    Ok(packets)
}

/// Verify raw v3/v4 16-bit additive checksum AND exact packet-body consumption on every
/// unprotected (`S2kUsage::Unprotected`) `SecretKey` and `SecretSubkey` packet (`A05`).
fn verify_unprotected_secret_packets_raw(
    frames: &[(u8, &[u8])],
    packets: &[Packet],
) -> Result<(), String> {
    if frames.len() != packets.len() {
        return Err("OpenPGP 私钥数据包帧数与解析结果不一致".to_string());
    }
    for (&(tag_id, raw_body), pkt) in frames.iter().zip(packets.iter()) {
        match pkt {
            Packet::SecretKey(sk) => {
                if tag_id != u8::from(Tag::SecretKey) {
                    return Err("OpenPGP 主私钥包标签不匹配".to_string());
                }
                if let SecretParams::Plain(plain) = sk.secret_params() {
                    let pub_bytes = sk
                        .public_key()
                        .to_bytes()
                        .map_err(|e| format!("序列化主公钥字段失败: {e}"))?;
                    verify_raw_plain_secret_tail(
                        raw_body,
                        &pub_bytes,
                        plain,
                        sk.version(),
                        "主私钥",
                    )?;
                }
            }
            Packet::SecretSubkey(sub) => {
                if tag_id != u8::from(Tag::SecretSubkey) {
                    return Err("OpenPGP 子私钥包标签不匹配".to_string());
                }
                if let SecretParams::Plain(plain) = sub.secret_params() {
                    let pub_bytes = sub
                        .public_key()
                        .to_bytes()
                        .map_err(|e| format!("序列化子公钥字段失败: {e}"))?;
                    verify_raw_plain_secret_tail(
                        raw_body,
                        &pub_bytes,
                        plain,
                        sub.version(),
                        "子私钥",
                    )?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn verify_raw_plain_secret_tail(
    raw_body: &[u8],
    pub_bytes: &[u8],
    plain: &PlainSecretParams,
    version: KeyVersion,
    label: &str,
) -> Result<(), String> {
    let Some(secret_slice) = raw_body.strip_prefix(pub_bytes) else {
        return Err(format!("{label}包公钥前缀与原始字节不一致"));
    };
    if secret_slice.first() != Some(&0x00) {
        return Err(format!("未加密{label}包的 S2K 标记字节无效"));
    }
    let mut expected = Zeroizing::new(Vec::new());
    plain
        .to_writer(&mut *expected, version)
        .map_err(|e| format!("计算未加密{label}规范字节与校验和失败: {e}"))?;
    if secret_slice.len() != expected.len() {
        return Err(format!(
            "未加密{label}包长度非法或含多余尾部字节（预期 {}，实际 {}）",
            expected.len(),
            secret_slice.len()
        ));
    }
    if version == KeyVersion::V3 || version == KeyVersion::V4 {
        if secret_slice.len() < 3 {
            return Err(format!("未加密 v4 {label}包缺少 16 位校验和"));
        }
        let body_part = &secret_slice[1..secret_slice.len() - 2];
        let stored_cksum = u16::from_be_bytes([
            secret_slice[secret_slice.len() - 2],
            secret_slice[secret_slice.len() - 1],
        ]);
        let computed_cksum: u16 = body_part
            .iter()
            .fold(0u16, |acc, &b| acc.wrapping_add(u16::from(b)));
        if stored_cksum != computed_cksum {
            return Err(format!("未加密 v4 {label}包 16 位校验和不匹配，私钥数据已损坏"));
        }
    }
    if !bool::from(secret_slice.ct_eq(expected.as_slice())) {
        return Err(format!("未加密{label}包原始秘密字段与校验和不匹配"));
    }
    Ok(())
}

fn parse_public_key_from_bytes_strict(bytes: &[u8]) -> Result<SignedPublicKey, CoreError> {
    if bytes.is_empty() || bytes.len() > MAX_PGP_BINARY_KEY_BYTES {
        return Err(CoreError::InvalidKey(
            "OpenPGP 公钥数据为空或超过长度上限".into(),
        ));
    }
    let frames = walk_raw_key_packets(bytes).map_err(CoreError::InvalidKey)?;
    if frames.is_empty() {
        return Err(CoreError::InvalidKey(
            "未找到有效的 OpenPGP 公钥数据包".into(),
        ));
    }
    if frames
        .iter()
        .any(|(t, _)| *t == u8::from(Tag::SecretKey) || *t == u8::from(Tag::SecretSubkey))
    {
        return Err(CoreError::InvalidKey("检测到私钥数据包，请仅提供公钥".into()));
    }
    if frames.first().map(|(t, _)| *t) != Some(u8::from(Tag::PublicKey)) {
        return Err(CoreError::InvalidKey("首包不是 OpenPGP 公钥包".into()));
    }
    if frames
        .iter()
        .filter(|(t, _)| *t == u8::from(Tag::PublicKey))
        .count()
        != 1
    {
        return Err(CoreError::InvalidKey(
            "检测到多个 OpenPGP 公钥块，请仅提供单个公钥".into(),
        ));
    }
    let packets = parse_packets_strict(bytes).map_err(CoreError::InvalidKey)?;
    if frames.len() != packets.len() {
        return Err(CoreError::InvalidKey(
            "OpenPGP 公钥数据包帧数与解析结果不一致".into(),
        ));
    }
    if packets
        .iter()
        .any(|p| matches!(p, Packet::SecretKey(_) | Packet::SecretSubkey(_)))
    {
        return Err(CoreError::InvalidKey("检测到私钥数据包，请仅提供公钥".into()));
    }
    if !matches!(packets.first(), Some(Packet::PublicKey(_))) {
        return Err(CoreError::InvalidKey("首包不是 OpenPGP 公钥包".into()));
    }
    if packets
        .iter()
        .filter(|p| matches!(p, Packet::PublicKey(_)))
        .count()
        != 1
    {
        return Err(CoreError::InvalidKey(
            "检测到多个 OpenPGP 公钥块，请仅提供单个公钥".into(),
        ));
    }
    let iter = packets.into_iter().map(Ok).peekable();
    let mut parser = SignedPublicKeyParser::from_packets(iter);
    let key = parser
        .next()
        .ok_or_else(|| CoreError::InvalidKey("未解析到 OpenPGP 公钥".into()))?
        .map_err(|e| CoreError::InvalidKey(format!("解析 OpenPGP 公钥失败: {e}")))?;
    if parser.into_inner().next().is_some() {
        return Err(CoreError::InvalidKey(
            "检测到多余或未消费的 OpenPGP 数据包，请仅提供单个公钥".into(),
        ));
    }
    let _ = format_fingerprint(&key.fingerprint())?;
    Ok(key)
}

fn parse_public_key_armored_strict(armored: &str) -> Result<SignedPublicKey, CoreError> {
    if armored.len() > MAX_PGP_ARMOR_BYTES {
        return Err(CoreError::InvalidKey("ASCII Armor 数据超过长度上限".into()));
    }
    if contains_ascii_case_insensitive(armored, "begin pgp private key block") {
        return Err(CoreError::InvalidKey("检测到私钥块，请仅提供公钥".into()));
    }
    let bytes = dearmor_strict(armored, BlockType::PublicKey, MAX_PGP_BINARY_KEY_BYTES)
        .map_err(CoreError::InvalidKey)?;
    parse_public_key_from_bytes_strict(&bytes)
}

fn parse_secret_key_from_bytes_strict(bytes: &[u8]) -> Result<SignedSecretKey, String> {
    if bytes.is_empty() || bytes.len() > MAX_PGP_BINARY_KEY_BYTES {
        return Err("OpenPGP 私钥数据为空或超过长度上限".to_string());
    }
    let frames = walk_raw_key_packets(bytes)?;
    if frames.is_empty() {
        return Err("未找到有效的 OpenPGP 私钥数据包".to_string());
    }
    // R4-P1-01: Reject any primary PublicKey packet (tag 6) and require strictly one SecretKey (tag 5)
    // before invoking SignedSecretKeyParser, because rPGP's key_parser skips non-secret packets on next().
    if frames.iter().any(|(t, _)| *t == u8::from(Tag::PublicKey)) {
        return Err("检测到公钥数据包，请仅提供单个私钥".to_string());
    }
    if frames.first().map(|(t, _)| *t) != Some(u8::from(Tag::SecretKey)) {
        return Err("首包不是 OpenPGP 私钥包".to_string());
    }
    if frames
        .iter()
        .filter(|(t, _)| *t == u8::from(Tag::SecretKey))
        .count()
        != 1
    {
        return Err("检测到多个 OpenPGP 私钥块，请仅提供单个私钥".to_string());
    }
    let packets = parse_packets_strict(bytes)?;
    if packets.iter().any(|p| matches!(p, Packet::PublicKey(_))) {
        return Err("检测到公钥数据包，请仅提供单个私钥".to_string());
    }
    if !matches!(packets.first(), Some(Packet::SecretKey(_))) {
        return Err("首包不是 OpenPGP 私钥包".to_string());
    }
    if packets
        .iter()
        .filter(|p| matches!(p, Packet::SecretKey(_)))
        .count()
        != 1
    {
        return Err("检测到多个 OpenPGP 私钥块，请仅提供单个私钥".to_string());
    }
    // A05: Verify raw 16-bit additive checksum & exact framing on unprotected secret packets
    verify_unprotected_secret_packets_raw(&frames, &packets)?;

    let iter = packets.into_iter().map(Ok).peekable();
    let mut parser = SignedSecretKeyParser::from_packets(iter);
    let key = parser
        .next()
        .ok_or_else(|| "未解析到 OpenPGP 私钥".to_string())?
        .map_err(|e| format!("解析 OpenPGP 私钥失败: {e}"))?;
    if parser.into_inner().next().is_some() {
        return Err("检测到多余或未消费的 OpenPGP 数据包，请仅提供单个私钥".to_string());
    }
    format_fingerprint(&key.fingerprint()).map_err(|e| e.to_string())?;
    Ok(key)
}

fn parse_secret_key_armored_strict(armored: &str) -> Result<SignedSecretKey, String> {
    if armored.len() > MAX_PGP_ARMOR_BYTES {
        return Err("ASCII Armor 数据超过长度上限".to_string());
    }
    if contains_ascii_case_insensitive(armored, "begin pgp public key block") {
        return Err("检测到公钥块，请提供私钥".to_string());
    }
    let bytes = dearmor_strict(armored, BlockType::PrivateKey, MAX_PGP_BINARY_KEY_BYTES)?;
    parse_secret_key_from_bytes_strict(&bytes)
}

fn signed_public_key_from_secret(sk: &SignedSecretKey) -> SignedPublicKey {
    let mut public_subkeys = sk.public_subkeys.clone();
    for sub in &sk.secret_subkeys {
        public_subkeys.push(SignedPublicSubKey::new(
            sub.key.public_key(),
            sub.signatures.clone(),
        ));
    }
    SignedPublicKey::new(
        sk.primary_key.public_key(),
        sk.details.clone(),
        public_subkeys,
    )
}

fn is_secret_key_encrypted(sk: &SignedSecretKey) -> bool {
    matches!(sk.primary_key.secret_params(), SecretParams::Encrypted(_))
        || sk
            .secret_subkeys
            .iter()
            .any(|s| matches!(s.key.secret_params(), SecretParams::Encrypted(_)))
}

/// Algorithm-specific plaintext secret-material byte-length bounds `(min, max)` BEFORE
/// S2K checksum/AEAD tag overhead (`A06`), so shortened/padded encrypted secret packets
/// are classified as `Corrupted` BEFORE attempting unlock or empty-passphrase checks.
fn secret_material_plain_len_bounds(
    alg: PublicKeyAlgorithm,
    public_params: &PublicParams,
) -> Result<(usize, usize), String> {
    match alg {
        PublicKeyAlgorithm::Ed25519 | PublicKeyAlgorithm::X25519 => Ok((32, 32)),
        PublicKeyAlgorithm::EdDSALegacy => match public_params {
            PublicParams::EdDSALegacy {
                curve: ECCCurve::Ed25519,
                ..
            } => Ok((28, 34)),
            _ => Err("不支持的 EdDSALegacy 曲线".to_string()),
        },
        PublicKeyAlgorithm::ECDSA => match public_params {
            PublicParams::ECDSA(pgp::types::EcdsaPublicParams::P256 { .. })
            | PublicParams::ECDSA(pgp::types::EcdsaPublicParams::Secp256k1 { .. }) => Ok((28, 34)),
            PublicParams::ECDSA(pgp::types::EcdsaPublicParams::P384 { .. }) => Ok((44, 50)),
            PublicParams::ECDSA(pgp::types::EcdsaPublicParams::P521 { .. }) => Ok((62, 68)),
            _ => Err("不支持的 ECDSA 曲线参数".to_string()),
        },
        PublicKeyAlgorithm::ECDH => match public_params {
            PublicParams::ECDH(EcdhPublicParams::Known { curve, .. }) => match curve {
                ECCCurve::Curve25519 | ECCCurve::P256 => Ok((28, 34)),
                ECCCurve::P384 => Ok((44, 50)),
                ECCCurve::P521 => Ok((62, 68)),
                _ => Err("不支持的 ECDH 曲线参数".to_string()),
            },
            _ => Err("不支持的 ECDH 公钥参数".to_string()),
        },
        PublicKeyAlgorithm::RSA | PublicKeyAlgorithm::RSAEncrypt | PublicKeyAlgorithm::RSASign => {
            match public_params {
                PublicParams::RSA { n, .. } => {
                    let mod_len = n.as_bytes().len();
                    if mod_len < 64 {
                        return Err("RSA 模数长度过短".to_string());
                    }
                    // 4 MPIs (d, p, q, u): ~2.5 * mod_len + 8 bytes header; allow generous safe range
                    let min_len = 8 + mod_len * 2;
                    let max_len = 16 + mod_len * 4;
                    Ok((min_len, max_len))
                }
                _ => Err("无效的 RSA 公钥参数".to_string()),
            }
        }
        PublicKeyAlgorithm::DSA => match public_params {
            PublicParams::DSA { q, .. } => {
                let qlen = q.as_bytes().len();
                if qlen < 16 {
                    return Err("DSA 子群参数过短".to_string());
                }
                Ok((2 + qlen.saturating_sub(4), 2 + qlen))
            }
            _ => Err("无效的 DSA 公钥参数".to_string()),
        },
        other => Err(format!("不支持的私钥算法: {other:?}")),
    }
}

fn validate_s2k_cost_and_hash(s2k: &StringToKey) -> Result<(), String> {
    match s2k {
        StringToKey::Simple { hash_alg }
        | StringToKey::Salted { hash_alg, .. }
        | StringToKey::IteratedAndSalted { hash_alg, .. } => {
            hash_alg
                .new_hasher()
                .map_err(|_| format!("不支持的 S2K 哈希算法: {hash_alg:?}"))?;
            Ok(())
        }
        StringToKey::Argon2 { t, p, m_enc, .. } => {
            if *t == 0 || *t > MAX_ARGON2_T {
                return Err(format!("Argon2 迭代轮数 t={t} 超出安全范围 (1..={MAX_ARGON2_T})"));
            }
            if *p == 0 || *p > MAX_ARGON2_P {
                return Err(format!("Argon2 并行度 p={p} 超出安全范围 (1..={MAX_ARGON2_P})"));
            }
            if *m_enc < MIN_ARGON2_M_ENC || *m_enc > MAX_ARGON2_M_ENC {
                return Err(format!(
                    "Argon2 内存指数 m_enc={m_enc} 超出安全范围 ({MIN_ARGON2_M_ENC}..={MAX_ARGON2_M_ENC})"
                ));
            }
            let mem_kib = 1u32 << u32::from(*m_enc);
            if mem_kib < 8 * u32::from(*p) {
                return Err("Argon2 内存参数小于最小并行块要求".to_string());
            }
            Ok(())
        }
        other => Err(format!("不支持的 S2K 类型: {other:?}")),
    }
}

/// Pre-unlock structural check on `SecretParams` so truncated/malformed/unsupported/over-budget
/// S2K envelopes are classified as `Corrupted` rather than `PassphraseMismatch` (`P0-01`, `A06`, `A14`).
fn validate_secret_packet_structure(
    params: &SecretParams,
    key_version: KeyVersion,
    alg: PublicKeyAlgorithm,
    public_params: &PublicParams,
) -> Result<(), String> {
    let (min_plain, max_plain) = secret_material_plain_len_bounds(alg, public_params)?;
    let SecretParams::Encrypted(enc) = params else {
        return Ok(());
    };
    let s2k_params = enc.string_to_key_params();
    let overhead = match s2k_params {
        S2kParams::Unprotected => return Err("加密私钥包 S2K 类型无效".to_string()),
        S2kParams::Cfb { s2k, iv, sym_alg } => {
            if matches!(s2k, StringToKey::Argon2 { .. }) {
                return Err("CFB 模式不允许使用 Argon2 S2K".to_string());
            }
            validate_s2k_cost_and_hash(s2k)?;
            if iv.len() != sym_alg.block_size() {
                return Err("CFB IV 长度无效".to_string());
            }
            20usize
        }
        S2kParams::MalleableCfb { s2k, iv, sym_alg } => {
            if matches!(s2k, StringToKey::Argon2 { .. }) {
                return Err("Malleable CFB 模式不允许使用 Argon2 S2K".to_string());
            }
            validate_s2k_cost_and_hash(s2k)?;
            if iv.len() != sym_alg.block_size() {
                return Err("Malleable CFB IV 长度无效".to_string());
            }
            2usize
        }
        S2kParams::LegacyCfb { iv, sym_alg } => {
            if iv.len() != sym_alg.block_size() {
                return Err("Legacy CFB IV 长度无效".to_string());
            }
            2usize
        }
        S2kParams::Aead {
            aead_mode,
            s2k,
            nonce,
            ..
        } => {
            let Some(tag_size) = aead_mode.tag_size() else {
                return Err(format!("不支持的 AEAD 模式: {aead_mode:?}"));
            };
            if !matches!(
                s2k,
                StringToKey::Argon2 { .. } | StringToKey::IteratedAndSalted { .. }
            ) {
                return Err("AEAD 模式使用了不允许的 S2K 类型".to_string());
            }
            validate_s2k_cost_and_hash(s2k)?;
            if nonce.len() != aead_mode.nonce_size() {
                return Err("AEAD nonce 长度无效".to_string());
            }
            tag_size
        }
    };

    if enc.data().len() < overhead {
        return Err("加密私钥密文被截断（不足校验/认证标签长度）".to_string());
    }
    let plain_len = enc.data().len() - overhead;
    if plain_len < min_plain || plain_len > max_plain {
        return Err(format!(
            "加密私钥密文长度与算法 {alg:?} 不符（明文长度 {plain_len} 不在 {min_plain}..={max_plain} 范围内）"
        ));
    }

    if key_version == KeyVersion::V6 {
        match s2k_params {
            S2kParams::Aead { s2k, .. } | S2kParams::Cfb { s2k, .. } => {
                if !matches!(
                    s2k,
                    StringToKey::Argon2 { .. }
                        | StringToKey::IteratedAndSalted { .. }
                        | StringToKey::Salted { .. }
                ) {
                    return Err("v6 私钥使用了弱 S2K 类型".to_string());
                }
                if is_weak_v6_s2k_hash(s2k) {
                    return Err("v6 私钥 S2K 使用了弱哈希算法".to_string());
                }
            }
            _ => return Err("v6 私钥仅支持 AEAD 或 CFB S2K 模式".to_string()),
        }
    }
    Ok(())
}

/// RFC 9580 §9.5: v6 keys MUST NOT use MD5, SHA-1, or RIPEMD-160 in S2K KDF.
fn is_weak_v6_s2k_hash(s2k: &StringToKey) -> bool {
    let hash_alg = match s2k {
        StringToKey::Simple { hash_alg }
        | StringToKey::Salted { hash_alg, .. }
        | StringToKey::IteratedAndSalted { hash_alg, .. } => *hash_alg,
        _ => return false,
    };
    matches!(
        hash_alg,
        HashAlgorithm::MD5 | HashAlgorithm::SHA1 | HashAlgorithm::RIPEMD160
    )
}

/// Algebraically verify that an unlocked secret key matches its embedded public key (`A05`).
fn verify_secret_matches_public<S>(secret_key: &S, label: &str) -> Result<(), String>
where
    S: SecretKeyTrait<Unlocked = pgp::types::SecretKeyRepr> + PublicKeyTrait,
    S::PublicKey: PublicKeyTrait,
{
    let alg = secret_key.algorithm();
    let pub_key = secret_key.public_key();
    let pub_params = secret_key.public_params();

    secret_key
        .unlock(String::new, |_| Ok(()))
        .map_err(|e| format!("{label}密码学参数解析失败: {e}"))?;

    // Perform algebraic proof based on key capability
    if is_signing_algorithm(alg) {
        let (hash_alg, probe): (HashAlgorithm, &[u8]) = match pub_params {
            PublicParams::ECDSA(pgp::types::EcdsaPublicParams::P384 { .. })
            | PublicParams::ECDSA(pgp::types::EcdsaPublicParams::P521 { .. }) => (
                HashAlgorithm::SHA2_512,
                b"pigeon-core-pgp-keypair-self-check-probe-digest-512-bits-exact!!",
            ),
            _ => (
                HashAlgorithm::SHA2_256,
                b"pigeon-core-pgp-keypair-selfchk!",
            ),
        };
        let sig = secret_key
            .create_signature(String::new, hash_alg, probe)
            .map_err(|e| format!("{label}签名自检失败: {e}"))?;
        pub_key
            .verify_signature(hash_alg, probe, &sig)
            .map_err(|_| format!("{label}私钥与公钥数学不匹配，私钥数据已损坏"))?;
    }

    if is_encryption_algorithm(alg) {
        let probe_sk = Zeroizing::new([0x5Au8; 32]);
        let (pkesk, esk_type) = if pub_key.version() == KeyVersion::V6 {
            let p = PublicKeyEncryptedSessionKey::from_session_key_v6(
                OsRng,
                &*probe_sk,
                &pub_key,
            )
            .map_err(|e| format!("{label}加密自检构造 PKESK v6 失败: {e}"))?;
            (p, EskType::V6)
        } else {
            let p = PublicKeyEncryptedSessionKey::from_session_key_v3(
                OsRng,
                &*probe_sk,
                SymmetricKeyAlgorithm::AES256,
                &pub_key,
            )
            .map_err(|e| format!("{label}加密自检构造 PKESK v3 失败: {e}"))?;
            (p, EskType::V3_4)
        };
        let pkesk_vals = pkesk
            .values()
            .map_err(|e| format!("{label}加密自检读取 PKESK 失败: {e}"))?;
        let recovered = secret_key
            .unlock(String::new, |repr| repr.decrypt(pkesk_vals, esk_type, &pub_key))
            .map_err(|_| format!("{label}加密私钥与公钥数学不匹配，私钥数据已损坏"))?;
        let recovered_slice: &[u8] = match &recovered {
            PlainSessionKey::V3_4 { key, .. } => key.as_slice(),
            PlainSessionKey::V5 { key } | PlainSessionKey::V6 { key } => key.as_slice(),
        };
        if !bool::from(recovered_slice.ct_eq(probe_sk.as_slice())) {
            return Err(format!("{label}加密私钥与公钥数学不匹配，私钥数据已损坏"));
        }
    }

    Ok(())
}

/// Extra direct scalar->public-point algebraic verification for Ed25519 / X25519 / Curve25519
/// secret packets (defense-in-depth alongside signing/PKESK probe).
fn verify_plain_curve25519_algebraic(
    secret_params: &SecretParams,
    public_params: &PublicParams,
    label: &str,
) -> Result<(), String> {
    let SecretParams::Plain(plain) = secret_params else {
        return Ok(());
    };
    match (plain, public_params) {
        (PlainSecretParams::Ed25519(seed), PublicParams::Ed25519 { public }) => {
            let sk = Ed25519SigningKey::from_bytes(seed);
            if !bool::from(sk.verifying_key().as_bytes().ct_eq(public)) {
                return Err(format!("{label} Ed25519 私钥与公钥不匹配"));
            }
        }
        (
            PlainSecretParams::EdDSALegacy(mpi),
            PublicParams::EdDSALegacy {
                curve: ECCCurve::Ed25519,
                q,
            },
        ) => {
            let raw = mpi.as_bytes();
            if raw.len() > 32 {
                return Err(format!("{label} EdDSALegacy 标量长度非法"));
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            seed[32 - raw.len()..].copy_from_slice(raw);
            let q_bytes = q.as_bytes();
            if q_bytes.len() != 33 || q_bytes[0] != 0x40 {
                return Err(format!("{label} EdDSALegacy 公钥点编码无效"));
            }
            let sk = Ed25519SigningKey::from_bytes(&seed);
            if !bool::from(sk.verifying_key().as_bytes().ct_eq(&q_bytes[1..33])) {
                return Err(format!("{label} EdDSALegacy 私钥与公钥不匹配"));
            }
        }
        (PlainSecretParams::X25519(secret), PublicParams::X25519 { public }) => {
            let derived = X25519PublicKey::from(&X25519StaticSecret::from(*secret));
            if !bool::from(derived.as_bytes().ct_eq(public)) {
                return Err(format!("{label} X25519 私钥与公钥不匹配"));
            }
        }
        (
            PlainSecretParams::ECDH(mpi),
            PublicParams::ECDH(EcdhPublicParams::Known {
                curve: ECCCurve::Curve25519,
                p,
                ..
            }),
        ) => {
            let raw = mpi.as_bytes();
            if raw.len() > 32 {
                return Err(format!("{label} Curve25519 ECDH 标量长度非法"));
            }
            let mut be = Zeroizing::new([0u8; 32]);
            be[32 - raw.len()..].copy_from_slice(raw);
            let mut le = Zeroizing::new([0u8; 32]);
            for i in 0..32 {
                le[i] = be[31 - i];
            }
            let p_bytes = p.as_bytes();
            if p_bytes.len() != 33 || p_bytes[0] != 0x40 {
                return Err(format!("{label} Curve25519 ECDH 公钥点编码无效"));
            }
            let derived = X25519PublicKey::from(&X25519StaticSecret::from(*le));
            if !bool::from(derived.as_bytes().ct_eq(&p_bytes[1..33])) {
                return Err(format!("{label} Curve25519 ECDH 私钥与公钥不匹配"));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Ensure a Pigeon identity secret key possesses a cryptographically bound, non-revoked encryption
/// secret subkey (or an encryption-capable primary key), rejecting stripped-subkey keys (`A07`).
fn validate_identity_has_bound_encryption_subkey(sk: &SignedSecretKey) -> Result<(), String> {
    let primary_pub = sk.primary_key.public_key();
    let has_bound_sub = sk.secret_subkeys.iter().any(|sub| {
        let pub_sub = SignedPublicSubKey::new(sub.key.public_key(), sub.signatures.clone());
        subkey_is_encryption_capable(&primary_pub, &pub_sub)
    });
    if has_bound_sub || is_encryption_algorithm(sk.primary_key.algorithm()) {
        return Ok(());
    }
    Err("私钥缺少有效的已绑定加密子密钥，无法用于端到端解密".to_string())
}

/// Returns `true` ONLY when rPGP failed checksum/AEAD authentication on a structurally valid
/// encrypted secret key packet (indicating wrong passphrase rather than structural corruption).
fn is_unlock_auth_failure(err: &pgp::errors::Error) -> bool {
    matches!(
        err,
        pgp::errors::Error::InvalidInput
            | pgp::errors::Error::Gcm
            | pgp::errors::Error::Eax
            | pgp::errors::Error::Ocb
    )
}

fn classify_unlock_failure<T>(
    err: &pgp::errors::Error,
    mismatch_msg: &str,
    corrupted_prefix: &str,
) -> PgpUnlockOutcome<T> {
    if is_unlock_auth_failure(err) {
        PgpUnlockOutcome::PassphraseMismatch {
            reason: mismatch_msg.to_string(),
        }
    } else {
        PgpUnlockOutcome::Corrupted {
            reason: format!("{corrupted_prefix}: {err}"),
        }
    }
}

fn unlock_primary_if_encrypted(
    primary: &mut packet::SecretKey,
    pass: &Zeroizing<String>,
) -> pgp::errors::Result<()> {
    if matches!(primary.secret_params(), SecretParams::Encrypted(_)) {
        primary.remove_password(|| (**pass).clone())?;
    }
    Ok(())
}

fn unlock_subkey_if_encrypted(
    subkey: &mut packet::SecretSubkey,
    pass: &Zeroizing<String>,
) -> pgp::errors::Result<()> {
    if matches!(subkey.secret_params(), SecretParams::Encrypted(_)) {
        subkey.remove_password(|| (**pass).clone())?;
    }
    Ok(())
}

fn unlock_signed_secret_key(
    mut sk: SignedSecretKey,
    passphrase: &str,
) -> PgpUnlockOutcome<UnlockedSecretKey> {
    if passphrase.len() > MAX_PGP_PASSPHRASE_BYTES {
        return PgpUnlockOutcome::Corrupted {
            reason: "口令长度超过允许上限".to_string(),
        };
    }
    // A07: Verify identity has a cryptographically bound encryption secret subkey BEFORE unlock/empty-pass check
    if let Err(reason) = validate_identity_has_bound_encryption_subkey(&sk) {
        return PgpUnlockOutcome::Corrupted { reason };
    }
    // A06 & A14: Validate packet lengths & S2K parameters BEFORE empty-passphrase check and BEFORE unlock
    if let Err(reason) = validate_secret_packet_structure(
        sk.primary_key.secret_params(),
        sk.primary_key.version(),
        sk.primary_key.algorithm(),
        sk.primary_key.public_params(),
    ) {
        return PgpUnlockOutcome::Corrupted { reason };
    }
    for sub in &sk.secret_subkeys {
        if let Err(reason) = validate_secret_packet_structure(
            sub.key.secret_params(),
            sub.key.version(),
            sub.key.algorithm(),
            sub.key.public_params(),
        ) {
            return PgpUnlockOutcome::Corrupted { reason };
        }
    }

    let encrypted = is_secret_key_encrypted(&sk);
    if encrypted && passphrase.is_empty() {
        return PgpUnlockOutcome::PassphraseMismatch {
            reason: "该私钥受口令保护，请输入口令".to_string(),
        };
    }

    let pass = Zeroizing::new(passphrase.to_string());
    if let Err(err) = unlock_primary_if_encrypted(&mut sk.primary_key, &pass) {
        return classify_unlock_failure(&err, "口令错误，无法解锁私钥", "主私钥包损坏或格式不受支持");
    }
    for sub in &mut sk.secret_subkeys {
        if let Err(err) = unlock_subkey_if_encrypted(&mut sub.key, &pass) {
            return classify_unlock_failure(
                &err,
                "口令错误，无法解锁加密子密钥",
                "子私钥包损坏或格式不受支持",
            );
        }
    }

    // A05: Verify algebraic correspondence between secret and public key on BOTH primary and ALL subkeys
    if let Err(reason) = verify_plain_curve25519_algebraic(
        sk.primary_key.secret_params(),
        sk.primary_key.public_params(),
        "主私钥",
    ) {
        return PgpUnlockOutcome::Corrupted { reason };
    }
    if let Err(reason) = verify_secret_matches_public(&sk.primary_key, "主私钥") {
        return PgpUnlockOutcome::Corrupted { reason };
    }
    for sub in &sk.secret_subkeys {
        if let Err(reason) = verify_plain_curve25519_algebraic(
            sub.key.secret_params(),
            sub.key.public_params(),
            "子私钥",
        ) {
            return PgpUnlockOutcome::Corrupted { reason };
        }
        if let Err(reason) = verify_secret_matches_public(&sub.key, "子私钥") {
            return PgpUnlockOutcome::Corrupted { reason };
        }
    }

    let fingerprint = match format_fingerprint(&sk.fingerprint()) {
        Ok(fp) => fp,
        Err(e) => {
            return PgpUnlockOutcome::Corrupted {
                reason: e.to_string(),
            }
        }
    };

    PgpUnlockOutcome::Ok {
        value: UnlockedSecretKey {
            inner: sk,
            fingerprint,
        },
    }
}

/// Selected recipient encryption target (subkey preferred, falling back to encryption-capable primary).
enum EncryptionKeyRef<'a> {
    Primary(&'a packet::PublicKey),
    Subkey(&'a SignedPublicSubKey),
}

impl EncryptionKeyRef<'_> {
    fn version(&self) -> KeyVersion {
        match self {
            Self::Primary(k) => k.version(),
            Self::Subkey(k) => k.version(),
        }
    }

    fn encrypt_pkesk_v3(
        &self,
        session_key: &[u8],
        alg: SymmetricKeyAlgorithm,
    ) -> Result<PublicKeyEncryptedSessionKey, CoreError> {
        let res = match self {
            Self::Primary(k) => {
                PublicKeyEncryptedSessionKey::from_session_key_v3(OsRng, session_key, alg, *k)
            }
            Self::Subkey(k) => {
                PublicKeyEncryptedSessionKey::from_session_key_v3(OsRng, session_key, alg, *k)
            }
        };
        res.map_err(|e| CoreError::Crypto(format!("生成 OpenPGP PKESK v3 失败: {e}")))
    }

    fn encrypt_pkesk_v6(
        &self,
        session_key: &[u8],
    ) -> Result<PublicKeyEncryptedSessionKey, CoreError> {
        let res = match self {
            Self::Primary(k) => {
                PublicKeyEncryptedSessionKey::from_session_key_v6(OsRng, session_key, *k)
            }
            Self::Subkey(k) => {
                PublicKeyEncryptedSessionKey::from_session_key_v6(OsRng, session_key, *k)
            }
        };
        res.map_err(|e| CoreError::Crypto(format!("生成 OpenPGP PKESK v6 失败: {e}")))
    }
}

fn is_encryption_algorithm(alg: PublicKeyAlgorithm) -> bool {
    matches!(
        alg,
        PublicKeyAlgorithm::X25519
            | PublicKeyAlgorithm::ECDH
            | PublicKeyAlgorithm::RSA
            | PublicKeyAlgorithm::RSAEncrypt
            | PublicKeyAlgorithm::Elgamal
    )
}

fn is_signing_algorithm(alg: PublicKeyAlgorithm) -> bool {
    matches!(
        alg,
        PublicKeyAlgorithm::Ed25519
            | PublicKeyAlgorithm::EdDSALegacy
            | PublicKeyAlgorithm::ECDSA
            | PublicKeyAlgorithm::RSA
            | PublicKeyAlgorithm::RSASign
            | PublicKeyAlgorithm::DSA
    )
}

fn subkey_is_encryption_capable(primary: &packet::PublicKey, sub: &SignedPublicSubKey) -> bool {
    if !is_encryption_algorithm(sub.algorithm()) {
        return false;
    }
    if sub.signatures.iter().any(|s| {
        s.typ() == SignatureType::SubkeyRevocation
            && s.verify_key_binding(primary, &sub.key).is_ok()
    }) {
        return false;
    }
    let mut has_valid_binding = false;
    let mut explicitly_allows_encrypt = false;
    let mut has_any_flags = false;
    for sig in &sub.signatures {
        if sig.typ() == SignatureType::SubkeyBinding
            && sig.verify_key_binding(primary, &sub.key).is_ok()
        {
            has_valid_binding = true;
            let flags: KeyFlags = sig.key_flags();
            if flags != KeyFlags::default() {
                has_any_flags = true;
                if flags.encrypt_comms() || flags.encrypt_storage() {
                    explicitly_allows_encrypt = true;
                }
            }
        }
    }
    has_valid_binding && (explicitly_allows_encrypt || !has_any_flags)
}

fn select_encryption_target(key: &SignedPublicKey) -> Result<EncryptionKeyRef<'_>, CoreError> {
    if let Some(sub) = key
        .public_subkeys
        .iter()
        .rev()
        .find(|s| subkey_is_encryption_capable(&key.primary_key, s))
    {
        return Ok(EncryptionKeyRef::Subkey(sub));
    }
    if is_encryption_algorithm(key.primary_key.algorithm()) {
        return Ok(EncryptionKeyRef::Primary(&key.primary_key));
    }
    Err(CoreError::InvalidKey(
        "收件人公钥缺少有效的加密子密钥".into(),
    ))
}

fn extract_sig_issuer_key_id(sig: &Signature, ops: Option<&OnePassSignature>) -> Option<String> {
    if let Some(kid) = sig.issuer().first().copied() {
        return Some(format_key_id(kid));
    }
    if let Some(kid) = sig
        .issuer_fingerprint()
        .first()
        .copied()
        .and_then(key_id_from_fingerprint)
    {
        return Some(kid);
    }
    if let Some(ops_pkt) = ops {
        match &ops_pkt.version_specific {
            OpsVersionSpecific::V3 { key_id } => return Some(format_key_id(key_id)),
            OpsVersionSpecific::V6 { fingerprint, .. } => {
                return Some(hex::encode(&fingerprint[..8]).to_ascii_uppercase());
            }
        }
    }
    None
}

fn decompress_bounded(
    comp: &CompressedData,
    input_len: usize,
    remaining_budget: &mut usize,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let ratio_cap = input_len
        .saturating_mul(MAX_DECOMPRESS_RATIO)
        .max(MIN_DECOMPRESS_FLOOR_BYTES);
    let max_bytes = (*remaining_budget).min(ratio_cap);
    let mut reader = comp
        .decompress()
        .map_err(|e| CoreError::Integrity(format!("解压 OpenPGP 消息失败: {e}")))?;
    let mut out = Zeroizing::new(Vec::new());
    let mut buf = Zeroizing::new([0u8; 8192]);
    loop {
        let n = reader
            .read(&mut buf[..])
            .map_err(|e| CoreError::Integrity(format!("读取解压后的 OpenPGP 数据失败: {e}")))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(CoreError::Integrity("解压后的 OpenPGP 消息体积或压缩比超限".into()));
        }
        out.extend_from_slice(&buf[..n]);
    }
    *remaining_budget = remaining_budget.saturating_sub(out.len());
    Ok(out)
}

// ---------- A19: Signing key lifecycle checks (revocation, expiration, key flags) ----------

fn primary_key_is_revoked(pub_key: &SignedPublicKey) -> bool {
    pub_key.details.revocation_signatures.iter().any(|rev| {
        rev.typ() == SignatureType::KeyRevocation && rev.verify_key(&pub_key.primary_key).is_ok()
    })
}

/// Find the latest verified self-signature (UserID cert or direct-key sig) on `pub_key`.
fn latest_verified_primary_self_sig(pub_key: &SignedPublicKey) -> Option<&Signature> {
    let mut best: Option<&Signature> = None;
    for sig in &pub_key.details.direct_signatures {
        if sig.typ() == SignatureType::Key
            && sig.verify_key(&pub_key.primary_key).is_ok()
            && best.is_none_or(|prev| sig.created() >= prev.created())
        {
            best = Some(sig);
        }
    }
    for user in &pub_key.details.users {
        for sig in &user.signatures {
            if matches!(
                sig.typ(),
                SignatureType::CertGeneric
                    | SignatureType::CertPersona
                    | SignatureType::CertCasual
                    | SignatureType::CertPositive
            ) && sig
                .verify_certification(&pub_key.primary_key, Tag::UserId, &user.id)
                .is_ok()
                && best.is_none_or(|prev| sig.created() >= prev.created())
            {
                best = Some(sig);
            }
        }
    }
    best
}

fn is_past_expiration<T>(exp_at: &T, sig_created: &T, at_unix_secs: Option<u64>) -> bool
where
    T: Ord + From<std::time::SystemTime>,
{
    if sig_created > exp_at {
        return true;
    }
    if let Some(now_secs) = at_unix_secs {
        let Some(now_st) =
            std::time::SystemTime::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(now_secs))
        else {
            return true;
        };
        let now_dt = T::from(now_st);
        if &now_dt > exp_at {
            return true;
        }
    }
    false
}

fn is_signature_expired(sig: &Signature, at_unix_secs: Option<u64>) -> bool {
    let Some(now_secs) = at_unix_secs else {
        return false;
    };
    let Some(dur) = sig.signature_expiration_time() else {
        return false;
    };
    if dur.num_seconds() <= 0 {
        return false;
    }
    let Some(sig_created) = sig.created() else {
        return true;
    };
    let sig_exp = *sig_created + *dur;
    is_past_expiration(&sig_exp, sig_created, Some(now_secs))
}

fn is_primary_key_valid_for_signature(
    pub_key: &SignedPublicKey,
    sig: &Signature,
    at_unix_secs: Option<u64>,
) -> bool {
    if !is_signing_algorithm(pub_key.primary_key.algorithm()) {
        return false;
    }
    if primary_key_is_revoked(pub_key) {
        return false;
    }
    if is_signature_expired(sig, at_unix_secs) {
        return false;
    }
    let self_sig = latest_verified_primary_self_sig(pub_key);
    let primary_exp = self_sig
        .and_then(|s| s.key_expiration_time())
        .filter(|d| d.num_seconds() > 0)
        .map(|d| *pub_key.primary_key.created_at() + *d)
        .or_else(|| pub_key.expires_at());
    if let Some(exp_at) = primary_exp {
        let Some(sig_created) = sig.created() else {
            return false;
        };
        if is_past_expiration(&exp_at, sig_created, at_unix_secs) {
            return false;
        }
    }
    if let Some(s) = self_sig {
        let flags = s.key_flags();
        if flags != KeyFlags::default() && !flags.sign() {
            return false;
        }
    }
    true
}

fn is_signing_subkey_valid_for_signature(
    pub_key: &SignedPublicKey,
    sub: &SignedPublicSubKey,
    sig: &Signature,
    at_unix_secs: Option<u64>,
) -> bool {
    if !is_signing_algorithm(sub.algorithm()) {
        return false;
    }
    if primary_key_is_revoked(pub_key) {
        return false;
    }
    if is_signature_expired(sig, at_unix_secs) {
        return false;
    }
    let primary_exp = latest_verified_primary_self_sig(pub_key)
        .and_then(|s| s.key_expiration_time())
        .filter(|d| d.num_seconds() > 0)
        .map(|d| *pub_key.primary_key.created_at() + *d)
        .or_else(|| pub_key.expires_at());
    if let Some(exp_at) = primary_exp {
        let Some(sig_created) = sig.created() else {
            return false;
        };
        if is_past_expiration(&exp_at, sig_created, at_unix_secs) {
            return false;
        }
    }
    if sub.signatures.iter().any(|s| {
        s.typ() == SignatureType::SubkeyRevocation
            && s.verify_key_binding(&pub_key.primary_key, &sub.key).is_ok()
    }) {
        return false;
    }
    let mut best_binding: Option<&Signature> = None;
    for b in &sub.signatures {
        if b.typ() == SignatureType::SubkeyBinding
            && b.verify_key_binding(&pub_key.primary_key, &sub.key).is_ok()
            && best_binding.is_none_or(|prev| b.created() >= prev.created())
        {
            best_binding = Some(b);
        }
    }
    let Some(binding) = best_binding else {
        return false;
    };
    let flags = binding.key_flags();
    if flags != KeyFlags::default() && !flags.sign() {
        return false;
    }
    if let Some(dur) = binding.key_expiration_time() {
        if dur.num_seconds() > 0 {
            let sub_exp = *sub.key.created_at() + *dur;
            let Some(sig_created) = sig.created() else {
                return false;
            };
            if is_past_expiration(&sub_exp, sig_created, at_unix_secs) {
                return false;
            }
        }
    }
    true
}

/// Convert raw literal bytes using exact `openpgp.js` text canonicalization (`(?<!\r)\n` -> `\r\n`,
/// preserving lone `\r` intact) for backward-compatible verification of legacy `SignatureType::Text`
/// packets (`A13`).
fn canonical_openpgp_js_text_bytes(raw: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(raw.len()));
    let mut prev = 0u8;
    for &b in raw {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

/// Real cryptographic RFC 4880/9580 signature verification over pre-canonicalized bytes
/// (matching `pgp::packet::Signature::verify` line-for-line, without rPGP's lone-`\r` rewrite).
fn verify_signature_over_exact_bytes(
    sig: &Signature,
    key: &impl PublicKeyTrait,
    exact_bytes: &[u8],
) -> bool {
    // Version alignment (RFC 9580)
    if (key.version() == KeyVersion::V6) != (sig.config.version() == SignatureVersion::V6) {
        return false;
    }
    // Issuer / issuer fingerprint identity check
    let issuers = sig.issuer();
    let issuer_fps = sig.issuer_fingerprint();
    if !issuers.is_empty() || !issuer_fps.is_empty() {
        let matched = issuers.iter().any(|&kid| kid == &key.key_id())
            || issuer_fps.iter().any(|&fp| fp == &key.fingerprint());
        if !matched {
            return false;
        }
    }
    let Ok(mut hasher) = sig.config.hash_alg.new_hasher() else {
        return false;
    };
    if let SignatureVersionSpecific::V6 { salt } = &sig.config.version_specific {
        if sig.config.hash_alg.salt_len() != Some(salt.len()) {
            return false;
        }
        hasher.update(salt.as_ref());
    }
    if sig.config.hash_data_to_sign(&mut *hasher, exact_bytes).is_err() {
        return false;
    }
    let Ok(len) = sig.config.hash_signature_data(&mut hasher) else {
        return false;
    };
    let Ok(trailer) = sig.config.trailer(len) else {
        return false;
    };
    hasher.update(&trailer);
    let digest = hasher.finish();
    if digest.len() < 2 || sig.signed_hash_value != digest[0..2] {
        return false;
    }
    key.verify_signature(sig.config.hash_alg, &digest, &sig.signature)
        .is_ok()
}

fn verify_signature_with_key_and_legacy_text_compat(
    sig: &Signature,
    key: &impl PublicKeyTrait,
    data: &[u8],
    allow_legacy_openpgp_js_text_cr: bool,
) -> bool {
    if sig.verify(key, data).is_ok() {
        return true;
    }
    if allow_legacy_openpgp_js_text_cr
        && sig.typ() == SignatureType::Text
        && data.contains(&b'\r')
    {
        let canonical = canonical_openpgp_js_text_bytes(data);
        return verify_signature_over_exact_bytes(sig, key, &canonical);
    }
    false
}

fn verify_signature_against_public_key_at(
    sig: &Signature,
    data: &[u8],
    pub_key: &SignedPublicKey,
    allow_legacy_openpgp_js_text_cr: bool,
    at_unix_secs: Option<u64>,
) -> bool {
    if is_primary_key_valid_for_signature(pub_key, sig, at_unix_secs)
        && verify_signature_with_key_and_legacy_text_compat(
            sig,
            &pub_key.primary_key,
            data,
            allow_legacy_openpgp_js_text_cr,
        )
    {
        return true;
    }
    for sub in &pub_key.public_subkeys {
        if is_signing_subkey_valid_for_signature(pub_key, sub, sig, at_unix_secs)
            && verify_signature_with_key_and_legacy_text_compat(
                sig,
                sub,
                data,
                allow_legacy_openpgp_js_text_cr,
            )
        {
            return true;
        }
    }
    false
}

fn verify_signature_against_public_key(
    sig: &Signature,
    data: &[u8],
    pub_key: &SignedPublicKey,
    allow_legacy_openpgp_js_text_cr: bool,
) -> bool {
    verify_signature_against_public_key_at(
        sig,
        data,
        pub_key,
        allow_legacy_openpgp_js_text_cr,
        None,
    )
}

fn unwrap_decrypted_message(
    mut msg: Message,
    initial_input_len: usize,
) -> Result<UnwrappedMessage, CoreError> {
    let mut sigs = Vec::new();
    let mut decompress_depth = 0usize;
    let mut sig_depth = 0usize;
    let mut remaining_budget = MAX_DECOMPRESS_TOTAL_BYTES;
    let mut current_input_len = initial_input_len;
    loop {
        match msg {
            Message::Compressed(comp) => {
                if decompress_depth >= MAX_DECOMPRESS_DEPTH {
                    return Err(CoreError::Integrity("OpenPGP 压缩嵌套层级超限".into()));
                }
                decompress_depth += 1;
                let decompressed =
                    decompress_bounded(&comp, current_input_len, &mut remaining_budget)?;
                current_input_len = decompressed.len();
                msg = Message::from_bytes(Cursor::new(decompressed.as_slice())).map_err(|e| {
                    CoreError::Integrity(format!("解析解压后的 OpenPGP 消息失败: {e}"))
                })?;
            }
            Message::Signed {
                message,
                one_pass_signature,
                signature,
            } => {
                if sig_depth >= MAX_NESTED_SIG_DEPTH {
                    return Err(CoreError::Integrity("OpenPGP 签名嵌套层级超限".into()));
                }
                sig_depth += 1;
                sigs.push((signature, one_pass_signature));
                let inner = message
                    .ok_or_else(|| CoreError::Integrity("OpenPGP 签名消息缺少内层负载".into()))?;
                msg = *inner;
            }
            Message::Literal(lit) => return Ok((lit, sigs)),
            Message::Encrypted { .. } => {
                return Err(CoreError::Integrity(
                    "不支持多层嵌套加密的 OpenPGP 消息".into(),
                ));
            }
        }
    }
}

fn encrypt_signed_message_to_keys(
    plaintext: &str,
    recipients: &[SignedPublicKey],
    signing_key: &UnlockedSecretKey,
) -> Result<Vec<u8>, CoreError> {
    if plaintext.len() > MAX_PGP_PLAINTEXT_BYTES {
        return Err(CoreError::InvalidInput(format!(
            "明文体积超过上限 ({MAX_PGP_PLAINTEXT_BYTES} 字节)"
        )));
    }
    if recipients.is_empty() {
        return Err(CoreError::InvalidInput("没有可用的收件人公钥".into()));
    }
    if recipients.len() > MAX_PGP_RECIPIENTS {
        return Err(CoreError::InvalidInput(format!(
            "收件人数量超过上限 ({MAX_PGP_RECIPIENTS})"
        )));
    }
    let targets: Vec<EncryptionKeyRef<'_>> = recipients
        .iter()
        .map(select_encryption_target)
        .collect::<Result<Vec<_>, _>>()?;

    let all_v6 = targets.iter().all(|t| t.version() == KeyVersion::V6);
    // A13: Explicit Binary UTF-8 framing (`DataMode::Binary` + `SignatureType::Binary`) preserves
    // all bytes verbatim across openpgp.js & rPGP (including `\r`, `\r\n`, `\n`, and leading BOM).
    let literal = Message::new_literal_bytes("", plaintext.as_bytes());
    let signed = literal
        .sign(
            OsRng,
            &signing_key.inner.primary_key,
            String::new,
            HashAlgorithm::SHA2_256,
        )
        .map_err(|e| CoreError::Crypto(format!("OpenPGP 签名失败: {e}")))?;

    let signed_bytes = Zeroizing::new(
        signed
            .to_bytes()
            .map_err(|e| CoreError::Crypto(format!("序列化签名消息失败: {e}")))?,
    );
    let alg = SymmetricKeyAlgorithm::AES256;
    let session_key = Zeroizing::new(alg.new_session_key(OsRng));

    let encrypted = if all_v6 {
        let aead = AeadAlgorithm::Gcm;
        let chunk_size: u8 = 12;
        let esk = targets
            .iter()
            .map(|t| {
                t.encrypt_pkesk_v6(&session_key)
                    .map(Esk::PublicKeyEncryptedSessionKey)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let edata = Edata::SymEncryptedProtectedData(
            SymEncryptedProtectedData::encrypt_seipdv2(
                OsRng,
                alg,
                aead,
                chunk_size,
                &session_key,
                &signed_bytes,
            )
            .map_err(|e| CoreError::Crypto(format!("OpenPGP SEIPDv2 加密失败: {e}")))?,
        );
        Message::Encrypted { esk, edata }
    } else {
        let esk = targets
            .iter()
            .map(|t| {
                t.encrypt_pkesk_v3(&session_key, alg)
                    .map(Esk::PublicKeyEncryptedSessionKey)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let edata = Edata::SymEncryptedProtectedData(
            SymEncryptedProtectedData::encrypt_seipdv1(OsRng, alg, &session_key, &signed_bytes)
                .map_err(|e| CoreError::Crypto(format!("OpenPGP SEIPDv1 加密失败: {e}")))?,
        );
        Message::Encrypted { esk, edata }
    };

    let out = encrypted
        .to_bytes()
        .map_err(|e| CoreError::Crypto(format!("序列化 OpenPGP 密文失败: {e}")))?;
    if out.len() > MAX_PGP_MESSAGE_BYTES {
        return Err(CoreError::InvalidInput(format!(
            "序列化后的 OpenPGP 密文超过上限 ({MAX_PGP_MESSAGE_BYTES} 字节)"
        )));
    }
    Ok(out)
}

// ---------- Public OpenPGP API ----------

/// Generate a new v4 OpenPGP identity keypair (`Curve25519` = Ed25519+X25519; `P256` = ECDSA+ECDH P-256).
pub fn generate_identity(
    name: &str,
    email: &str,
    passphrase: Option<&str>,
    curve: CurveId,
) -> Result<GeneratedKey, CoreError> {
    let pass_str = passphrase.unwrap_or("");
    if pass_str.len() > MAX_PGP_PASSPHRASE_BYTES {
        return Err(CoreError::InvalidInput("口令长度超过允许上限".into()));
    }
    let user_id = format_user_id(name, email)?;
    let (primary_type, subkey_type) = match curve {
        CurveId::Curve25519 => (KeyType::Ed25519, KeyType::X25519),
        CurveId::P256 => (
            KeyType::ECDSA(ECCCurve::P256),
            KeyType::ECDH(ECCCurve::P256),
        ),
    };

    let subkey = SubkeyParamsBuilder::default()
        .version(KeyVersion::V4)
        .key_type(subkey_type)
        .can_encrypt(true)
        .build()
        .map_err(|e| CoreError::Crypto(format!("构造子密钥参数失败: {e}")))?;

    let key_params = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V4)
        .key_type(primary_type)
        .can_certify(true)
        .can_sign(true)
        .can_encrypt(false)
        .primary_user_id(user_id)
        .subkey(subkey)
        .build()
        .map_err(|e| CoreError::Crypto(format!("构造主密钥参数失败: {e}")))?;

    let unsigned = key_params
        .generate(OsRng)
        .map_err(|e| CoreError::Crypto(format!("生成 OpenPGP 密钥对失败: {e}")))?;
    let mut signed = unsigned
        .sign(OsRng, String::new)
        .map_err(|e| CoreError::Crypto(format!("自签名 OpenPGP 密钥失败: {e}")))?;

    let pub_key = signed_public_key_from_secret(&signed);
    let fingerprint = format_fingerprint(&signed.fingerprint())?;

    if !pass_str.is_empty() {
        let pass = Zeroizing::new(pass_str.to_string());
        let primary_s2k = S2kParams::new_default(OsRng, signed.primary_key.version());
        signed
            .primary_key
            .set_password_with_s2k(|| (*pass).clone(), primary_s2k)
            .map_err(|e| CoreError::Crypto(format!("加密主私钥失败: {e}")))?;
        for sub in &mut signed.secret_subkeys {
            let sub_s2k = S2kParams::new_default(OsRng, sub.key.version());
            sub.key
                .set_password_with_s2k(|| (*pass).clone(), sub_s2k)
                .map_err(|e| CoreError::Crypto(format!("加密子私钥失败: {e}")))?;
        }
    }

    let public_key = pub_key
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| CoreError::Crypto(format!("导出公钥 Armor 失败: {e}")))?;
    let private_key_buf = Zeroizing::new(
        signed
            .to_armored_string(ArmorOptions::default())
            .map_err(|e| CoreError::Crypto(format!("导出私钥 Armor 失败: {e}")))?,
    );
    signed.primary_key.zeroize();
    for sub in &mut signed.secret_subkeys {
        sub.key.zeroize();
    }

    Ok(GeneratedKey {
        public_key,
        private_key: private_key_buf.to_string(),
        fingerprint,
    })
}

/// Inspect an ASCII-armored OpenPGP public key (v4 or v6), rejecting private keys and concatenated blocks.
pub fn inspect_public_key(armored: &str) -> Result<KeyInfo, CoreError> {
    let key = parse_public_key_armored_strict(armored)?;
    let fingerprint = format_fingerprint(&key.fingerprint())?;
    let (name, email) = extract_first_user_id(&key.details.users);
    let key_id = format_key_id(&key.primary_key.key_id());
    Ok(KeyInfo {
        fingerprint,
        name,
        email,
        key_id,
    })
}

fn is_expired_at_system_time<T>(exp_at: &T, now_st: std::time::SystemTime) -> bool
where
    T: Ord + From<std::time::SystemTime>,
{
    T::from(now_st) > *exp_at
}

/// Strictly validate an ASCII-armored OpenPGP public key (v4 or v6) at `now_unix_secs`,
/// rejecting malformed/private/concatenated keys, revoked primary certificates, expired primary
/// certificates, and certificates with no active non-revoked/non-expired signing key.
pub fn validate_public_key_active_at(
    armored_public_key: &str,
    now_unix_secs: i64,
) -> Result<KeyInfo, CoreError> {
    if now_unix_secs < 0 {
        return Err(CoreError::InvalidInput("无效的证书校验时间戳".into()));
    }
    let key = parse_public_key_armored_strict(armored_public_key)?;
    if primary_key_is_revoked(&key) {
        return Err(CoreError::Integrity("PGP 公钥已吊销".into()));
    }
    let now_st = std::time::SystemTime::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(now_unix_secs as u64))
        .ok_or_else(|| CoreError::InvalidInput("证书校验时间戳溢出".into()))?;
    let self_sig = latest_verified_primary_self_sig(&key);
    let primary_exp = self_sig
        .and_then(|s| s.key_expiration_time())
        .filter(|d| d.num_seconds() > 0)
        .map(|d| *key.primary_key.created_at() + *d)
        .or_else(|| key.expires_at());
    if let Some(exp_at) = primary_exp {
        if is_expired_at_system_time(&exp_at, now_st) {
            return Err(CoreError::Integrity("PGP 公钥已过期".into()));
        }
    }
    let primary_can_sign = is_signing_algorithm(key.primary_key.algorithm())
        && self_sig.is_none_or(|s| {
            let flags = s.key_flags();
            flags == KeyFlags::default() || flags.sign()
        });
    let subkey_can_sign = key.public_subkeys.iter().any(|sub| {
        if !is_signing_algorithm(sub.algorithm()) {
            return false;
        }
        if sub.signatures.iter().any(|s| {
            s.typ() == SignatureType::SubkeyRevocation
                && s.verify_key_binding(&key.primary_key, &sub.key).is_ok()
        }) {
            return false;
        }
        let mut best_binding: Option<&Signature> = None;
        for b in &sub.signatures {
            if b.typ() == SignatureType::SubkeyBinding
                && b.verify_key_binding(&key.primary_key, &sub.key).is_ok()
                && best_binding.is_none_or(|prev| b.created() >= prev.created())
            {
                best_binding = Some(b);
            }
        }
        let Some(binding) = best_binding else {
            return false;
        };
        let flags = binding.key_flags();
        if flags != KeyFlags::default() && !flags.sign() {
            return false;
        }
        if let Some(dur) = binding.key_expiration_time() {
            if dur.num_seconds() > 0 {
                let sub_exp = *sub.key.created_at() + *dur;
                if is_expired_at_system_time(&sub_exp, now_st) {
                    return false;
                }
            }
        }
        true
    });
    if !primary_can_sign && !subkey_can_sign {
        return Err(CoreError::Integrity(
            "PGP 公钥不存在有效的签名能力或签名子钥已吊销/过期".into(),
        ));
    }
    let fingerprint = format_fingerprint(&key.fingerprint())?;
    let (name, email) = extract_first_user_id(&key.details.users);
    let key_id = format_key_id(&key.primary_key.key_id());
    Ok(KeyInfo {
        fingerprint,
        name,
        email,
        key_id,
    })
}

/// Strictly validate an ASCII-armored OpenPGP public key against current system time (non-wasm32).
pub fn validate_public_key_active(armored_public_key: &str) -> Result<KeyInfo, CoreError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let now_unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map_err(|_| CoreError::Integrity("系统时钟早于 UNIX 纪元，无法校验证书有效期".into()))?
            .as_secs();
        let now_i64 = i64::try_from(now_unix_secs)
            .map_err(|_| CoreError::InvalidInput("系统时间戳超出范围".into()))?;
        validate_public_key_active_at(armored_public_key, now_i64)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = armored_public_key;
        Err(CoreError::InvalidInput(
            "wasm32 环境请调用 validate_public_key_active_at 并传入当前时间戳".into(),
        ))
    }
}

/// Convert a binary OpenPGP public key (`.pgp` / `.gpg`) to ASCII Armor, rejecting binary private keys.
pub fn binary_public_key_to_armored(bytes: &[u8]) -> Result<String, CoreError> {
    let key = parse_public_key_from_bytes_strict(bytes)?;
    key.to_armored_string(ArmorOptions::default())
        .map_err(|e| CoreError::Crypto(format!("导出公钥 Armor 失败: {e}")))
}

/// Convert a binary OpenPGP private key (`.pgp` / `.gpg`) to ASCII Armor, rejecting public-only,
/// checksum-damaged, or encryption-subkey-stripped keys.
pub fn binary_private_key_to_armored(bytes: &[u8]) -> Result<String, CoreError> {
    let mut key = parse_secret_key_from_bytes_strict(bytes).map_err(CoreError::InvalidKey)?;
    if let Err(reason) = validate_identity_has_bound_encryption_subkey(&key) {
        key.primary_key.zeroize();
        for sub in &mut key.secret_subkeys {
            sub.key.zeroize();
        }
        return Err(CoreError::InvalidKey(reason));
    }
    let out = key
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| CoreError::Crypto(format!("导出私钥 Armor 失败: {e}")));
    key.primary_key.zeroize();
    for sub in &mut key.secret_subkeys {
        sub.key.zeroize();
    }
    out
}

/// Import (restore) an armored private key and verify its passphrase without mutating any session.
pub fn import_identity(
    armored_private_key: &str,
    passphrase: &str,
) -> PgpUnlockOutcome<ImportedIdentity> {
    let sk = match parse_secret_key_armored_strict(armored_private_key) {
        Ok(k) => k,
        Err(reason) => return PgpUnlockOutcome::Corrupted { reason },
    };
    let has_passphrase = is_secret_key_encrypted(&sk);
    let pub_key = signed_public_key_from_secret(&sk);
    let public_key = match pub_key.to_armored_string(ArmorOptions::default()) {
        Ok(s) => s,
        Err(e) => {
            return PgpUnlockOutcome::Corrupted {
                reason: format!("派生公钥 Armor 失败: {e}"),
            }
        }
    };
    let (name, email) = extract_first_user_id(&sk.details.users);

    match unlock_signed_secret_key(sk, passphrase) {
        PgpUnlockOutcome::Ok { value: unlocked } => {
            let fingerprint = unlocked.fingerprint().to_string();
            drop(unlocked);
            PgpUnlockOutcome::Ok {
                value: ImportedIdentity {
                    public_key,
                    private_key: armored_private_key.to_string(),
                    fingerprint,
                    name,
                    email,
                    has_passphrase,
                },
            }
        }
        PgpUnlockOutcome::PassphraseMismatch { reason } => {
            PgpUnlockOutcome::PassphraseMismatch { reason }
        }
        PgpUnlockOutcome::Corrupted { reason } => PgpUnlockOutcome::Corrupted { reason },
    }
}

/// Statelessly verify a private key's passphrase and immediately drop/zeroize the unlocked key.
pub fn verify_passphrase_local(
    armored_private_key: &str,
    passphrase: &str,
) -> PgpUnlockOutcome<()> {
    let sk = match parse_secret_key_armored_strict(armored_private_key) {
        Ok(k) => k,
        Err(reason) => return PgpUnlockOutcome::Corrupted { reason },
    };
    match unlock_signed_secret_key(sk, passphrase) {
        PgpUnlockOutcome::Ok { value: unlocked } => {
            drop(unlocked);
            PgpUnlockOutcome::Ok { value: () }
        }
        PgpUnlockOutcome::PassphraseMismatch { reason } => {
            PgpUnlockOutcome::PassphraseMismatch { reason }
        }
        PgpUnlockOutcome::Corrupted { reason } => PgpUnlockOutcome::Corrupted { reason },
    }
}

/// Decrypt an armored private key into a local [`UnlockedSecretKey`] without mutating any global state.
pub fn decrypt_private_key_local(
    armored_private_key: &str,
    passphrase: &str,
) -> PgpUnlockOutcome<UnlockedSecretKey> {
    let sk = match parse_secret_key_armored_strict(armored_private_key) {
        Ok(k) => k,
        Err(reason) => return PgpUnlockOutcome::Corrupted { reason },
    };
    unlock_signed_secret_key(sk, passphrase)
}

/// Check whether an armored private key is passphrase-protected (`Ok(true)` if encrypted, `Ok(false)` if unprotected).
pub fn is_armored_private_key_encrypted(armored_private_key: &str) -> Result<bool, CoreError> {
    let mut sk = parse_secret_key_armored_strict(armored_private_key)
        .map_err(CoreError::InvalidKey)?;
    let encrypted = is_secret_key_encrypted(&sk);
    sk.primary_key.zeroize();
    for sub in &mut sk.secret_subkeys {
        sub.key.zeroize();
    }
    Ok(encrypted)
}

/// Re-encrypt an armored private key (both primary and all secret subkeys) under `new_pass`
/// (or unprotected if `new_pass` is empty), verifying `old_pass` first.
pub fn change_passphrase(
    armored_private_key: &str,
    old_pass: &str,
    new_pass: &str,
) -> PgpUnlockOutcome<String> {
    if new_pass.len() > MAX_PGP_PASSPHRASE_BYTES {
        return PgpUnlockOutcome::Corrupted {
            reason: "新口令长度超过允许上限".to_string(),
        };
    }
    let sk = match parse_secret_key_armored_strict(armored_private_key) {
        Ok(k) => k,
        Err(reason) => return PgpUnlockOutcome::Corrupted { reason },
    };
    let mut unlocked = match unlock_signed_secret_key(sk, old_pass) {
        PgpUnlockOutcome::Ok { value } => value,
        PgpUnlockOutcome::PassphraseMismatch { reason } => {
            return PgpUnlockOutcome::PassphraseMismatch { reason }
        }
        PgpUnlockOutcome::Corrupted { reason } => return PgpUnlockOutcome::Corrupted { reason },
    };

    if !new_pass.is_empty() {
        let new_pw = Zeroizing::new(new_pass.to_string());
        let pri_s2k = S2kParams::new_default(OsRng, unlocked.inner.primary_key.version());
        if let Err(e) = unlocked
            .inner
            .primary_key
            .set_password_with_s2k(|| (*new_pw).clone(), pri_s2k)
        {
            return PgpUnlockOutcome::Corrupted {
                reason: format!("重新加密主私钥失败: {e}"),
            };
        }
        for sub in &mut unlocked.inner.secret_subkeys {
            let sub_s2k = S2kParams::new_default(OsRng, sub.key.version());
            if let Err(e) = sub
                .key
                .set_password_with_s2k(|| (*new_pw).clone(), sub_s2k)
            {
                return PgpUnlockOutcome::Corrupted {
                    reason: format!("重新加密子私钥失败: {e}"),
                };
            }
        }
    }

    match unlocked.inner.to_armored_string(ArmorOptions::default()) {
        Ok(armored) => PgpUnlockOutcome::Ok { value: armored },
        Err(e) => PgpUnlockOutcome::Corrupted {
            reason: format!("导出新私钥 Armor 失败: {e}"),
        },
    }
}

/// Re-encrypt an armored private key strictly under a NON-EMPTY backup passphrase (`A02`),
/// verifying the output armor is passphrase-protected and decrypts under `backup_pass`.
pub fn export_protected_private_key(
    armored_private_key: &str,
    old_pass: &str,
    backup_pass: &str,
) -> PgpUnlockOutcome<String> {
    if backup_pass.chars().count() < 6 {
        return PgpUnlockOutcome::Corrupted {
            reason: "完整备份导出私钥必须使用至少 6 位非空加密口令".to_string(),
        };
    }
    let re_enc = match change_passphrase(armored_private_key, old_pass, backup_pass) {
        PgpUnlockOutcome::Ok { value } => value,
        other => return other,
    };
    match is_armored_private_key_encrypted(&re_enc) {
        Ok(true) => {}
        _ => {
            return PgpUnlockOutcome::Corrupted {
                reason: "导出的备份私钥未受口令保护".to_string(),
            }
        }
    }
    match verify_passphrase_local(&re_enc, backup_pass) {
        PgpUnlockOutcome::Ok { .. } => PgpUnlockOutcome::Ok { value: re_enc },
        PgpUnlockOutcome::PassphraseMismatch { reason } => {
            PgpUnlockOutcome::Corrupted { reason: format!("备份私钥回读验证失败: {reason}") }
        }
        PgpUnlockOutcome::Corrupted { reason } => PgpUnlockOutcome::Corrupted { reason },
    }
}

/// Encrypt and sign UTF-8 plaintext for a single recipient public key.
pub fn encrypt_for_with_key(
    plaintext: &str,
    recipient_pub_armored: &str,
    signing_key: &UnlockedSecretKey,
) -> Result<Vec<u8>, CoreError> {
    let recipient = parse_public_key_armored_strict(recipient_pub_armored)?;
    encrypt_signed_message_to_keys(plaintext, std::slice::from_ref(&recipient), signing_key)
}

/// Encrypt and sign UTF-8 plaintext for multiple recipient public keys (native OpenPGP multi-PKESK).
pub fn encrypt_for_many_with_key(
    plaintext: &str,
    recipient_pub_armors: &[&str],
    signing_key: &UnlockedSecretKey,
) -> Result<Vec<u8>, CoreError> {
    if recipient_pub_armors.is_empty() {
        return Err(CoreError::InvalidInput("没有可用的收件人公钥".into()));
    }
    if recipient_pub_armors.len() > MAX_PGP_RECIPIENTS {
        return Err(CoreError::InvalidInput(format!(
            "收件人数量超过上限 ({MAX_PGP_RECIPIENTS})"
        )));
    }
    let mut recipients = Vec::with_capacity(recipient_pub_armors.len());
    for &armor in recipient_pub_armors {
        recipients.push(parse_public_key_armored_strict(armor)?);
    }
    encrypt_signed_message_to_keys(plaintext, &recipients, signing_key)
}

/// Statelessly unlock an armored private key, encrypt+sign plaintext for a recipient, and drop/zeroize the key.
pub fn encrypt_with_armored(
    plaintext: &str,
    recipient_pub_armored: &str,
    sender_private_key_armored: &str,
    passphrase: &str,
) -> Result<Vec<u8>, CoreError> {
    let unlocked = match decrypt_private_key_local(sender_private_key_armored, passphrase) {
        PgpUnlockOutcome::Ok { value } => value,
        PgpUnlockOutcome::PassphraseMismatch { reason } => {
            return Err(CoreError::KeyringPassphraseMismatch(reason))
        }
        PgpUnlockOutcome::Corrupted { reason } => return Err(CoreError::InvalidKey(reason)),
    };
    encrypt_for_with_key(plaintext, recipient_pub_armored, &unlocked)
}

/// Decrypt a binary OpenPGP message with `decryption_key` and optionally verify embedded signatures.
pub fn decrypt_from_with_key(
    binary: &[u8],
    decryption_key: &UnlockedSecretKey,
    verification_pub_armored: Option<&str>,
) -> Result<DecryptResult, CoreError> {
    if binary.is_empty() || binary.len() > MAX_PGP_MESSAGE_BYTES {
        return Err(CoreError::InvalidInput(
            "OpenPGP 密文为空或超过长度上限".into(),
        ));
    }
    let verify_key = match verification_pub_armored {
        Some(armor) if !armor.is_empty() => Some(parse_public_key_armored_strict(armor)?),
        _ => None,
    };

    let msg = Message::from_bytes(Cursor::new(binary))
        .map_err(|e| CoreError::Integrity(format!("解析 OpenPGP 消息失败: {e}")))?;
    let (decrypted, _recipient_ids) = msg
        .decrypt(String::new, &[&decryption_key.inner])
        .map_err(|e| CoreError::Crypto(format!("解密 OpenPGP 消息失败: {e}")))?;

    let (lit, sigs) = unwrap_decrypted_message(decrypted, binary.len())?;
    let is_binary_literal = lit.is_binary();
    let lit_bytes = Zeroizing::new(lit.data().to_vec());

    // A19: Attribute `signer_key_id` to the verified signature when verification succeeds,
    // falling back to the first signature's issuer key ID when unverified/absent.
    let mut signature_ok = false;
    let mut verified_signer_key_id: Option<String> = None;
    if let Some(pub_key) = &verify_key {
        for (sig, ops) in &sigs {
            if verify_signature_against_public_key(
                sig,
                lit_bytes.as_slice(),
                pub_key,
                !is_binary_literal,
            ) {
                signature_ok = true;
                verified_signer_key_id = extract_sig_issuer_key_id(sig, ops.as_ref())
                    .or_else(|| Some(format_key_id(&pub_key.primary_key.key_id())));
                break;
            }
        }
    }
    let signer_key_id = verified_signer_key_id.or_else(|| {
        sigs.first()
            .and_then(|(sig, ops)| extract_sig_issuer_key_id(sig, ops.as_ref()))
    });

    // A13: Binary UTF-8 messages decode losslessly (preserving `\r`, `\r\n`, `\n`, and leading BOM);
    // legacy text/UTF8 packets strip at most one leading UTF-8 BOM and normalize `\r\n` -> `\n`.
    let text = if is_binary_literal {
        let raw_str = Zeroizing::new(String::from_utf8_lossy(lit_bytes.as_slice()).into_owned());
        raw_str.to_string()
    } else {
        let decoded_bytes = lit_bytes
            .as_slice()
            .strip_prefix(b"\xEF\xBB\xBF")
            .unwrap_or(lit_bytes.as_slice());
        let raw_str = Zeroizing::new(String::from_utf8_lossy(decoded_bytes).into_owned());
        raw_str.replace("\r\n", "\n")
    };

    Ok(DecryptResult {
        text,
        signature_ok,
        signer_key_id,
    })
}

/// Peek the uppercase 16-hex signing key ID from an unencrypted signed OpenPGP binary message.
/// Returns `None` for encrypted messages or malformed bytes (matching `openpgp.js`).
pub fn peek_signer_key_id(binary: &[u8]) -> Option<String> {
    if binary.is_empty() || binary.len() > MAX_PGP_MESSAGE_BYTES {
        return None;
    }
    let msg = Message::from_bytes(Cursor::new(binary)).ok()?;
    let mut cur = msg;
    let mut decompress_depth = 0usize;
    let mut remaining_budget = MAX_DECOMPRESS_TOTAL_BYTES;
    let mut current_input_len = binary.len();
    loop {
        match cur {
            Message::Signed {
                signature,
                one_pass_signature,
                ..
            } => {
                return extract_sig_issuer_key_id(&signature, one_pass_signature.as_ref());
            }
            Message::Compressed(comp) => {
                if decompress_depth >= MAX_DECOMPRESS_DEPTH {
                    return None;
                }
                decompress_depth += 1;
                let decompressed =
                    decompress_bounded(&comp, current_input_len, &mut remaining_budget).ok()?;
                current_input_len = decompressed.len();
                cur = Message::from_bytes(Cursor::new(decompressed.as_slice())).ok()?;
            }
            Message::Encrypted { .. } | Message::Literal(_) => return None,
        }
    }
}

/// Create a detached binary OpenPGP signature over `data` using an unlocked key and return strict Base64.
pub fn sign_detached_b64_with_key(
    data: &[u8],
    signing_key: &UnlockedSecretKey,
) -> Result<String, CoreError> {
    if data.len() > MAX_PGP_MESSAGE_BYTES {
        return Err(CoreError::InvalidInput("待签名数据超过长度上限".into()));
    }
    let msg = Message::new_literal_bytes("", data);
    let signed = msg
        .sign(
            OsRng,
            &signing_key.inner.primary_key,
            String::new,
            HashAlgorithm::SHA2_256,
        )
        .map_err(|e| CoreError::Crypto(format!("生成 OpenPGP 分离签名失败: {e}")))?;
    let Message::Signed { signature, .. } = signed else {
        return Err(CoreError::Crypto("生成 OpenPGP 签名包结构异常".into()));
    };
    let standalone = StandaloneSignature::new(signature);
    let sig_bytes = standalone
        .to_bytes()
        .map_err(|e| CoreError::Crypto(format!("序列化 OpenPGP 分离签名失败: {e}")))?;
    Ok(encode_b64(&sig_bytes))
}

/// Statelessly unlock an armored private key, produce a Base64 detached binary signature, and drop/zeroize the key.
pub fn sign_detached_with_private_key_b64(
    data: &[u8],
    armored_private_key: &str,
    passphrase: &str,
) -> Result<String, CoreError> {
    let unlocked = match decrypt_private_key_local(armored_private_key, passphrase) {
        PgpUnlockOutcome::Ok { value } => value,
        PgpUnlockOutcome::PassphraseMismatch { reason } => {
            return Err(CoreError::KeyringPassphraseMismatch(reason))
        }
        PgpUnlockOutcome::Corrupted { reason } => return Err(CoreError::InvalidKey(reason)),
    };
    sign_detached_b64_with_key(data, &unlocked)
}

/// Verify raw binary OpenPGP detached signature bytes against an armored public key with optional
/// wall-clock Unix timestamp (`now_unix_secs`) for live challenge expiration checks.
///
/// Enforces size bounds, strict single-block armor + CRC-24, raw-frame single-key invariants
/// (`tag 6 == 1`, `tag 5/7 == 0`, `tag 0 == 0`), full parser consumption, private-key rejection,
/// primary/subkey revocation rejection, key/signature expiration rejection, and `KeyFlags::sign()`.
pub fn verify_detached_bytes_at(
    data: &[u8],
    sig_bytes: &[u8],
    armored_public_key: &str,
    now_unix_secs: Option<u64>,
) -> bool {
    if data.len() > MAX_PGP_MESSAGE_BYTES
        || sig_bytes.is_empty()
        || sig_bytes.len() > MAX_PGP_SIGNATURE_BYTES
        || armored_public_key.len() > MAX_PGP_ARMOR_BYTES
    {
        return false;
    }
    let Ok(pub_key) = parse_public_key_armored_strict(armored_public_key) else {
        return false;
    };
    let Ok(packets) = parse_packets_strict(sig_bytes) else {
        return false;
    };
    if packets.len() != 1 {
        return false;
    }
    let Some(Packet::Signature(sig)) = packets.into_iter().next() else {
        return false;
    };
    verify_signature_against_public_key_at(&sig, data, &pub_key, false, now_unix_secs)
}

/// Verify raw binary OpenPGP detached signature bytes against an armored public key.
/// Shares the exact hardened pipeline of [`verify_detached_b64`].
pub fn verify_detached_bytes(data: &[u8], sig_bytes: &[u8], armored_public_key: &str) -> bool {
    verify_detached_bytes_at(data, sig_bytes, armored_public_key, None)
}

/// Verify a strict Base64-encoded binary OpenPGP detached signature against an armored public key.
/// Rejects private keys, revoked/expired/non-signing keys, non-canonical Base64, oversized inputs,
/// trailing packets, wrong keys, and tampered data.
pub fn verify_detached_b64(data: &[u8], sig_b64: &str, armored_public_key: &str) -> bool {
    if data.len() > MAX_PGP_MESSAGE_BYTES || sig_b64.is_empty() {
        return false;
    }
    let Ok(sig_bytes) =
        decode_strict_b64_bounded(sig_b64, "pgp detached signature", MAX_PGP_SIGNATURE_BYTES)
    else {
        return false;
    };
    verify_detached_bytes(data, &sig_bytes, armored_public_key)
}

/// Encode classic PGP anti-replay context payload (`PIGEON_CTX_V1`) matching `encodePgpContext`.
pub fn encode_pgp_context(
    text: &str,
    from: &str,
    room_id: Option<&str>,
    msg_id: Option<&str>,
    recipients: Option<&[&str]>,
    ts: i64,
) -> Result<String, CoreError> {
    if !(MIN_JS_SAFE_INTEGER..=MAX_JS_SAFE_INTEGER).contains(&ts) {
        return Err(CoreError::InvalidInput(
            "PGP 上下文时间戳超出安全整数范围".into(),
        ));
    }
    let normalized_recipients = recipients.map(|list| {
        let uniq: BTreeSet<String> = list.iter().copied().map(normalize_fpr).collect();
        let mut sorted: Vec<String> = uniq.into_iter().collect();
        sorted.sort_by(|a, b| cmp_utf16(a, b));
        sorted
    });
    let payload = PgpMessageContext {
        v: 1,
        magic: PGP_CTX_MAGIC.to_string(),
        text: text.to_string(),
        ts,
        from: normalize_fpr(from),
        room_id: room_id.filter(|s| !s.is_empty()).map(str::to_string),
        msg_id: msg_id.filter(|s| !s.is_empty()).map(str::to_string),
        recipients: normalized_recipients,
    };
    serde_json::to_string(&payload)
        .map_err(|e| CoreError::InvalidInput(format!("编码 PGP 上下文失败: {e}")))
}

/// Decode a plaintext string that may be a `PIGEON_CTX_V1` envelope, falling back to plain text on mismatch.
/// Enforces exact parity with `decodePgpContext` in `src/lib/pgp.ts`: `ts` must be a finite JS safe integer
/// and unknown extra JSON properties are stripped from the returned canonical `PgpMessageContext`.
pub fn decode_pgp_context(plaintext: &str) -> DecodedPgpContext {
    let fallback = || DecodedPgpContext {
        text: plaintext.to_string(),
        ctx: None,
    };
    let trimmed = trim_ecmascript_whitespace(plaintext);
    if !trimmed.starts_with('{') || !trimmed.contains(PGP_CTX_MAGIC) {
        return fallback();
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
    else {
        return fallback();
    };
    if map.get("v").and_then(json_exact_u32) != Some(1) {
        return fallback();
    }
    if map.get("magic").and_then(|v| v.as_str()) != Some(PGP_CTX_MAGIC) {
        return fallback();
    }
    let Some(text) = map.get("text").and_then(|v| v.as_str()) else {
        return fallback();
    };
    let Some(from) = map.get("from").and_then(|v| v.as_str()) else {
        return fallback();
    };
    let Some(ts) = map.get("ts").and_then(json_exact_i64) else {
        return fallback();
    };
    if !(MIN_JS_SAFE_INTEGER..=MAX_JS_SAFE_INTEGER).contains(&ts) {
        return fallback();
    }
    let msg_id = match map.get("msgId") {
        None => None,
        Some(v) => {
            let Some(s) = v.as_str() else {
                return fallback();
            };
            let len = s.encode_utf16().count();
            if len == 0 || len > 128 {
                return fallback();
            }
            Some(s.to_string())
        }
    };
    let room_id = match map.get("roomId") {
        None => None,
        Some(v) => {
            let Some(s) = v.as_str() else {
                return fallback();
            };
            if s.encode_utf16().count() > 256 {
                return fallback();
            }
            Some(s.to_string())
        }
    };
    let recipients = match map.get("recipients") {
        None => None,
        Some(v) => {
            let Some(arr) = v.as_array() else {
                return fallback();
            };
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return fallback();
                };
                if s.is_empty() {
                    return fallback();
                }
                out.push(s.to_string());
            }
            Some(out)
        }
    };

    DecodedPgpContext {
        text: text.to_string(),
        ctx: Some(PgpMessageContext {
            v: 1,
            magic: PGP_CTX_MAGIC.to_string(),
            text: text.to_string(),
            ts,
            from: from.to_string(),
            room_id,
            msg_id,
            recipients,
        }),
    }
}

/// Safety Number v1: order-independent 60-digit (12×5) double-SHA-256 fingerprint verification code
/// matching `safetyNumber` in `src/lib/pgp.ts`.
pub fn safety_number_v1(fpr_a: &str, fpr_b: &str) -> String {
    let a = normalize_fpr(fpr_a);
    let b = normalize_fpr(fpr_b);
    let (first, second) = if cmp_utf16(&a, &b).is_le() {
        (a, b)
    } else {
        (b, a)
    };
    let combined = format!("{first}{second}");
    let h1 = sha256(combined.as_bytes());
    let h2 = sha256(&h1);
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(&h1);
    buf[32..].copy_from_slice(&h2);

    let mut groups = Vec::with_capacity(12);
    for g in 0..12 {
        let mut v: u64 = 0;
        for i in 0..5 {
            v = (v << 8) | u64::from(buf[g * 5 + i]);
        }
        groups.push(format!("{:05}", v % 100_000));
    }
    groups.join(" ")
}

// ---------- Rust-Resident Private Key Session Store (A02, A04, A08, A09, A10, A14 + RAM-Sealed Custody) ----------

fn pgp_ram_seal_aad(scope: &str, renderer_id: &str, lock_gen: u64, fingerprint: &str) -> Vec<u8> {
    format!("pigeon/ram-seal/pgp/{scope}/v1:{renderer_id}:{lock_gen}:{fingerprint}").into_bytes()
}

struct ActivePgpSession {
    sealed_key: Arc<RamSealedSecret>,
    fingerprint: String,
    renderer_id: String,
    lock_gen: u64,
    session_rev: u64,
    stage_seq: u64,
    commit_token: String,
}

struct StagedPgpKey {
    sealed_key: Arc<RamSealedSecret>,
    fingerprint: String,
    renderer_id: String,
    lock_gen: u64,
    stage_seq: u64,
    request_id: String,
}

struct PendingArmoredKey {
    sealed_armor: Arc<RamSealedSecret>,
    renderer_id: String,
    lock_gen: u64,
}

impl PendingArmoredKey {
    fn seal(
        armored: Zeroizing<String>,
        renderer_id: &str,
        lock_gen: u64,
    ) -> Result<Self, CoreError> {
        let aad = pgp_ram_seal_aad("pending", renderer_id, lock_gen, "armor");
        let sealed = RamSealedSecret::seal(armored.as_bytes(), &aad)?;
        drop(armored);
        Ok(Self {
            sealed_armor: Arc::new(sealed),
            renderer_id: renderer_id.to_string(),
            lock_gen,
        })
    }

    fn open_armor(&self) -> Result<Zeroizing<String>, CoreError> {
        self.sealed_armor.open_with(|plain| {
            let s = std::str::from_utf8(plain)
                .map_err(|_| CoreError::Crypto("unsealed pending PGP armor UTF-8 error".into()))?;
            Ok(Zeroizing::new(s.to_string()))
        })
    }
}

impl fmt::Debug for PendingArmoredKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingArmoredKey")
            .field("renderer_id", &self.renderer_id)
            .field("lock_gen", &self.lock_gen)
            .field("armor", &"[REDACTED]")
            .finish()
    }
}

const MAX_CANCELLED_STAGE_IDS: usize = 256;

struct PgpSessionInner {
    active_renderer_id: Option<String>,
    min_valid_gen: u64,
    max_seen_gen: u64,
    session_rev: u64,
    next_stage_seq: u64,
    in_flight_stages: usize,
    in_flight_pending: usize,
    in_flight_stage_requests: BTreeSet<(String, String)>,
    cancelled_stage_requests: BTreeSet<(String, String)>,
    active: Option<ActivePgpSession>,
    staged: HashMap<String, StagedPgpKey>,
    pending_keys: HashMap<String, PendingArmoredKey>,
}

/// RAII reservation ensuring pending key generation/import/conversion/rotation checks renderer
/// and generation at entry AND re-verifies before inserting into `pending_keys` (`R2-P1-04`).
pub struct PendingIssuanceReservation {
    store: Arc<PgpSessionStore>,
    renderer_id: String,
    lock_gen: u64,
    finished: bool,
}

impl PendingIssuanceReservation {
    pub fn renderer_id(&self) -> &str {
        &self.renderer_id
    }

    pub fn lock_gen(&self) -> u64 {
        self.lock_gen
    }

    /// Commit an armored private key into the pending handle table if `(renderer_id, lock_gen)`
    /// is still live; otherwise drop/zeroize `armored` and reject as stale (`R2-P1-04`).
    pub fn commit(mut self, armored: Zeroizing<String>) -> Result<String, CoreError> {
        let rand_id: [u8; 16] = *random_array()?;
        let token = format!("{PENDING_KEY_HANDLE_PREFIX}{}", hex::encode(rand_id));
        let pending_entry = PendingArmoredKey::seal(armored, &self.renderer_id, self.lock_gen)?;
        let mut guard = self.store.lock_inner()?;
        self.finished = true;
        guard.in_flight_pending = guard.in_flight_pending.saturating_sub(1);
        if guard.active_renderer_id.as_deref() != Some(self.renderer_id.as_str())
            || self.lock_gen < guard.min_valid_gen
        {
            drop(pending_entry);
            return Err(CoreError::InvalidInput(
                "密钥操作期间会话已锁定或重载，已安全丢弃待提交私钥句柄".into(),
            ));
        }
        if guard.pending_keys.len() >= MAX_PENDING_KEYS {
            drop(pending_entry);
            return Err(CoreError::InvalidInput(
                "待提交私钥句柄数量已达上限".into(),
            ));
        }
        guard.max_seen_gen = guard.max_seen_gen.max(self.lock_gen);
        guard.pending_keys.insert(token.clone(), pending_entry);
        Ok(token)
    }
}

impl Drop for PendingIssuanceReservation {
    fn drop(&mut self) {
        if !self.finished {
            if let Ok(mut guard) = self.store.inner.lock() {
                guard.in_flight_pending = guard.in_flight_pending.saturating_sub(1);
            }
        }
    }
}

/// RAII reservation for an in-flight `stage_decrypt` bound to a client-known `request_id` (`R2-P1-02`).
pub struct StageDecryptReservation {
    store: Arc<PgpSessionStore>,
    renderer_id: String,
    lock_gen: u64,
    request_id: String,
    finished: bool,
}

impl StageDecryptReservation {
    pub fn renderer_id(&self) -> &str {
        &self.renderer_id
    }

    pub fn lock_gen(&self) -> u64 {
        self.lock_gen
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    fn release_locked(&mut self, guard: &mut PgpSessionInner) {
        if !self.finished {
            self.finished = true;
            guard.in_flight_stages = guard.in_flight_stages.saturating_sub(1);
            guard
                .in_flight_stage_requests
                .remove(&(self.renderer_id.clone(), self.request_id.clone()));
        }
    }
}

impl Drop for StageDecryptReservation {
    fn drop(&mut self) {
        if !self.finished {
            self.finished = true;
            if let Ok(mut guard) = self.store.inner.lock() {
                guard.in_flight_stages = guard.in_flight_stages.saturating_sub(1);
                guard
                    .in_flight_stage_requests
                    .remove(&(self.renderer_id.clone(), self.request_id.clone()));
            }
        }
    }
}

struct InFlightStageGuard<'a> {
    store: &'a PgpSessionStore,
    key: (String, String),
}

impl Drop for InFlightStageGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.store.inner.lock() {
            guard.in_flight_stages = guard.in_flight_stages.saturating_sub(1);
            guard.in_flight_stage_requests.remove(&self.key);
        }
    }
}

/// Race-free, monotonic-generation store holding unlocked OpenPGP private keys and pending
/// armored key handles strictly inside Rust memory.
///
/// Expensive S2K / encryption / decryption / signing operations execute outside the internal mutex,
/// and `(renderer_id, lock_gen, session_rev, stage_seq)` guards are re-verified on insert and
/// completion so concurrent locks, renderer reloads, handle discards, or resets never leak or
/// resurrect stale key material.
pub struct PgpSessionStore {
    inner: Mutex<PgpSessionInner>,
}

impl Default for PgpSessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PgpSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.inner.lock() {
            Ok(guard) => f
                .debug_struct("PgpSessionStore")
                .field("unlocked", &guard.active.is_some())
                .field("min_valid_gen", &guard.min_valid_gen)
                .field("session_rev", &guard.session_rev)
                .field("staged_count", &guard.staged.len())
                .field("pending_key_count", &guard.pending_keys.len())
                .finish(),
            Err(_) => f
                .debug_struct("PgpSessionStore")
                .field("state", &"<poisoned>")
                .finish(),
        }
    }
}

impl PgpSessionStore {
    /// Create an empty, locked session store starting at generation `0`.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(PgpSessionInner {
                active_renderer_id: None,
                min_valid_gen: 0,
                max_seen_gen: 0,
                session_rev: 0,
                next_stage_seq: 1,
                in_flight_stages: 0,
                in_flight_pending: 0,
                in_flight_stage_requests: BTreeSet::new(),
                cancelled_stage_requests: BTreeSet::new(),
                active: None,
                staged: HashMap::new(),
                pending_keys: HashMap::new(),
            }),
        }
    }

    fn lock_inner(&self) -> Result<std::sync::MutexGuard<'_, PgpSessionInner>, CoreError> {
        self.inner
            .lock()
            .map_err(|_| CoreError::LocalCryptoUnavailable("PGP 会话存储锁异常".into()))
    }

    fn ensure_active_renderer(guard: &PgpSessionInner, renderer_id: &str) -> Result<(), CoreError> {
        if renderer_id.is_empty() || guard.active_renderer_id.as_deref() != Some(renderer_id) {
            return Err(CoreError::InvalidInput(
                "渲染进程会话标识无效或已过期，请重新初始化会话".into(),
            ));
        }
        Ok(())
    }

    /// Initialize a fresh renderer session, atomically retiring any prior renderer's active,
    /// staged, and pending keys and advancing `min_valid_gen` and `session_rev` (`A08`).
    pub fn init_session(&self) -> Result<SessionInitResult, CoreError> {
        let rand_id: [u8; 16] = *random_array()?;
        let renderer_id = format!("pgp_r_{}", hex::encode(rand_id));
        let mut guard = self.lock_inner()?;
        let next_floor = guard
            .min_valid_gen
            .max(guard.max_seen_gen)
            .saturating_add(1);
        guard.min_valid_gen = next_floor;
        guard.max_seen_gen = next_floor;
        guard.session_rev = guard.session_rev.saturating_add(1);
        guard.active = None;
        guard.staged.clear();
        guard.pending_keys.clear();
        guard.cancelled_stage_requests.clear();
        guard.active_renderer_id = Some(renderer_id.clone());
        Ok(SessionInitResult {
            renderer_id,
            floor: guard.min_valid_gen,
            session_rev: guard.session_rev,
        })
    }

    /// Verify that `renderer_id` is the current active renderer and `lock_gen >= min_valid_gen` (`R2-P0-02`).
    pub fn verify_renderer_and_gen(
        &self,
        renderer_id: &str,
        lock_gen: u64,
    ) -> Result<(), CoreError> {
        let guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput(
                "会话锁定代次已过期，操作已拒绝".into(),
            ));
        }
        Ok(())
    }

    /// Verify that `(renderer_id, lock_gen, session_rev)` matches the currently active unlocked
    /// session and return its lowercase fingerprint (`R2-P0-01`, `R2-P0-02`).
    pub fn verify_active_session_fingerprint(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        session_rev: u64,
    ) -> Result<String, CoreError> {
        let guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput("私钥会话已锁定，代次已过期".into()));
        }
        let active = guard
            .active
            .as_ref()
            .ok_or_else(|| CoreError::LocalCryptoUnavailable("私钥未解锁，请先输入口令解锁".into()))?;
        if active.renderer_id != renderer_id
            || active.lock_gen != lock_gen
            || active.session_rev != session_rev
        {
            return Err(CoreError::InvalidInput(
                "私钥会话代次或修订号不匹配，请重新解锁".into(),
            ));
        }
        Ok(active.fingerprint.clone())
    }

    /// Synchronously reserve a pending key issuance slot bound to `(renderer_id, lock_gen)` BEFORE
    /// running expensive keygen/import/conversion/rotation work (`R2-P1-04`).
    pub fn begin_pending_issuance(
        self: &Arc<Self>,
        renderer_id: &str,
        lock_gen: u64,
    ) -> Result<PendingIssuanceReservation, CoreError> {
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput(
                "会话锁定代次已过期，已中止私钥句柄签发".into(),
            ));
        }
        if guard.pending_keys.len().saturating_add(guard.in_flight_pending) >= MAX_PENDING_KEYS {
            return Err(CoreError::InvalidInput(
                "待提交私钥句柄数量已达上限".into(),
            ));
        }
        guard.max_seen_gen = guard.max_seen_gen.max(lock_gen);
        guard.in_flight_pending = guard.in_flight_pending.saturating_add(1);
        Ok(PendingIssuanceReservation {
            store: Arc::clone(self),
            renderer_id: renderer_id.to_string(),
            lock_gen,
            finished: false,
        })
    }

    /// Store an armored private key inside Rust memory behind an opaque handle token (`A02`, `R2-P1-04`).
    pub fn store_pending_key(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        armored: Zeroizing<String>,
    ) -> Result<String, CoreError> {
        let rand_id: [u8; 16] = *random_array()?;
        let token = format!("{PENDING_KEY_HANDLE_PREFIX}{}", hex::encode(rand_id));
        let pending_entry = PendingArmoredKey::seal(armored, renderer_id, lock_gen)?;
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput(
                "会话锁定代次已过期，已拒绝写入待提交私钥句柄".into(),
            ));
        }
        if guard.pending_keys.len().saturating_add(guard.in_flight_pending) >= MAX_PENDING_KEYS {
            return Err(CoreError::InvalidInput(
                "待提交私钥句柄数量已达上限".into(),
            ));
        }
        guard.max_seen_gen = guard.max_seen_gen.max(lock_gen);
        guard.pending_keys.insert(token.clone(), pending_entry);
        Ok(token)
    }

    /// Resolve an opaque pending key handle token to a `Zeroizing<String>` inside Rust, enforcing
    /// live renderer ownership and monotonic `lock_gen` (`A02`, `R2-P0-02`).
    pub fn get_pending_key(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        token: &str,
    ) -> Result<Zeroizing<String>, CoreError> {
        let guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput("会话已锁定，待提交私钥句柄已失效".into()));
        }
        let entry = guard
            .pending_keys
            .get(token)
            .ok_or_else(|| CoreError::InvalidInput("待提交私钥句柄不存在或已释放".into()))?;
        if entry.renderer_id != renderer_id || entry.lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput("待提交私钥句柄不属于当前有效会话".into()));
        }
        entry.open_armor()
    }

    /// Re-verify after crypto execution that a pending key handle and `(renderer_id, lock_gen)`
    /// are still valid (`R2-P0-02`).
    pub fn verify_pending_key_still_valid(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        token: &str,
    ) -> Result<(), CoreError> {
        let guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput("操作期间会话已锁定，结果已丢弃".into()));
        }
        let entry = guard
            .pending_keys
            .get(token)
            .ok_or_else(|| CoreError::InvalidInput("操作期间待提交私钥句柄已释放，结果已丢弃".into()))?;
        if entry.renderer_id != renderer_id || entry.lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput("操作期间待提交私钥句柄已失效，结果已丢弃".into()));
        }
        Ok(())
    }

    /// Resolve a pending key handle belonging to the currently active renderer (for DB persistence commands).
    pub fn resolve_pending_key_for_active_renderer(
        &self,
        token: &str,
        expected_renderer_id: Option<&str>,
        expected_lock_gen: Option<u64>,
    ) -> Result<Zeroizing<String>, CoreError> {
        let guard = self.lock_inner()?;
        let active_rid = guard
            .active_renderer_id
            .as_deref()
            .ok_or_else(|| CoreError::InvalidInput("尚未初始化原生会话，无法解析私钥句柄".into()))?;
        if let Some(exp_rid) = expected_renderer_id {
            if exp_rid.is_empty() || exp_rid != active_rid {
                return Err(CoreError::InvalidInput(
                    "渲染进程会话标识无效或已过期，拒绝解析待提交私钥句柄".into(),
                ));
            }
        }
        if let Some(exp_gen) = expected_lock_gen {
            if exp_gen < guard.min_valid_gen {
                return Err(CoreError::InvalidInput(
                    "会话锁定代次已过期，拒绝解析待提交私钥句柄".into(),
                ));
            }
        }
        let entry = guard
            .pending_keys
            .get(token)
            .ok_or_else(|| CoreError::InvalidInput("待提交私钥句柄不存在或已释放".into()))?;
        if entry.renderer_id != active_rid || entry.lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput("待提交私钥句柄不属于当前活动会话".into()));
        }
        entry.open_armor()
    }

    /// Idempotently discard and zeroize a pending armored key handle token (`A02`).
    pub fn discard_pending_key(&self, renderer_id: &str, token: &str) -> Result<(), CoreError> {
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if guard
            .pending_keys
            .get(token)
            .is_some_and(|e| e.renderer_id == renderer_id)
        {
            let _ = guard.pending_keys.remove(token);
        }
        Ok(())
    }

    fn validate_stage_request_id(request_id: &str) -> Result<(), CoreError> {
        if request_id.is_empty() || request_id.len() > 128 {
            return Err(CoreError::InvalidInput("无效的暂存解密请求标识".into()));
        }
        Ok(())
    }

    /// Synchronously reserve an in-flight stage slot bound to client-known `request_id` BEFORE
    /// reading DB or running S2K (`R2-P0-02`, `R2-P1-02`, `A14`).
    pub fn begin_stage_decrypt(
        self: &Arc<Self>,
        renderer_id: &str,
        lock_gen: u64,
        request_id: &str,
    ) -> Result<StageDecryptReservation, CoreError> {
        Self::validate_stage_request_id(request_id)?;
        let req_key = (renderer_id.to_string(), request_id.to_string());
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput(
                "会话锁定代次已过期，已中止私钥暂存解密".into(),
            ));
        }
        if guard.cancelled_stage_requests.remove(&req_key) {
            return Err(CoreError::InvalidInput(
                "暂存解密请求已被取消，操作已中止".into(),
            ));
        }
        if guard.in_flight_stage_requests.contains(&req_key)
            || guard
                .staged
                .values()
                .any(|v| v.renderer_id == renderer_id && v.request_id == request_id)
        {
            return Err(CoreError::InvalidInput("重复的暂存解密请求标识".into()));
        }
        if guard.staged.len().saturating_add(guard.in_flight_stages) >= MAX_STAGED_KEYS {
            return Err(CoreError::InvalidInput(
                "暂存私钥句柄数量已达上限".into(),
            ));
        }
        guard.max_seen_gen = guard.max_seen_gen.max(lock_gen);
        guard.in_flight_stages = guard.in_flight_stages.saturating_add(1);
        guard.in_flight_stage_requests.insert(req_key);
        Ok(StageDecryptReservation {
            store: Arc::clone(self),
            renderer_id: renderer_id.to_string(),
            lock_gen,
            request_id: request_id.to_string(),
            finished: false,
        })
    }

    /// Complete a previously reserved `stage_decrypt` operation (`R2-P1-02`).
    pub fn complete_stage_decrypt(
        &self,
        mut reservation: StageDecryptReservation,
        armored_private_key: &str,
        passphrase: &str,
    ) -> Result<PgpUnlockOutcome<StagedKeyInfo>, CoreError> {
        let renderer_id = reservation.renderer_id.clone();
        let lock_gen = reservation.lock_gen;
        let request_id = reservation.request_id.clone();
        let req_key = (renderer_id.clone(), request_id.clone());

        let outcome = decrypt_private_key_local(armored_private_key, passphrase);
        let unlocked = match outcome {
            PgpUnlockOutcome::Ok { value } => value,
            PgpUnlockOutcome::PassphraseMismatch { reason } => {
                let mut guard = self.lock_inner()?;
                reservation.release_locked(&mut guard);
                if guard.cancelled_stage_requests.remove(&req_key) {
                    return Err(CoreError::InvalidInput(
                        "暂存私钥解密请求已取消，操作已中止".into(),
                    ));
                }
                Self::ensure_active_renderer(&guard, &renderer_id)?;
                if lock_gen < guard.min_valid_gen {
                    return Err(CoreError::InvalidInput(
                        "私钥解密期间会话已锁定，操作已中止".into(),
                    ));
                }
                return Ok(PgpUnlockOutcome::PassphraseMismatch { reason });
            }
            PgpUnlockOutcome::Corrupted { reason } => {
                let mut guard = self.lock_inner()?;
                reservation.release_locked(&mut guard);
                if guard.cancelled_stage_requests.remove(&req_key) {
                    return Err(CoreError::InvalidInput(
                        "暂存私钥解密请求已取消，操作已中止".into(),
                    ));
                }
                Self::ensure_active_renderer(&guard, &renderer_id)?;
                if lock_gen < guard.min_valid_gen {
                    return Err(CoreError::InvalidInput(
                        "私钥解密期间会话已锁定，操作已中止".into(),
                    ));
                }
                return Ok(PgpUnlockOutcome::Corrupted { reason });
            }
        };

        let rand_id: [u8; 16] = *random_array()?;
        let handle_id = format!("pgp_h_{}", hex::encode(rand_id));
        let aad = pgp_ram_seal_aad("session", &renderer_id, lock_gen, unlocked.fingerprint());
        let (sealed_key, fingerprint) = unlocked.into_ram_sealed(&aad)?;

        let mut guard = self.lock_inner()?;
        reservation.release_locked(&mut guard);
        if guard.cancelled_stage_requests.remove(&req_key) {
            drop(sealed_key);
            return Err(CoreError::InvalidInput(
                "暂存私钥解密请求已取消，已安全丢弃暂存私钥".into(),
            ));
        }
        if guard.active_renderer_id.as_deref() != Some(renderer_id.as_str())
            || lock_gen < guard.min_valid_gen
        {
            drop(sealed_key);
            return Err(CoreError::InvalidInput(
                "私钥解密期间会话已锁定，已安全丢弃暂存私钥".into(),
            ));
        }
        if guard.staged.len() >= MAX_STAGED_KEYS {
            drop(sealed_key);
            return Err(CoreError::InvalidInput(
                "暂存私钥句柄数量已达上限".into(),
            ));
        }
        guard.max_seen_gen = guard.max_seen_gen.max(lock_gen);
        let stage_seq = guard.next_stage_seq;
        guard.next_stage_seq = guard.next_stage_seq.saturating_add(1);
        guard.staged.insert(
            handle_id.clone(),
            StagedPgpKey {
                sealed_key,
                fingerprint: fingerprint.clone(),
                renderer_id,
                lock_gen,
                stage_seq,
                request_id,
            },
        );

        Ok(PgpUnlockOutcome::Ok {
            value: StagedKeyInfo {
                handle_id,
                fingerprint,
                lock_gen,
                stage_seq,
            },
        })
    }

    /// Decrypt and stage a private key under `(renderer_id, lock_gen, request_id)` without activating it.
    pub fn stage_decrypt(
        &self,
        renderer_id: &str,
        armored_private_key: &str,
        passphrase: &str,
        lock_gen: u64,
        request_id: &str,
    ) -> Result<PgpUnlockOutcome<StagedKeyInfo>, CoreError> {
        Self::validate_stage_request_id(request_id)?;
        let req_key = (renderer_id.to_string(), request_id.to_string());
        {
            let mut guard = self.lock_inner()?;
            Self::ensure_active_renderer(&guard, renderer_id)?;
            if lock_gen < guard.min_valid_gen {
                return Err(CoreError::InvalidInput(
                    "会话锁定代次已过期，已中止私钥暂存解密".into(),
                ));
            }
            if guard.cancelled_stage_requests.remove(&req_key) {
                return Err(CoreError::InvalidInput(
                    "暂存解密请求已被取消，操作已中止".into(),
                ));
            }
            if guard.in_flight_stage_requests.contains(&req_key)
                || guard
                    .staged
                    .values()
                    .any(|v| v.renderer_id == renderer_id && v.request_id == request_id)
            {
                return Err(CoreError::InvalidInput("重复的暂存解密请求标识".into()));
            }
            guard.max_seen_gen = guard.max_seen_gen.max(lock_gen);
            if guard.staged.len().saturating_add(guard.in_flight_stages) >= MAX_STAGED_KEYS {
                return Err(CoreError::InvalidInput(
                    "暂存私钥句柄数量已达上限".into(),
                ));
            }
            guard.in_flight_stages = guard.in_flight_stages.saturating_add(1);
            guard.in_flight_stage_requests.insert(req_key.clone());
        }
        let _in_flight_guard = InFlightStageGuard {
            store: self,
            key: req_key.clone(),
        };

        let outcome = decrypt_private_key_local(armored_private_key, passphrase);
        let unlocked = match outcome {
            PgpUnlockOutcome::Ok { value } => value,
            PgpUnlockOutcome::PassphraseMismatch { reason } => {
                let mut guard = self.lock_inner()?;
                if guard.cancelled_stage_requests.remove(&req_key) {
                    return Err(CoreError::InvalidInput(
                        "暂存私钥解密请求已取消，操作已中止".into(),
                    ));
                }
                Self::ensure_active_renderer(&guard, renderer_id)?;
                if lock_gen < guard.min_valid_gen {
                    return Err(CoreError::InvalidInput(
                        "私钥解密期间会话已锁定，操作已中止".into(),
                    ));
                }
                return Ok(PgpUnlockOutcome::PassphraseMismatch { reason });
            }
            PgpUnlockOutcome::Corrupted { reason } => {
                let mut guard = self.lock_inner()?;
                if guard.cancelled_stage_requests.remove(&req_key) {
                    return Err(CoreError::InvalidInput(
                        "暂存私钥解密请求已取消，操作已中止".into(),
                    ));
                }
                Self::ensure_active_renderer(&guard, renderer_id)?;
                if lock_gen < guard.min_valid_gen {
                    return Err(CoreError::InvalidInput(
                        "私钥解密期间会话已锁定，操作已中止".into(),
                    ));
                }
                return Ok(PgpUnlockOutcome::Corrupted { reason });
            }
        };

        let rand_id: [u8; 16] = *random_array()?;
        let handle_id = format!("pgp_h_{}", hex::encode(rand_id));
        let aad = pgp_ram_seal_aad("session", renderer_id, lock_gen, unlocked.fingerprint());
        let (sealed_key, fingerprint) = unlocked.into_ram_sealed(&aad)?;

        let mut guard = self.lock_inner()?;
        if guard.cancelled_stage_requests.remove(&req_key) {
            drop(sealed_key);
            return Err(CoreError::InvalidInput(
                "暂存私钥解密请求已取消，已安全丢弃暂存私钥".into(),
            ));
        }
        if guard.active_renderer_id.as_deref() != Some(renderer_id)
            || lock_gen < guard.min_valid_gen
        {
            drop(sealed_key);
            return Err(CoreError::InvalidInput(
                "私钥解密期间会话已锁定，已安全丢弃暂存私钥".into(),
            ));
        }
        if guard.staged.len() >= MAX_STAGED_KEYS {
            drop(sealed_key);
            return Err(CoreError::InvalidInput(
                "暂存私钥句柄数量已达上限".into(),
            ));
        }
        guard.max_seen_gen = guard.max_seen_gen.max(lock_gen);
        let stage_seq = guard.next_stage_seq;
        guard.next_stage_seq = guard.next_stage_seq.saturating_add(1);
        guard.staged.insert(
            handle_id.clone(),
            StagedPgpKey {
                sealed_key,
                fingerprint: fingerprint.clone(),
                renderer_id: renderer_id.to_string(),
                lock_gen,
                stage_seq,
                request_id: request_id.to_string(),
            },
        );

        Ok(PgpUnlockOutcome::Ok {
            value: StagedKeyInfo {
                handle_id,
                fingerprint,
                lock_gen,
                stage_seq,
            },
        })
    }

    /// Idempotently cancel a client-known stage request: removes any staged entry created by
    /// `(renderer_id, request_id, lock_gen)` and marks any in-flight request cancelled without
    /// disturbing other concurrent staged handles (`R2-P1-02`).
    pub fn cancel_stage_request(
        &self,
        renderer_id: &str,
        request_id: &str,
        lock_gen: u64,
    ) -> Result<usize, CoreError> {
        Self::validate_stage_request_id(request_id)?;
        let req_key = (renderer_id.to_string(), request_id.to_string());
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        let before = guard.staged.len();
        guard.staged.retain(|_, v| {
            !(v.renderer_id == renderer_id
                && v.request_id == request_id
                && v.lock_gen == lock_gen)
        });
        let removed = before.saturating_sub(guard.staged.len());
        if removed == 0
            && lock_gen >= guard.min_valid_gen
            && (guard.in_flight_stage_requests.contains(&req_key)
                || guard.cancelled_stage_requests.len() < MAX_CANCELLED_STAGE_IDS)
        {
            guard.cancelled_stage_requests.insert(req_key);
        }
        Ok(removed)
    }

    fn snapshot_staged_key(
        &self,
        renderer_id: &str,
        handle_id: &str,
        lock_gen: u64,
    ) -> Result<(Arc<RamSealedSecret>, String, u64), CoreError> {
        let guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput("会话已锁定，暂存私钥句柄已失效".into()));
        }
        let entry = guard
            .staged
            .get(handle_id)
            .ok_or_else(|| CoreError::InvalidInput("暂存私钥句柄不存在或已释放".into()))?;
        if entry.renderer_id != renderer_id || entry.lock_gen != lock_gen {
            return Err(CoreError::InvalidInput("暂存私钥句柄代次或会话不匹配".into()));
        }
        Ok((
            Arc::clone(&entry.sealed_key),
            entry.fingerprint.clone(),
            entry.stage_seq,
        ))
    }

    fn verify_staged_still_valid(
        &self,
        renderer_id: &str,
        handle_id: &str,
        lock_gen: u64,
        stage_seq: u64,
    ) -> Result<(), CoreError> {
        let guard = self.lock_inner()?;
        if guard.active_renderer_id.as_deref() != Some(renderer_id)
            || lock_gen < guard.min_valid_gen
            || guard.staged.get(handle_id).is_none_or(|e| {
                e.renderer_id != renderer_id
                    || e.lock_gen != lock_gen
                    || e.stage_seq != stage_seq
            })
        {
            return Err(CoreError::InvalidInput(
                "操作期间暂存私钥句柄已释放或会话已锁定，结果已丢弃".into(),
            ));
        }
        Ok(())
    }

    /// Produce a detached signature using a staged (uncommitted) key handle bound to `(renderer_id, lock_gen)`.
    /// Unseals the RAM-sealed key only for the duration of signing, then immediately zeroizes it (`A10`).
    pub fn sign_detached_with_staged(
        &self,
        renderer_id: &str,
        handle_id: &str,
        lock_gen: u64,
        data: &[u8],
    ) -> Result<String, CoreError> {
        let (sealed_key, fp, stage_seq) =
            self.snapshot_staged_key(renderer_id, handle_id, lock_gen)?;
        let sig = UnlockedSecretKey::open_from_ram_sealed(&sealed_key, &fp, |key| {
            sign_detached_b64_with_key(data, key)
        })?;
        drop(sealed_key);
        self.verify_staged_still_valid(renderer_id, handle_id, lock_gen, stage_seq)?;
        Ok(sig)
    }

    /// Encrypt and sign plaintext using a staged (uncommitted) key handle bound to `(renderer_id, lock_gen)`.
    /// Unseals the RAM-sealed key only for the duration of encryption, then immediately zeroizes it (`A10`).
    pub fn encrypt_with_staged(
        &self,
        renderer_id: &str,
        handle_id: &str,
        lock_gen: u64,
        plaintext: &str,
        recipient_pub_armor: &str,
    ) -> Result<Vec<u8>, CoreError> {
        let (sealed_key, fp, stage_seq) =
            self.snapshot_staged_key(renderer_id, handle_id, lock_gen)?;
        let ct = UnlockedSecretKey::open_from_ram_sealed(&sealed_key, &fp, |key| {
            encrypt_for_with_key(plaintext, recipient_pub_armor, key)
        })?;
        drop(sealed_key);
        self.verify_staged_still_valid(renderer_id, handle_id, lock_gen, stage_seq)?;
        Ok(ct)
    }

    /// Atomically promote a staged key handle to the active unlocked session, enforcing
    /// `expected_session_rev`, monotonic `(lock_gen, stage_seq)`, and binding `commit_token` (`A04`, `A09`).
    pub fn commit_staged(
        &self,
        renderer_id: &str,
        handle_id: &str,
        lock_gen: u64,
        expected_session_rev: u64,
        commit_token: &str,
    ) -> Result<CommitResult, CoreError> {
        if commit_token.is_empty() || commit_token.len() > 128 {
            return Err(CoreError::InvalidInput("无效的提交令牌".into()));
        }
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            if guard
                .staged
                .get(handle_id)
                .is_some_and(|e| e.lock_gen < guard.min_valid_gen)
            {
                let _ = guard.staged.remove(handle_id);
            }
            return Err(CoreError::InvalidInput(
                "会话锁定代次已过期，拒绝提交暂存私钥".into(),
            ));
        }
        if guard.session_rev != expected_session_rev {
            return Err(CoreError::InvalidInput(
                "会话状态修订号已变更，拒绝乱序或过期提交".into(),
            ));
        }
        let (matches_owner, entry_stage_seq) = {
            let e = guard
                .staged
                .get(handle_id)
                .ok_or_else(|| CoreError::InvalidInput("暂存私钥句柄不存在或已被清理".into()))?;
            (e.renderer_id == renderer_id && e.lock_gen == lock_gen, e.stage_seq)
        };
        if !matches_owner {
            return Err(CoreError::InvalidInput(
                "暂存私钥句柄与当前会话或锁定代次不匹配".into(),
            ));
        }
        if let Some(active) = &guard.active {
            let newer = lock_gen > active.lock_gen
                || (lock_gen == active.lock_gen && entry_stage_seq > active.stage_seq);
            if !newer {
                return Err(CoreError::InvalidInput(
                    "拒绝以更旧代次或更早暂存的私钥覆盖当前活动会话".into(),
                ));
            }
        }
        let entry = guard
            .staged
            .remove(handle_id)
            .ok_or_else(|| CoreError::InvalidInput("暂存私钥句柄不存在或已被清理".into()))?;
        guard.max_seen_gen = guard.max_seen_gen.max(lock_gen);
        guard.session_rev = guard.session_rev.saturating_add(1);
        let new_rev = guard.session_rev;
        let fp = entry.fingerprint.clone();
        guard.active = Some(ActivePgpSession {
            sealed_key: entry.sealed_key,
            fingerprint: entry.fingerprint,
            renderer_id: renderer_id.to_string(),
            lock_gen: entry.lock_gen,
            session_rev: new_rev,
            stage_seq: entry.stage_seq,
            commit_token: commit_token.to_string(),
        });
        Ok(CommitResult {
            fingerprint: fp,
            session_rev: new_rev,
        })
    }

    /// Surgically revoke a specific commit attempt (if it became active with `commit_token`)
    /// and/or discard its staged handle without disturbing any newer unrelated session (`A04`, `A09`).
    pub fn revoke_commit_or_staged(
        &self,
        renderer_id: &str,
        handle_id: Option<&str>,
        commit_token: &str,
        lock_gen: u64,
    ) -> Result<u64, CoreError> {
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if let Some(hid) = handle_id {
            if guard
                .staged
                .get(hid)
                .is_some_and(|e| e.renderer_id == renderer_id)
            {
                let _ = guard.staged.remove(hid);
            }
        }
        if guard.active.as_ref().is_some_and(|a| {
            a.renderer_id == renderer_id
                && a.lock_gen == lock_gen
                && !commit_token.is_empty()
                && a.commit_token == commit_token
        }) {
            guard.active = None;
            guard.session_rev = guard.session_rev.saturating_add(1);
        }
        Ok(guard.session_rev)
    }

    /// Idempotently discard and zeroize a single staged key handle if present.
    pub fn discard_staged(&self, renderer_id: &str, handle_id: &str) -> Result<(), CoreError> {
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if guard
            .staged
            .get(handle_id)
            .is_some_and(|e| e.renderer_id == renderer_id)
        {
            let _ = guard.staged.remove(handle_id);
        }
        Ok(())
    }

    /// Discard all staged handles for `(renderer_id, lock_gen)` (used when stage reply is malformed, `A04`).
    pub fn discard_staged_for_gen(
        &self,
        renderer_id: &str,
        lock_gen: u64,
    ) -> Result<usize, CoreError> {
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        let before = guard.staged.len();
        guard
            .staged
            .retain(|_, v| !(v.renderer_id == renderer_id && v.lock_gen == lock_gen));
        Ok(before.saturating_sub(guard.staged.len()))
    }

    /// Advance `min_valid_gen` monotonically and drop/zeroize any active or staged keys older than it.
    /// Returns the authoritative post-update `{ floor, session_rev }`.
    pub fn lock(&self, renderer_id: &str, min_valid_gen: u64) -> Result<LockResult, CoreError> {
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        let prev_floor = guard.min_valid_gen;
        guard.min_valid_gen = guard.min_valid_gen.max(min_valid_gen);
        guard.max_seen_gen = guard.max_seen_gen.max(guard.min_valid_gen);
        let floor = guard.min_valid_gen;
        let dropped_active = guard.active.as_ref().is_some_and(|a| a.lock_gen < floor);
        if dropped_active {
            guard.active = None;
        }
        if dropped_active || floor > prev_floor {
            guard.session_rev = guard.session_rev.saturating_add(1);
        }
        guard.pending_keys.retain(|_, v| v.lock_gen >= floor);
        guard.staged.retain(|_, v| v.lock_gen >= floor);
        Ok(LockResult {
            floor,
            session_rev: guard.session_rev,
        })
    }

    /// Immediately clear all active, staged, and pending keys and advance `min_valid_gen` &
    /// `session_rev` past all seen generations. Used before destructive DB/file resets (`A03`).
    pub fn lock_all_now(&self) -> Result<LockResult, CoreError> {
        let mut guard = self.lock_inner()?;
        let highest = guard.min_valid_gen.max(guard.max_seen_gen);
        let next_gen = highest.saturating_add(1);
        guard.min_valid_gen = next_gen;
        guard.max_seen_gen = next_gen;
        guard.session_rev = guard.session_rev.saturating_add(1);
        guard.active = None;
        guard.staged.clear();
        guard.pending_keys.clear();
        guard.cancelled_stage_requests.clear();
        Ok(LockResult {
            floor: next_gen,
            session_rev: guard.session_rev,
        })
    }

    fn snapshot_active_key(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        session_rev: u64,
    ) -> Result<(Arc<RamSealedSecret>, String), CoreError> {
        let guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput("私钥会话已锁定，代次已过期".into()));
        }
        let active = guard
            .active
            .as_ref()
            .ok_or_else(|| CoreError::LocalCryptoUnavailable("私钥未解锁，请先输入口令解锁".into()))?;
        if active.renderer_id != renderer_id
            || active.lock_gen != lock_gen
            || active.session_rev != session_rev
        {
            return Err(CoreError::InvalidInput("私钥会话代次或修订号不匹配，请重新解锁".into()));
        }
        Ok((Arc::clone(&active.sealed_key), active.fingerprint.clone()))
    }

    fn verify_active_still_valid(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        session_rev: u64,
    ) -> Result<(), CoreError> {
        let guard = self.lock_inner()?;
        if guard.active_renderer_id.as_deref() != Some(renderer_id)
            || lock_gen < guard.min_valid_gen
            || guard.active.as_ref().is_none_or(|a| {
                a.renderer_id != renderer_id
                    || a.lock_gen != lock_gen
                    || a.session_rev != session_rev
            })
        {
            return Err(CoreError::InvalidInput("操作期间私钥会话已锁定或变更".into()));
        }
        Ok(())
    }

    /// Encrypt and sign plaintext for a single recipient using the active RAM-sealed session.
    pub fn encrypt_for_active(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        session_rev: u64,
        plaintext: &str,
        recipient_pub_armor: &str,
    ) -> Result<Vec<u8>, CoreError> {
        let (sealed_key, fp) = self.snapshot_active_key(renderer_id, lock_gen, session_rev)?;
        let ct = UnlockedSecretKey::open_from_ram_sealed(&sealed_key, &fp, |key| {
            encrypt_for_with_key(plaintext, recipient_pub_armor, key)
        })?;
        drop(sealed_key);
        self.verify_active_still_valid(renderer_id, lock_gen, session_rev)?;
        Ok(ct)
    }

    /// Encrypt and sign plaintext for multiple recipients using the active RAM-sealed session.
    pub fn encrypt_for_many_active(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        session_rev: u64,
        plaintext: &str,
        recipient_pub_armors: &[&str],
    ) -> Result<Vec<u8>, CoreError> {
        let (sealed_key, fp) = self.snapshot_active_key(renderer_id, lock_gen, session_rev)?;
        let ct = UnlockedSecretKey::open_from_ram_sealed(&sealed_key, &fp, |key| {
            encrypt_for_many_with_key(plaintext, recipient_pub_armors, key)
        })?;
        drop(sealed_key);
        self.verify_active_still_valid(renderer_id, lock_gen, session_rev)?;
        Ok(ct)
    }

    /// Decrypt a binary OpenPGP message using the active RAM-sealed session.
    pub fn decrypt_from_active(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        session_rev: u64,
        binary: &[u8],
        verification_pub_armor: Option<&str>,
    ) -> Result<DecryptResult, CoreError> {
        let (sealed_key, fp) = self.snapshot_active_key(renderer_id, lock_gen, session_rev)?;
        let res = UnlockedSecretKey::open_from_ram_sealed(&sealed_key, &fp, |key| {
            decrypt_from_with_key(binary, key, verification_pub_armor)
        })?;
        drop(sealed_key);
        self.verify_active_still_valid(renderer_id, lock_gen, session_rev)?;
        Ok(res)
    }

    /// Create a Base64 detached binary signature using the active RAM-sealed session.
    pub fn sign_detached_active(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        session_rev: u64,
        data: &[u8],
    ) -> Result<String, CoreError> {
        let (sealed_key, fp) = self.snapshot_active_key(renderer_id, lock_gen, session_rev)?;
        let sig = UnlockedSecretKey::open_from_ram_sealed(&sealed_key, &fp, |key| {
            sign_detached_b64_with_key(data, key)
        })?;
        drop(sealed_key);
        self.verify_active_still_valid(renderer_id, lock_gen, session_rev)?;
        Ok(sig)
    }

    /// Return non-secret status metadata about the current session store.
    pub fn session_status(&self) -> Result<PgpSessionStatus, CoreError> {
        let guard = self.lock_inner()?;
        Ok(PgpSessionStatus {
            unlocked: guard.active.is_some(),
            fingerprint: guard.active.as_ref().map(|a| a.fingerprint.clone()),
            min_valid_gen: guard.min_valid_gen,
            session_rev: guard.session_rev,
            staged_count: guard.staged.len(),
            pending_key_count: guard.pending_keys.len(),
            active_renderer_id: guard.active_renderer_id.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::packet::{SignatureConfig, Subpacket, SubpacketData};
    use std::time::{Duration as StdDuration, SystemTime};

    struct RawBytes<'a>(&'a [u8]);

    impl PgpSerialize for RawBytes<'_> {
        fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> pgp::errors::Result<()> {
            writer.write_all(self.0)?;
            Ok(())
        }
    }

    #[test]
    fn generate_inspect_encrypt_decrypt_sign_both_curves() {
        let alice = generate_identity(
            "Alice",
            "alice@example.com",
            Some("alice-pass"),
            CurveId::Curve25519,
        )
        .unwrap();
        let bob = generate_identity("Bob", "bob@example.com", None, CurveId::P256).unwrap();

        assert_eq!(alice.fingerprint.len(), 40);
        assert_eq!(bob.fingerprint.len(), 40);
        assert!(format!("{alice:?}").contains("[REDACTED]"));
        assert!(!format!("{alice:?}").contains("BEGIN PGP PRIVATE KEY"));

        let alice_info = inspect_public_key(&alice.public_key).unwrap();
        assert_eq!(alice_info.fingerprint, alice.fingerprint);
        assert_eq!(alice_info.name, "Alice");
        assert_eq!(alice_info.email, "alice@example.com");
        assert_eq!(alice_info.key_id.len(), 16);
        assert_eq!(alice_info.key_id, alice_info.key_id.to_ascii_uppercase());

        // Reject private key in inspect_public_key
        assert!(inspect_public_key(&alice.private_key).is_err());

        let PgpUnlockOutcome::Ok { value: alice_sk } =
            decrypt_private_key_local(&alice.private_key, "alice-pass")
        else {
            panic!("expected alice unlock Ok");
        };
        let PgpUnlockOutcome::Ok { value: bob_sk } = decrypt_private_key_local(&bob.private_key, "")
        else {
            panic!("expected bob unlock Ok");
        };

        // A13: Binary UTF-8 framing preserves CJK, emoji, CRLF, LF, lone CR, and leading BOM verbatim!
        let payload = "\u{FEFF}你好密鸽🕊️\nline2\r\nline3\rlone-cr\n";
        let ct = encrypt_for_with_key(payload, &bob.public_key, &alice_sk).unwrap();
        assert_eq!(peek_signer_key_id(&ct), None);

        let dec = decrypt_from_with_key(&ct, &bob_sk, Some(&alice.public_key)).unwrap();
        assert_eq!(dec.text, payload);
        assert!(dec.signature_ok);
        assert_eq!(dec.signer_key_id.as_deref(), Some(alice_info.key_id.as_str()));

        // Wrong verification key -> signature_ok == false, signer_key_id still populated
        let dec_wrong = decrypt_from_with_key(&ct, &bob_sk, Some(&bob.public_key)).unwrap();
        assert!(!dec_wrong.signature_ok);
        assert_eq!(
            dec_wrong.signer_key_id.as_deref(),
            Some(alice_info.key_id.as_str())
        );

        // No verification key -> signature_ok == false, signer_key_id still populated
        let dec_none = decrypt_from_with_key(&ct, &bob_sk, None).unwrap();
        assert!(!dec_none.signature_ok);
        assert_eq!(
            dec_none.signer_key_id.as_deref(),
            Some(alice_info.key_id.as_str())
        );

        // Multi-recipient (mixed Curve25519 + P256)
        let multi_ct = encrypt_for_many_with_key(
            "group-secret-payload",
            &[alice.public_key.as_str(), bob.public_key.as_str()],
            &alice_sk,
        )
        .unwrap();
        let d_a = decrypt_from_with_key(&multi_ct, &alice_sk, Some(&alice.public_key)).unwrap();
        let d_b = decrypt_from_with_key(&multi_ct, &bob_sk, Some(&alice.public_key)).unwrap();
        assert_eq!(d_a.text, "group-secret-payload");
        assert!(d_a.signature_ok);
        assert_eq!(d_b.text, "group-secret-payload");
        assert!(d_b.signature_ok);

        // Tampered ciphertext and unencrypted signed messages must fail decryption
        let mut tampered_ct = ct.clone();
        let last_idx = tampered_ct.len() - 1;
        tampered_ct[last_idx] ^= 0x01;
        assert!(decrypt_from_with_key(&tampered_ct, &bob_sk, Some(&alice.public_key)).is_err());

        let unencrypted_signed = Message::new_literal_bytes("", b"plain-signed")
            .sign(
                OsRng,
                &alice_sk.inner.primary_key,
                String::new,
                HashAlgorithm::SHA2_256,
            )
            .unwrap()
            .to_bytes()
            .unwrap();
        assert_eq!(
            peek_signer_key_id(&unencrypted_signed).as_deref(),
            Some(alice_info.key_id.as_str())
        );
        assert!(
            decrypt_from_with_key(&unencrypted_signed, &bob_sk, Some(&alice.public_key)).is_err()
        );

        // Detached signature
        let challenge = format!("pigeon-auth:{}:nonce-123", alice.fingerprint);
        let sig_b64 = sign_detached_b64_with_key(challenge.as_bytes(), &alice_sk).unwrap();
        assert!(verify_detached_b64(
            challenge.as_bytes(),
            &sig_b64,
            &alice.public_key
        ));
        assert!(!verify_detached_b64(b"tampered", &sig_b64, &alice.public_key));
        assert!(!verify_detached_b64(
            challenge.as_bytes(),
            &sig_b64,
            &bob.public_key
        ));
        assert!(!verify_detached_b64(
            challenge.as_bytes(),
            &sig_b64,
            &alice.private_key
        ));
    }

    #[test]
    fn a05_a06_a07_corrupted_unprotected_shortened_and_armor_concat_rejected() {
        // A05: 1-byte flip inside an unprotected v4 secret key (with valid re-armored CRC-24) -> Corrupted!
        for curve in [CurveId::Curve25519, CurveId::P256] {
            let plain = generate_identity("Plain", "plain@example.com", None, curve).unwrap();
            let mut raw = dearmor_strict(
                &plain.private_key,
                BlockType::PrivateKey,
                MAX_PGP_BINARY_KEY_BYTES,
            )
            .unwrap()
            .to_vec();
            let frames = walk_raw_key_packets(&raw).unwrap();
            assert_eq!(frames[0].0, u8::from(Tag::SecretKey));
            // Flip the last secret scalar byte right before the 2-byte additive checksum of the first packet
            let pkt0_body_len = frames[0].1.len();
            let pkt0_header_len = raw.len()
                - frames.iter().map(|(_, b)| b.len()).sum::<usize>()
                - (frames.len() - 1) * 2;
            let _ = pkt0_header_len;
            // Locate exact body offset of packet 0 in raw
            let body0_offset = raw
                .windows(pkt0_body_len)
                .position(|w| w == frames[0].1)
                .unwrap();
            let flip_idx = body0_offset + pkt0_body_len - 4;
            raw[flip_idx] ^= 0x01;
            let mut rearmored = Vec::new();
            armor::write(
                &RawBytes(&raw),
                BlockType::PrivateKey,
                &mut rearmored,
                None,
                true,
            )
            .unwrap();
            let damaged_armor = String::from_utf8(rearmored).unwrap();
            assert!(
                matches!(
                    verify_passphrase_local(&damaged_armor, ""),
                    PgpUnlockOutcome::Corrupted { .. }
                ),
                "A05: 1-byte unprotected corruption must be Corrupted for {curve:?}"
            );
            assert!(
                matches!(
                    import_identity(&damaged_armor, ""),
                    PgpUnlockOutcome::Corrupted { .. }
                ),
                "A05: import must reject damaged unprotected key for {curve:?}"
            );

            // A05 defense-in-depth: even if attacker ALSO recomputes the v4 16-bit additive checksum,
            // algebraic pk<->sk verification MUST still reject as Corrupted!
            let pub_len = {
                let parsed = parse_secret_key_armored_strict(&plain.private_key).unwrap();
                parsed.primary_key.public_key().to_bytes().unwrap().len()
            };
            let secret_start = body0_offset + pub_len + 1; // skip s2k_usage == 0
            let cksum_pos = body0_offset + pkt0_body_len - 2;
            let recomputed: u16 = raw[secret_start..cksum_pos]
                .iter()
                .fold(0u16, |acc, &b| acc.wrapping_add(u16::from(b)));
            raw[cksum_pos..cksum_pos + 2].copy_from_slice(&recomputed.to_be_bytes());
            let mut rearmored_valid_cksum = Vec::new();
            armor::write(
                &RawBytes(&raw),
                BlockType::PrivateKey,
                &mut rearmored_valid_cksum,
                None,
                true,
            )
            .unwrap();
            let forged_cksum_armor = String::from_utf8(rearmored_valid_cksum).unwrap();
            assert!(
                matches!(
                    verify_passphrase_local(&forged_cksum_armor, ""),
                    PgpUnlockOutcome::Corrupted { .. }
                ),
                "A05: algebraic pk/sk check must reject flipped scalar even with recomputed checksum for {curve:?}"
            );
        }

        // A14: Base64 preflight bound & Argon2 S2K cap
        let huge_b64 = "A".repeat(128);
        assert!(decode_strict_b64_bounded(&huge_b64, "test", 32).is_err());
        assert!(validate_s2k_cost_and_hash(&StringToKey::Argon2 {
            salt: [1u8; 16],
            t: 1,
            p: 1,
            m_enc: 22,
        })
        .is_err());
        assert!(validate_s2k_cost_and_hash(&StringToKey::Argon2 {
            salt: [1u8; 16],
            t: 3,
            p: 4,
            m_enc: 16,
        })
        .is_ok());

        // A06: Shortened protected secret packet (-10 bytes with updated framing) -> Corrupted even with empty or wrong pass!
        let prot = generate_identity(
            "Prot",
            "prot@example.com",
            Some("RightPass#1"),
            CurveId::Curve25519,
        )
        .unwrap();
        let raw_prot = dearmor_strict(
            &prot.private_key,
            BlockType::PrivateKey,
            MAX_PGP_BINARY_KEY_BYTES,
        )
        .unwrap();
        let frames = walk_raw_key_packets(&raw_prot).unwrap();
        let shortened_body0 = &frames[0].1[..frames[0].1.len() - 10];
        let mut rebuilt = Vec::new();
        // Rebuild packet 0 with new-format 1-byte length + remaining packets verbatim
        rebuilt.push(0xC0 | frames[0].0);
        assert!(shortened_body0.len() < 192);
        rebuilt.push(shortened_body0.len() as u8);
        rebuilt.extend_from_slice(shortened_body0);
        for (tag, body) in &frames[1..] {
            rebuilt.push(0xC0 | *tag);
            if body.len() < 192 {
                rebuilt.push(body.len() as u8);
            } else {
                let adj = body.len() - 192;
                rebuilt.push(((adj >> 8) as u8) + 192);
                rebuilt.push((adj & 0xFF) as u8);
            }
            rebuilt.extend_from_slice(body);
        }
        let mut short_armored = Vec::new();
        armor::write(&RawBytes(&rebuilt), BlockType::PrivateKey, &mut short_armored, None, true).unwrap();
        let short_str = String::from_utf8(short_armored).unwrap();
        for pass in ["RightPass#1", "wrong-pass", ""] {
            assert!(
                matches!(
                    verify_passphrase_local(&short_str, pass),
                    PgpUnlockOutcome::Corrupted { .. }
                ),
                "A06: shortened protected packet must be Corrupted for pass={pass:?}"
            );
        }

        // A07: Trailing junk after armor footer & concatenated armor blocks -> REJECTED!
        let with_junk_pub = format!("{}\nTRAILING-JUNK", prot.public_key);
        assert!(inspect_public_key(&with_junk_pub).is_err());
        let concat_pub = format!("{}\n{}", prot.public_key, prot.public_key);
        assert!(inspect_public_key(&concat_pub).is_err());
        let with_junk_priv = format!("{}\nTRAILING-JUNK", prot.private_key);
        assert!(matches!(
            verify_passphrase_local(&with_junk_priv, "RightPass#1"),
            PgpUnlockOutcome::Corrupted { .. }
        ));
        let concat_priv = format!("{}\n{}", prot.private_key, prot.private_key);
        assert!(matches!(
            verify_passphrase_local(&concat_priv, "RightPass#1"),
            PgpUnlockOutcome::Corrupted { .. }
        ));

        // A07: Stripped encryption subkey -> REJECTED as Corrupted!
        let mut stripped_sk = parse_secret_key_armored_strict(&prot.private_key).unwrap();
        stripped_sk.secret_subkeys.clear();
        let stripped_armor = stripped_sk
            .to_armored_string(ArmorOptions::default())
            .unwrap();
        assert!(matches!(
            verify_passphrase_local(&stripped_armor, "RightPass#1"),
            PgpUnlockOutcome::Corrupted { .. }
        ));
        assert!(matches!(
            import_identity(&stripped_armor, "RightPass#1"),
            PgpUnlockOutcome::Corrupted { .. }
        ));

        // A02: export_protected_private_key rejects empty/short backup pass, succeeds with strong pass
        assert!(matches!(
            export_protected_private_key(&prot.private_key, "RightPass#1", ""),
            PgpUnlockOutcome::Corrupted { .. }
        ));
        let PgpUnlockOutcome::Ok { value: backup_armor } =
            export_protected_private_key(&prot.private_key, "RightPass#1", "BackupPass#2")
        else {
            panic!("expected export_protected_private_key Ok");
        };
        assert!(is_armored_private_key_encrypted(&backup_armor).unwrap());
        assert!(matches!(
            verify_passphrase_local(&backup_armor, "BackupPass#2"),
            PgpUnlockOutcome::Ok { .. }
        ));
    }

    #[test]
    fn a19_revoked_expired_and_multi_signer_attribution() {
        let alice = generate_identity("Alice", "a@example.com", None, CurveId::Curve25519).unwrap();
        let bob = generate_identity("Bob", "b@example.com", None, CurveId::Curve25519).unwrap();
        let PgpUnlockOutcome::Ok { value: alice_sk } =
            decrypt_private_key_local(&alice.private_key, "")
        else {
            panic!("alice unlock");
        };
        let PgpUnlockOutcome::Ok { value: bob_sk } =
            decrypt_private_key_local(&bob.private_key, "")
        else {
            panic!("bob unlock");
        };

        // 1) Revoked primary key must fail detached signature verification
        let data = b"revocation-check-payload";
        let sig_b64 = sign_detached_b64_with_key(data, &alice_sk).unwrap();
        assert!(verify_detached_b64(data, &sig_b64, &alice.public_key));

        let mut rev_cfg = SignatureConfig::v4(
            SignatureType::KeyRevocation,
            alice_sk.inner.primary_key.algorithm(),
            HashAlgorithm::SHA2_256,
        );
        rev_cfg.hashed_subpackets = vec![Subpacket::regular(
            SubpacketData::SignatureCreationTime(SystemTime::now().into()),
        )];
        rev_cfg.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::Issuer(
            alice_sk.inner.primary_key.key_id(),
        ))];
        let rev_sig = rev_cfg
            .sign_key(
                &alice_sk.inner.primary_key,
                String::new,
                &alice_sk.inner.primary_key.public_key(),
            )
            .unwrap();
        let mut revoked_pub = parse_public_key_armored_strict(&alice.public_key).unwrap();
        revoked_pub.details.revocation_signatures.push(rev_sig);
        let revoked_armor = revoked_pub
            .to_armored_string(ArmorOptions::default())
            .unwrap();
        assert!(
            !verify_detached_b64(data, &sig_b64, &revoked_armor),
            "A19: revoked key signature must be rejected"
        );

        // 2) Expired primary key (expired 1s after creation, signature created 3600s after creation) must be rejected
        let base_st: SystemTime = (*alice_sk.inner.primary_key.created_at()).into();
        let one_sec_later = base_st + StdDuration::from_secs(1);
        let one_hour_later = base_st + StdDuration::from_secs(3600);
        let one_sec_dur = {
            fn coerce_like<T>(_: &T, val: T) -> T {
                val
            }
            let a = *alice_sk.inner.primary_key.created_at();
            let b = coerce_like(&a, one_sec_later.into());
            b - a
        };
        let mut exp_cfg = SignatureConfig::v4(
            SignatureType::Key,
            alice_sk.inner.primary_key.algorithm(),
            HashAlgorithm::SHA2_256,
        );
        exp_cfg.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(one_sec_later.into())),
            Subpacket::regular(SubpacketData::KeyExpirationTime(one_sec_dur)),
        ];
        exp_cfg.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::Issuer(
            alice_sk.inner.primary_key.key_id(),
        ))];
        let exp_sig = exp_cfg
            .sign_key(
                &alice_sk.inner.primary_key,
                String::new,
                &alice_sk.inner.primary_key.public_key(),
            )
            .unwrap();
        let mut expired_pub = parse_public_key_armored_strict(&alice.public_key).unwrap();
        expired_pub.details.direct_signatures.push(exp_sig);
        let expired_armor = expired_pub
            .to_armored_string(ArmorOptions::default())
            .unwrap();
        let mut future_sig_cfg = SignatureConfig::v4(
            SignatureType::Binary,
            alice_sk.inner.primary_key.algorithm(),
            HashAlgorithm::SHA2_256,
        );
        future_sig_cfg.hashed_subpackets = vec![Subpacket::regular(
            SubpacketData::SignatureCreationTime(one_hour_later.into()),
        )];
        future_sig_cfg.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::Issuer(
            alice_sk.inner.primary_key.key_id(),
        ))];
        let post_exp_sig = future_sig_cfg
            .sign(&alice_sk.inner.primary_key, String::new, data.as_slice())
            .unwrap();
        let post_exp_b64 = encode_b64(&StandaloneSignature::new(post_exp_sig).to_bytes().unwrap());
        assert!(
            !verify_detached_b64(data, &post_exp_b64, &expired_armor),
            "A19: signature created after key expiration must be rejected"
        );

        // 3) Parallel multi-signed message (Alice outer OPS + Bob inner OPS, both over literal payload):
        //    verifying against Bob must attribute Bob's key ID, NOT Alice's!
        let inner_signed = Message::new_literal_bytes("", b"dual-signed")
            .sign(
                OsRng,
                &bob_sk.inner.primary_key,
                String::new,
                HashAlgorithm::SHA2_256,
            )
            .unwrap();
        let Message::Signed {
            one_pass_signature: alice_ops,
            signature: alice_sig,
            ..
        } = Message::new_literal_bytes("", b"dual-signed")
            .sign(
                OsRng,
                &alice_sk.inner.primary_key,
                String::new,
                HashAlgorithm::SHA2_256,
            )
            .unwrap()
        else {
            panic!("expected alice signed");
        };
        let double_signed = Message::Signed {
            message: Some(Box::new(inner_signed)),
            one_pass_signature: alice_ops,
            signature: alice_sig,
        };
        let signed_bytes = double_signed.to_bytes().unwrap();
        let session_key = SymmetricKeyAlgorithm::AES256.new_session_key(OsRng);
        let bob_pub = parse_public_key_armored_strict(&bob.public_key).unwrap();
        let target = select_encryption_target(&bob_pub).unwrap();
        let esk = vec![Esk::PublicKeyEncryptedSessionKey(
            target
                .encrypt_pkesk_v3(&session_key, SymmetricKeyAlgorithm::AES256)
                .unwrap(),
        )];
        let edata = Edata::SymEncryptedProtectedData(
            SymEncryptedProtectedData::encrypt_seipdv1(
                OsRng,
                SymmetricKeyAlgorithm::AES256,
                &session_key,
                &signed_bytes,
            )
            .unwrap(),
        );
        let dual_ct = Message::Encrypted { esk, edata }.to_bytes().unwrap();

        let dec_bob = decrypt_from_with_key(&dual_ct, &bob_sk, Some(&bob.public_key)).unwrap();
        assert!(dec_bob.signature_ok);
        assert_eq!(dec_bob.signer_key_id.as_deref(), Some(bob_sk.key_id().as_str()));

        let dec_alice = decrypt_from_with_key(&dual_ct, &bob_sk, Some(&alice.public_key)).unwrap();
        assert!(dec_alice.signature_ok);
        assert_eq!(
            dec_alice.signer_key_id.as_deref(),
            Some(alice_sk.key_id().as_str())
        );
    }

    #[test]
    fn session_store_hardened_ordering_revocation_and_pending_handles() {
        let alice = generate_identity("Alice", "a@x.com", Some("p1"), CurveId::Curve25519).unwrap();
        let bob = generate_identity("Bob", "b@x.com", Some("p2"), CurveId::P256).unwrap();
        let store = PgpSessionStore::new();

        // A08: Handshake initializes renderer_id, floor >= 1, session_rev >= 1
        let init1 = store.init_session().unwrap();
        assert!(init1.floor >= 1);
        assert!(init1.session_rev >= 1);

        // A02: Pending key handle stored & resolved strictly for owning renderer & live lock_gen
        let handle_tok = store
            .store_pending_key(
                &init1.renderer_id,
                init1.floor,
                Zeroizing::new(alice.private_key.clone()),
            )
            .unwrap();
        assert!(handle_tok.starts_with(PENDING_KEY_HANDLE_PREFIX));
        assert_eq!(
            *store
                .get_pending_key(&init1.renderer_id, init1.floor, &handle_tok)
                .unwrap(),
            alice.private_key
        );

        // Stage two keys in same generation (A09: out-of-order commit check)
        let PgpUnlockOutcome::Ok { value: s1 } = store
            .stage_decrypt(
                &init1.renderer_id,
                &alice.private_key,
                "p1",
                init1.floor,
                "req-s1",
            )
            .unwrap()
        else {
            panic!("stage s1 failed");
        };
        let PgpUnlockOutcome::Ok { value: s2 } = store
            .stage_decrypt(
                &init1.renderer_id,
                &bob.private_key,
                "p2",
                init1.floor,
                "req-s2",
            )
            .unwrap()
        else {
            panic!("stage s2 failed");
        };
        assert!(s2.stage_seq > s1.stage_seq);

        // R2-P1-02: cancel_stage_request removes only the targeted request_id, preserving others
        let PgpUnlockOutcome::Ok { value: _s3 } = store
            .stage_decrypt(
                &init1.renderer_id,
                &alice.private_key,
                "p1",
                init1.floor,
                "req-s3-cancel",
            )
            .unwrap()
        else {
            panic!("stage s3 failed");
        };
        assert_eq!(store.session_status().unwrap().staged_count, 3);
        let cancelled = store
            .cancel_stage_request(&init1.renderer_id, "req-s3-cancel", init1.floor)
            .unwrap();
        assert_eq!(cancelled, 1);
        assert_eq!(store.session_status().unwrap().staged_count, 2);

        // Commit s2 first with expected_session_rev == init1.session_rev -> succeeds
        let c2 = store
            .commit_staged(
                &init1.renderer_id,
                &s2.handle_id,
                init1.floor,
                init1.session_rev,
                "tok-2",
            )
            .unwrap();
        assert_eq!(c2.fingerprint, bob.fingerprint);
        assert_eq!(c2.session_rev, init1.session_rev + 1);
        assert_eq!(
            store
                .verify_active_session_fingerprint(&init1.renderer_id, init1.floor, c2.session_rev)
                .unwrap(),
            bob.fingerprint
        );

        // Stale commit of s1 using old expected_session_rev -> REJECTED!
        assert!(store
            .commit_staged(
                &init1.renderer_id,
                &s1.handle_id,
                init1.floor,
                init1.session_rev,
                "tok-1",
            )
            .is_err());
        // Even with updated session_rev, older stage_seq s1 CANNOT replace newer s2!
        assert!(store
            .commit_staged(
                &init1.renderer_id,
                &s1.handle_id,
                init1.floor,
                c2.session_rev,
                "tok-1",
            )
            .is_err());

        // A04/A09: Surgical revoke of tok-1 removes s1 staged handle WITHOUT touching active tok-2!
        let rev_after_1 = store
            .revoke_commit_or_staged(
                &init1.renderer_id,
                Some(&s1.handle_id),
                "tok-1",
                init1.floor,
            )
            .unwrap();
        assert_eq!(rev_after_1, c2.session_rev);
        assert!(store.session_status().unwrap().unlocked);
        assert_eq!(
            store.session_status().unwrap().fingerprint.as_deref(),
            Some(bob.fingerprint.as_str())
        );

        // Surgical revoke of tok-2 clears active tok-2 and bumps session_rev
        let rev_after_2 = store
            .revoke_commit_or_staged(&init1.renderer_id, None, "tok-2", init1.floor)
            .unwrap();
        assert!(rev_after_2 > c2.session_rev);
        assert!(!store.session_status().unwrap().unlocked);

        // R2-P1-04: Multi-threaded lock during reserved pending issuance drops stale key with 0 pending left
        let arc_store = Arc::new(PgpSessionStore::new());
        let arc_init = arc_store.init_session().unwrap();
        let resv = arc_store
            .begin_pending_issuance(&arc_init.renderer_id, arc_init.floor)
            .unwrap();
        let lock_store = Arc::clone(&arc_store);
        let lock_rid = arc_init.renderer_id.clone();
        let next_gen = arc_init.floor + 1;
        let t = std::thread::spawn(move || {
            lock_store.lock(&lock_rid, next_gen).unwrap();
        });
        t.join().unwrap();
        assert_eq!(arc_store.session_status().unwrap().pending_key_count, 0);
        assert!(resv
            .commit(Zeroizing::new(alice.private_key.clone()))
            .is_err());
        assert_eq!(arc_store.session_status().unwrap().pending_key_count, 0);

        // A08: Renderer reload retires old renderer_id and clears pending keys
        let init2 = store.init_session().unwrap();
        assert_ne!(init2.renderer_id, init1.renderer_id);
        assert!(init2.floor > init1.floor);
        assert!(store
            .get_pending_key(&init1.renderer_id, init1.floor, &handle_tok)
            .is_err());
        assert!(store
            .get_pending_key(&init2.renderer_id, init2.floor, &handle_tok)
            .is_err());
    }

    #[test]
    fn context_and_safety_number_v1_parity() {
        let encoded = encode_pgp_context(
            "hello",
            " AA BB cc ",
            Some("room-1"),
            Some("MSG1"),
            Some(&["FF 00", "aa 11", "ff00"]),
            1_700_000_000_000,
        )
        .unwrap();
        let decoded = decode_pgp_context(&encoded);
        assert_eq!(decoded.text, "hello");
        let ctx = decoded.ctx.unwrap();
        assert_eq!(ctx.from, "aabbcc");
        assert_eq!(ctx.ts, 1_700_000_000_000);
        assert_eq!(ctx.room_id.as_deref(), Some("room-1"));
        assert_eq!(ctx.msg_id.as_deref(), Some("MSG1"));
        assert_eq!(
            ctx.recipients.as_deref(),
            Some(&["aa11".to_string(), "ff00".to_string()][..])
        );

        // A17: Missing/non-integer/out-of-range ts -> fallback to raw text
        for bad in [
            r#"{"v":1,"magic":"PIGEON_CTX_V1","text":"hi","from":"a"}"#,
            r#"{"v":1,"magic":"PIGEON_CTX_V1","text":"hi","from":"a","ts":"123"}"#,
            r#"{"v":1,"magic":"PIGEON_CTX_V1","text":"hi","from":"a","ts":null}"#,
            r#"{"v":1,"magic":"PIGEON_CTX_V1","text":"hi","from":"a","ts":1.5}"#,
            r#"{"v":1.5,"magic":"PIGEON_CTX_V1","text":"hi","from":"a","ts":1}"#,
        ] {
            let dec_bad = decode_pgp_context(bad);
            assert!(dec_bad.ctx.is_none(), "expected fallback for {bad}");
            assert_eq!(dec_bad.text, bad);
        }

        // Extra fields are stripped cleanly in decoded ctx
        let extra = r#"{"v":1,"magic":"PIGEON_CTX_V1","text":"hi","from":"aa","ts":42,"extra":99}"#;
        let dec_extra = decode_pgp_context(extra);
        assert_eq!(dec_extra.text, "hi");
        assert_eq!(dec_extra.ctx.unwrap().ts, 42);

        // Safety number v1 order independence & Unicode casing normalization
        let sn1 = safety_number_v1("AΣ 1234", "ffff 0000");
        let sn2 = safety_number_v1("FFFF0000", "aς1234");
        assert_eq!(sn1, sn2);
        assert_eq!(sn1.split(' ').count(), 12);
    }

    #[test]
    fn r4_rejects_appended_public_cert_and_reserved_tag0() {
        let keys = [
            generate_identity("A1", "a1@example.com", Some("Pass#A1"), CurveId::Curve25519).unwrap(),
            generate_identity("A2", "a2@example.com", None, CurveId::Curve25519).unwrap(),
            generate_identity("P1", "p1@example.com", Some("Pass#P1"), CurveId::P256).unwrap(),
            generate_identity("P2", "p2@example.com", None, CurveId::P256).unwrap(),
        ];
        let passes = ["Pass#A1", "", "Pass#P1", ""];
        let priv_bins: Vec<Vec<u8>> = keys
            .iter()
            .map(|k| {
                dearmor_strict(&k.private_key, BlockType::PrivateKey, MAX_PGP_BINARY_KEY_BYTES)
                    .unwrap()
                    .to_vec()
            })
            .collect();
        let pub_bins: Vec<Vec<u8>> = keys
            .iter()
            .map(|k| {
                dearmor_strict(&k.public_key, BlockType::PublicKey, MAX_PGP_BINARY_KEY_BYTES)
                    .unwrap()
                    .to_vec()
            })
            .collect();

        struct RawArmorBytes<'a>(&'a [u8]);
        impl PgpSerialize for RawArmorBytes<'_> {
            fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> pgp::errors::Result<()> {
                writer.write_all(self.0)?;
                Ok(())
            }
        }

        // Reserved Tag 0 standalone & old-format indeterminate length rejections
        for tag0_frame in [
            &[0x80u8, 0x00][..],
            &[0xC0u8, 0x00][..],
            &[0xC0u8, 0x01, 0xAA][..],
        ] {
            let walk_err = walk_raw_key_packets(tag0_frame).unwrap_err();
            assert!(walk_err.contains("标签 0"), "unexpected error: {walk_err}");
            assert!(binary_private_key_to_armored(tag0_frame).is_err());
            assert!(binary_public_key_to_armored(tag0_frame).is_err());
        }
        for indef_old in [&[0x97u8, 0x04][..], &[0x9Bu8, 0x04][..]] {
            let walk_err = walk_raw_key_packets(indef_old).unwrap_err();
            assert!(walk_err.contains("不定长"), "unexpected error: {walk_err}");
            assert!(binary_private_key_to_armored(indef_old).is_err());
            assert!(binary_public_key_to_armored(indef_old).is_err());
        }

        for i in 0..keys.len() {
            let other = (i + 1) % keys.len();
            // Controls: valid single private and single public succeed
            let ok_priv = binary_private_key_to_armored(&priv_bins[i]).unwrap();
            assert!(ok_priv.contains("BEGIN PGP PRIVATE KEY BLOCK"));
            let ok_pub = binary_public_key_to_armored(&pub_bins[i]).unwrap();
            assert!(ok_pub.contains("BEGIN PGP PUBLIC KEY BLOCK"));

            // R4-P1-01: private || own_public and private || unrelated_public MUST reject (binary & armored!)
            for trailing_pub in [&pub_bins[i], &pub_bins[other]] {
                let mut combined = Vec::with_capacity(priv_bins[i].len() + trailing_pub.len());
                combined.extend_from_slice(&priv_bins[i]);
                combined.extend_from_slice(trailing_pub);
                assert!(
                    binary_private_key_to_armored(&combined).is_err(),
                    "expected rejection for private[{i}] || public"
                );

                // Also test armored PRIVATE KEY BLOCK containing private || public
                let mut armored_buf = Vec::new();
                armor::write(
                    &RawArmorBytes(&combined),
                    BlockType::PrivateKey,
                    &mut armored_buf,
                    None,
                    true,
                )
                .unwrap();
                let armored_combined = String::from_utf8(armored_buf).unwrap();
                assert!(matches!(
                    import_identity(&armored_combined, passes[i]),
                    PgpUnlockOutcome::Corrupted { .. }
                ));
            }

            // Doubled private, distinct private pair, and public || private MUST reject
            for trailing_priv in [&priv_bins[i], &priv_bins[other]] {
                let mut doubled = Vec::with_capacity(priv_bins[i].len() + trailing_priv.len());
                doubled.extend_from_slice(&priv_bins[i]);
                doubled.extend_from_slice(trailing_priv);
                assert!(binary_private_key_to_armored(&doubled).is_err());
            }
            let mut pub_then_priv = Vec::with_capacity(pub_bins[i].len() + priv_bins[i].len());
            pub_then_priv.extend_from_slice(&pub_bins[i]);
            pub_then_priv.extend_from_slice(&priv_bins[i]);
            assert!(binary_private_key_to_armored(&pub_then_priv).is_err());
            assert!(binary_public_key_to_armored(&pub_then_priv).is_err());
            assert!(binary_public_key_to_armored(&priv_bins[i]).is_err());
            assert!(binary_private_key_to_armored(&pub_bins[i]).is_err());

            // Doubled public & distinct public pair MUST reject
            for trailing_pub in [&pub_bins[i], &pub_bins[other]] {
                let mut doubled_pub = Vec::with_capacity(pub_bins[i].len() + trailing_pub.len());
                doubled_pub.extend_from_slice(&pub_bins[i]);
                doubled_pub.extend_from_slice(trailing_pub);
                assert!(binary_public_key_to_armored(&doubled_pub).is_err());
            }

            // Appended reserved Tag 0 packet MUST reject on both private & public keys
            for tag0_frame in [
                &[0x80u8, 0x00][..],
                &[0xC0u8, 0x00][..],
                &[0xC0u8, 0x01, 0xAA][..],
            ] {
                let mut priv_t0 = priv_bins[i].clone();
                priv_t0.extend_from_slice(tag0_frame);
                let err_priv = binary_private_key_to_armored(&priv_t0).unwrap_err().to_string();
                assert!(err_priv.contains("标签 0"), "unexpected error: {err_priv}");

                let mut pub_t0 = pub_bins[i].clone();
                pub_t0.extend_from_slice(tag0_frame);
                let err_pub = binary_public_key_to_armored(&pub_t0).unwrap_err().to_string();
                assert!(err_pub.contains("标签 0"), "unexpected error: {err_pub}");
            }
        }
    }

    #[test]
    fn parse_user_id_preserves_no_email_nicknames_and_strips_optional_comment() {
        assert_eq!(parse_user_id("test"), ("test".to_string(), String::new()));
        assert_eq!(parse_user_id("小明"), ("小明".to_string(), String::new()));
        assert_eq!(
            parse_user_id("Alice (phone)"),
            ("Alice".to_string(), String::new())
        );
        assert_eq!(
            parse_user_id("Bob (手机)"),
            ("Bob".to_string(), String::new())
        );
        assert_eq!(parse_user_id("(dev)"), ("(dev)".to_string(), String::new()));
        assert_eq!(
            parse_user_id("only@example.com"),
            (String::new(), "only@example.com".to_string())
        );
        assert_eq!(
            parse_user_id("张三 (Dev) <zs@example.com>"),
            ("张三".to_string(), "zs@example.com".to_string())
        );
        assert_eq!(parse_user_id("   "), (String::new(), String::new()));
    }

    #[test]
    fn pgp_session_store_ram_sealed_custody_full_lifecycle_both_curves() {
        for curve in [CurveId::Curve25519, CurveId::P256] {
            let store = Arc::new(PgpSessionStore::new());
            let init = store.init_session().unwrap();
            let rid = &init.renderer_id;
            let gen = init.floor;

            let gen_id = generate_identity("SealedUser", "sealed@example.com", Some("Pass#Seal1"), curve).unwrap();
            let resv = store.begin_pending_issuance(rid, gen).unwrap();
            let pending_tok = resv.commit(Zeroizing::new(gen_id.private_key.clone())).unwrap();

            // Pending entry ciphertext must not contain raw PGP armor header
            {
                let guard = store.inner.lock().unwrap();
                let p = guard.pending_keys.get(&pending_tok).unwrap();
                assert!(!p
                    .sealed_armor
                    .ciphertext_bytes()
                    .windows(16)
                    .any(|w| w == b"BEGIN PGP PRIVAT"));
            }

            let resolved = store.get_pending_key(rid, gen, &pending_tok).unwrap();
            assert_eq!(resolved.as_str(), gen_id.private_key.as_str());

            // Stage decrypt into RAM-sealed secret and verify staged sign & encrypt work
            let PgpUnlockOutcome::Ok { value: staged } = store
                .stage_decrypt(rid, &resolved, "Pass#Seal1", gen, "req-seal-1")
                .unwrap()
            else {
                panic!("expected stage Ok for {curve:?}");
            };
            let staged_sig = store
                .sign_detached_with_staged(rid, &staged.handle_id, gen, b"staged-msg")
                .unwrap();
            assert!(verify_detached_b64(b"staged-msg", &staged_sig, &gen_id.public_key));

            let staged_ct = store
                .encrypt_with_staged(rid, &staged.handle_id, gen, "staged-secret", &gen_id.public_key)
                .unwrap();

            // Commit staged -> active RAM-sealed session
            let committed = store
                .commit_staged(rid, &staged.handle_id, gen, init.session_rev, "tok-seal")
                .unwrap();
            let rev = committed.session_rev;

            // Active session ciphertext must not contain plaintext user ID bytes
            {
                let guard = store.inner.lock().unwrap();
                let active = guard.active.as_ref().unwrap();
                assert!(!active
                    .sealed_key
                    .ciphertext_bytes()
                    .windows(10)
                    .any(|w| w == b"SealedUser"));
            }

            // Active decrypt, encrypt, multi-encrypt, detached sign all work via on-demand unseal
            let dec_staged = store
                .decrypt_from_active(rid, gen, rev, &staged_ct, Some(&gen_id.public_key))
                .unwrap();
            assert_eq!(dec_staged.text, "staged-secret");
            assert!(dec_staged.signature_ok);

            let active_ct = store
                .encrypt_for_active(rid, gen, rev, "active-secret-payload", &gen_id.public_key)
                .unwrap();
            let dec_active = store
                .decrypt_from_active(rid, gen, rev, &active_ct, Some(&gen_id.public_key))
                .unwrap();
            assert_eq!(dec_active.text, "active-secret-payload");
            assert!(dec_active.signature_ok);

            let sig = store.sign_detached_active(rid, gen, rev, b"active-sig").unwrap();
            assert!(verify_detached_b64(b"active-sig", &sig, &gen_id.public_key));

            // Lock clears & drops all RAM-sealed secrets cleanly
            let locked = store.lock(rid, gen + 1).unwrap();
            assert!(locked.floor > gen);
            let status = store.session_status().unwrap();
            assert!(!status.unlocked);
            assert_eq!(status.staged_count, 0);
            assert_eq!(status.pending_key_count, 0);
            assert!(store.sign_detached_active(rid, gen, rev, b"after-lock").is_err());
        }
    }
}
