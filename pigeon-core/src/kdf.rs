//! Argon2id (`v: 2`, default) and legacy PBKDF2-SHA256 (`v: 1`) passphrase verifier derivation,
//! strict inspection, and constant-time verification.
//!
//! Unified wire and policy contract shared identically with `src/lib/wipeProtection.ts`:
//! - Default `v: 2` (`ARGON2ID`): `mKiB = 32_768` (32 MiB), `t = 3`, `p = 1`, 16-byte random salt,
//!   32-byte derived hash; bounds enforced in `mKiB ∈ [8_192, 262_144]`, `t ∈ [1, 16]`, `p ∈ [1, 4]`
//!   JSON schema: `{"v":2,"alg":"ARGON2ID","mKiB":32768,"t":3,"p":1,"saltB64":"...","hashB64":"..."}`
//! - Legacy `v: 1` (`PBKDF2-SHA256`): 32-byte derived hash, iteration bounds in `[10_000, 1_000_000]`,
//!   default `310_000`
//!   JSON schema: `{"v":1,"alg":"PBKDF2-SHA256","iters":310000,"saltB64":"...","hashB64":"..."}`
//! - Strict inspection rejecting >4096 UTF-8 bytes, malformed JSON, wrong version/algorithm,
//!   non-integer or out-of-bounds iterations, non-canonical/unpadded/whitespace Base64,
//!   salt length outside `[8, 64]`, or hash != 32 bytes
//! - Distinct verification outcomes (`Match`, `Mismatch`, `Absent`, `Corrupted`) so callers never
//!   conflate an unreadable verifier with a genuine passphrase mismatch
//! - Constant-time digest comparison via `subtle::ConstantTimeEq`
//! - Memory ownership scope: derived digests, passphrase input byte copies (`pass_buf`, `prefixed`),
//!   generated salts, and each Base64-decoded `salt` / `expected_hash` byte buffer are wrapped in
//!   `Zeroizing` immediately upon creation/decode. Serialized JSON verifier records, intermediate
//!   `serde_json::Value` strings, `WipeVerifierRecord` Base64 string fields, allocator/reallocation
//!   history, panic unwind paths, Tauri IPC JSON buffers, and JS strings live outside Rust `Zeroizing`.

use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::pq::random_array;
use crate::CoreError;

/// Minimum allowed PBKDF2 iteration count.
pub const MIN_WIPE_PBKDF2_ITERS: u32 = 10_000;
/// Maximum allowed PBKDF2 iteration count.
pub const MAX_WIPE_PBKDF2_ITERS: u32 = 1_000_000;
/// Default PBKDF2 iteration count (OWASP 2023+ recommendation for PBKDF2-SHA256).
pub const DEFAULT_PBKDF2_ITERS: u32 = 310_000;
/// Standard Argon2id memory cost in KiB (32 MiB).
pub const DEFAULT_ARGON2_M_KIB: u32 = 32_768;
/// Standard Argon2id time cost (iterations).
pub const DEFAULT_ARGON2_T: u32 = 3;
/// Standard Argon2id parallelism factor.
pub const DEFAULT_ARGON2_P: u32 = 1;
/// Minimum accepted Argon2id memory cost in KiB (8 MiB).
pub const MIN_ARGON2_M_KIB: u32 = 8_192;
/// Maximum accepted Argon2id memory cost in KiB (256 MiB).
pub const MAX_ARGON2_M_KIB: u32 = 262_144;
/// Minimum accepted Argon2id time cost.
pub const MIN_ARGON2_T: u32 = 1;
/// Maximum accepted Argon2id time cost.
pub const MAX_ARGON2_T: u32 = 16;
/// Minimum accepted Argon2id parallelism factor.
pub const MIN_ARGON2_P: u32 = 1;
/// Maximum accepted Argon2id parallelism factor.
pub const MAX_ARGON2_P: u32 = 4;
/// Maximum allowed serialized JSON length in UTF-8 bytes for a stored verifier record.
pub const MAX_VERIFIER_JSON_BYTES: usize = 4096;
/// Legacy v1 verifier algorithm tag.
pub const VERIFIER_ALG: &str = "PBKDF2-SHA256";
/// Default v2 verifier algorithm tag (Argon2id).
pub const VERIFIER_ALG_ARGON2ID: &str = "ARGON2ID";
/// Salt length in bytes generated for new verifiers.
pub const WIPE_SALT_LEN: usize = 16;
/// Minimum accepted salt length when inspecting existing records.
pub const MIN_SALT_LEN: usize = 8;
/// Maximum accepted salt length when inspecting existing records.
pub const MAX_SALT_LEN: usize = 64;
/// Derived verifier hash length in bytes (256 bits).
pub const WIPE_HASH_LEN: usize = 32;
/// Minimum backup wipe passphrase length (in UTF-16 code units, matching JS `passphrase.length >= 6`).
pub const MIN_WIPE_PASSPHRASE_LEN: usize = 6;
/// Domain separation prefix for independent primary passphrase verifiers (P0-01).
pub const PRIMARY_PASS_DOMAIN_PREFIX: &str = "pigeon-primary-pass-v1:";

/// Serialized verifier record matching `WipeVerifierRecord` in `src/lib/wipeProtection.ts`.
///
/// Supports both `v: 1` (`PBKDF2-SHA256` with `iters`) and `v: 2` (`ARGON2ID` with `mKiB`, `t`, `p`).
/// Implements redacted `Debug` so stored salt/hash fields are never printed in diagnostics.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WipeVerifierRecord {
    pub v: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iters: Option<u32>,
    #[serde(rename = "mKiB", skip_serializing_if = "Option::is_none")]
    pub m_kib: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub t: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p: Option<u32>,
    pub salt_b64: String,
    pub hash_b64: String,
}

impl fmt::Debug for WipeVerifierRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WipeVerifierRecord")
            .field("v", &self.v)
            .field("alg", &self.alg)
            .field("iters", &self.iters)
            .field("m_kib", &self.m_kib)
            .field("t", &self.t)
            .field("p", &self.p)
            .field("salt_b64", &"[REDACTED]")
            .field("hash_b64", &"[REDACTED]")
            .finish()
    }
}

/// Result of strictly inspecting a serialized verifier JSON string.
///
/// Implements redacted `Debug` and zeroizes decoded salt & expected hash bytes on drop.
#[derive(Clone, PartialEq, Eq)]
pub enum WipeVerifierInspection {
    Absent,
    Valid {
        record: WipeVerifierRecord,
        salt: Zeroizing<Vec<u8>>,
        expected_hash: Zeroizing<[u8; WIPE_HASH_LEN]>,
    },
    Corrupted {
        reason: String,
    },
}

impl fmt::Debug for WipeVerifierInspection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("WipeVerifierInspection::Absent"),
            Self::Valid { record, salt, .. } => f
                .debug_struct("WipeVerifierInspection::Valid")
                .field("record", record)
                .field("salt_len", &salt.len())
                .field("expected_hash", &"[REDACTED]")
                .finish(),
            Self::Corrupted { reason } => f
                .debug_struct("WipeVerifierInspection::Corrupted")
                .field("reason", reason)
                .finish(),
        }
    }
}

/// Structured passphrase verification outcome that keeps `Match`, `Mismatch`, `Absent`,
/// and `Corrupted` strictly distinct across Rust and Tauri IPC boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum PassphraseVerifyOutcome {
    Match,
    Mismatch,
    Absent,
    Corrupted { reason: String },
}

fn validate_iters(iters: u32) -> Result<(), CoreError> {
    if !(MIN_WIPE_PBKDF2_ITERS..=MAX_WIPE_PBKDF2_ITERS).contains(&iters) {
        return Err(CoreError::InvalidInput("KDF 迭代次数超出安全边界".into()));
    }
    Ok(())
}

/// Validate Argon2id cost parameters against strict protocol bounds.
pub fn validate_argon2_params(m_kib: u32, t: u32, p: u32) -> Result<(), CoreError> {
    if !(MIN_ARGON2_M_KIB..=MAX_ARGON2_M_KIB).contains(&m_kib) {
        return Err(CoreError::InvalidInput("Argon2id 内存参数超出安全边界".into()));
    }
    if !(MIN_ARGON2_T..=MAX_ARGON2_T).contains(&t) {
        return Err(CoreError::InvalidInput("Argon2id 时间成本超出安全边界".into()));
    }
    if !(MIN_ARGON2_P..=MAX_ARGON2_P).contains(&p) {
        return Err(CoreError::InvalidInput("Argon2id 并行度超出安全边界".into()));
    }
    Ok(())
}

/// Parse an exact non-negative JSON integer value into `u32`, matching JS `Number.isInteger`
/// semantics (accepting e.g. `310000` and `310000.0`, while rejecting `310000.5`, strings,
/// booleans, negatives, and out-of-range numbers).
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

/// Derive 32-byte PBKDF2-HMAC-SHA256 output wrapped in `Zeroizing`.
pub fn derive_pbkdf2_sha256(
    passphrase_bytes: &[u8],
    salt: &[u8],
    iters: u32,
) -> Result<Zeroizing<[u8; WIPE_HASH_LEN]>, CoreError> {
    validate_iters(iters)?;
    if !(MIN_SALT_LEN..=MAX_SALT_LEN).contains(&salt.len()) {
        return Err(CoreError::InvalidInput("验证器盐长度非法".into()));
    }
    let mut out = Zeroizing::new([0u8; WIPE_HASH_LEN]);
    pbkdf2_hmac::<Sha256>(passphrase_bytes, salt, iters, out.as_mut());
    Ok(out)
}

/// Derive 32-byte Argon2id (v0x13) output wrapped in `Zeroizing`.
pub fn derive_argon2id(
    passphrase_bytes: &[u8],
    salt: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<Zeroizing<[u8; WIPE_HASH_LEN]>, CoreError> {
    validate_argon2_params(m_kib, t, p)?;
    if !(MIN_SALT_LEN..=MAX_SALT_LEN).contains(&salt.len()) {
        return Err(CoreError::InvalidInput("验证器盐长度非法".into()));
    }
    let params = Params::new(m_kib, t, p, Some(WIPE_HASH_LEN))
        .map_err(|e| CoreError::Crypto(format!("invalid Argon2id params: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; WIPE_HASH_LEN]);
    argon
        .hash_password_into(passphrase_bytes, salt, out.as_mut())
        .map_err(|e| CoreError::Crypto(format!("Argon2id derive failed: {e}")))?;
    Ok(out)
}

/// Create a legacy v1 PBKDF2-SHA256 backup verifier JSON record.
///
/// Rejects passphrases shorter than 6 UTF-16 code units or iterations outside `[10_000, 1_000_000]`.
pub fn create_wipe_verifier(passphrase: &str, iters: u32) -> Result<String, CoreError> {
    if passphrase.is_empty() || passphrase.encode_utf16().count() < MIN_WIPE_PASSPHRASE_LEN {
        return Err(CoreError::InvalidInput("备用保护口令至少需要 6 位字符".into()));
    }
    validate_iters(iters)?;
    let salt = random_array::<WIPE_SALT_LEN>()?;
    let pass_buf = Zeroizing::new(passphrase.as_bytes().to_vec());
    let hash = derive_pbkdf2_sha256(&pass_buf, salt.as_ref(), iters)?;
    let record = WipeVerifierRecord {
        v: 1,
        alg: Some(VERIFIER_ALG.to_string()),
        iters: Some(iters),
        m_kib: None,
        t: None,
        p: None,
        salt_b64: STANDARD.encode(salt.as_ref()),
        hash_b64: STANDARD.encode(hash.as_ref()),
    };
    serde_json::to_string(&record).map_err(|e| CoreError::Crypto(format!("serialize verifier: {e}")))
}

/// Create a v2 Argon2id backup verifier JSON record with explicit validated cost parameters.
pub fn create_wipe_verifier_argon2id(
    passphrase: &str,
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<String, CoreError> {
    if passphrase.is_empty() || passphrase.encode_utf16().count() < MIN_WIPE_PASSPHRASE_LEN {
        return Err(CoreError::InvalidInput("备用保护口令至少需要 6 位字符".into()));
    }
    validate_argon2_params(m_kib, t, p)?;
    let salt = random_array::<WIPE_SALT_LEN>()?;
    let pass_buf = Zeroizing::new(passphrase.as_bytes().to_vec());
    let hash = derive_argon2id(&pass_buf, salt.as_ref(), m_kib, t, p)?;
    let record = WipeVerifierRecord {
        v: 2,
        alg: Some(VERIFIER_ALG_ARGON2ID.to_string()),
        iters: None,
        m_kib: Some(m_kib),
        t: Some(t),
        p: Some(p),
        salt_b64: STANDARD.encode(salt.as_ref()),
        hash_b64: STANDARD.encode(hash.as_ref()),
    };
    serde_json::to_string(&record).map_err(|e| CoreError::Crypto(format!("serialize verifier: {e}")))
}

/// Create a v2 Argon2id backup verifier JSON record with standard parameters (`32 MiB, t=3, p=1`).
pub fn create_wipe_verifier_default(passphrase: &str) -> Result<String, CoreError> {
    create_wipe_verifier_argon2id(
        passphrase,
        DEFAULT_ARGON2_M_KIB,
        DEFAULT_ARGON2_T,
        DEFAULT_ARGON2_P,
    )
}

/// Create an independent legacy v1 PBKDF2-SHA256 primary passphrase verifier JSON record (domain-separated with
/// `pigeon-primary-pass-v1:`). Returns an empty string when `passphrase` is empty,
/// matching `createPrimaryPassphraseVerifier` in `src/lib/wipeProtection.ts`.
pub fn create_primary_passphrase_verifier(passphrase: &str, iters: u32) -> Result<String, CoreError> {
    if passphrase.is_empty() {
        return Ok(String::new());
    }
    validate_iters(iters)?;
    let salt = random_array::<WIPE_SALT_LEN>()?;
    let mut prefixed = Zeroizing::new(Vec::with_capacity(
        PRIMARY_PASS_DOMAIN_PREFIX.len() + passphrase.len(),
    ));
    prefixed.extend_from_slice(PRIMARY_PASS_DOMAIN_PREFIX.as_bytes());
    prefixed.extend_from_slice(passphrase.as_bytes());
    let hash = derive_pbkdf2_sha256(&prefixed, salt.as_ref(), iters)?;
    let record = WipeVerifierRecord {
        v: 1,
        alg: Some(VERIFIER_ALG.to_string()),
        iters: Some(iters),
        m_kib: None,
        t: None,
        p: None,
        salt_b64: STANDARD.encode(salt.as_ref()),
        hash_b64: STANDARD.encode(hash.as_ref()),
    };
    serde_json::to_string(&record).map_err(|e| CoreError::Crypto(format!("serialize verifier: {e}")))
}

/// Create an independent v2 Argon2id primary passphrase verifier JSON record.
pub fn create_primary_passphrase_verifier_argon2id(
    passphrase: &str,
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<String, CoreError> {
    if passphrase.is_empty() {
        return Ok(String::new());
    }
    validate_argon2_params(m_kib, t, p)?;
    let salt = random_array::<WIPE_SALT_LEN>()?;
    let mut prefixed = Zeroizing::new(Vec::with_capacity(
        PRIMARY_PASS_DOMAIN_PREFIX.len() + passphrase.len(),
    ));
    prefixed.extend_from_slice(PRIMARY_PASS_DOMAIN_PREFIX.as_bytes());
    prefixed.extend_from_slice(passphrase.as_bytes());
    let hash = derive_argon2id(&prefixed, salt.as_ref(), m_kib, t, p)?;
    let record = WipeVerifierRecord {
        v: 2,
        alg: Some(VERIFIER_ALG_ARGON2ID.to_string()),
        iters: None,
        m_kib: Some(m_kib),
        t: Some(t),
        p: Some(p),
        salt_b64: STANDARD.encode(salt.as_ref()),
        hash_b64: STANDARD.encode(hash.as_ref()),
    };
    serde_json::to_string(&record).map_err(|e| CoreError::Crypto(format!("serialize verifier: {e}")))
}

/// Create an independent v2 Argon2id primary passphrase verifier with standard parameters (`32 MiB, t=3, p=1`).
pub fn create_primary_passphrase_verifier_default(passphrase: &str) -> Result<String, CoreError> {
    create_primary_passphrase_verifier_argon2id(
        passphrase,
        DEFAULT_ARGON2_M_KIB,
        DEFAULT_ARGON2_T,
        DEFAULT_ARGON2_P,
    )
}

/// Strictly inspect a stored verifier JSON string without panicking.
///
/// Mirrors `inspectWipeVerifier` in `src/lib/wipeProtection.ts` identically across UTF-8 byte
/// bounds (`<= 4096`), integral JSON numbers (`v`, `iters`), and strict canonical Base64.
pub fn inspect_wipe_verifier(raw: Option<&str>) -> WipeVerifierInspection {
    let Some(raw) = raw else {
        return WipeVerifierInspection::Absent;
    };
    if raw.trim().is_empty() {
        return WipeVerifierInspection::Absent;
    }
    if raw.len() > MAX_VERIFIER_JSON_BYTES {
        return WipeVerifierInspection::Corrupted {
            reason: "验证器数据异常过大".into(),
        };
    }

    let val: serde_json::Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(_) => {
            return WipeVerifierInspection::Corrupted {
                reason: "验证器 JSON 损坏".into(),
            };
        }
    };

    let Some(obj) = val.as_object() else {
        return WipeVerifierInspection::Corrupted {
            reason: "验证器结构无效".into(),
        };
    };

    // Version must be exact integer 1 (PBKDF2-SHA256) or 2 (ARGON2ID)
    let version = match obj.get("v").and_then(json_exact_u32) {
        Some(1) => 1u32,
        Some(2) => 2u32,
        _ => {
            return WipeVerifierInspection::Corrupted {
                reason: "不支持的验证器版本".into(),
            };
        }
    };

    let (alg, iters, m_kib, t, p) = if version == 1 {
        // Algorithm is optional for legacy v1 compatibility, but if present must be "PBKDF2-SHA256"
        let alg = match obj.get("alg") {
            None => None,
            Some(v) => match v.as_str() {
                Some(s) if s == VERIFIER_ALG => Some(s.to_string()),
                _ => {
                    return WipeVerifierInspection::Corrupted {
                        reason: "不支持的验证器算法".into(),
                    };
                }
            },
        };
        let iters = match obj.get("iters").and_then(json_exact_u32) {
            Some(n) if (MIN_WIPE_PBKDF2_ITERS..=MAX_WIPE_PBKDF2_ITERS).contains(&n) => n,
            _ => {
                return WipeVerifierInspection::Corrupted {
                    reason: "验证器迭代次数超出安全边界".into(),
                };
            }
        };
        (alg, Some(iters), None, None, None)
    } else {
        // v2 requires explicit "ARGON2ID" and bounded integer mKiB, t, p
        let alg = match obj.get("alg").and_then(|v| v.as_str()) {
            Some(s) if s == VERIFIER_ALG_ARGON2ID => Some(s.to_string()),
            _ => {
                return WipeVerifierInspection::Corrupted {
                    reason: "不支持的验证器算法".into(),
                };
            }
        };
        let m_kib = match obj.get("mKiB").and_then(json_exact_u32) {
            Some(n) if (MIN_ARGON2_M_KIB..=MAX_ARGON2_M_KIB).contains(&n) => n,
            _ => {
                return WipeVerifierInspection::Corrupted {
                    reason: "验证器 Argon2id 内存参数超出安全边界".into(),
                };
            }
        };
        let t = match obj.get("t").and_then(json_exact_u32) {
            Some(n) if (MIN_ARGON2_T..=MAX_ARGON2_T).contains(&n) => n,
            _ => {
                return WipeVerifierInspection::Corrupted {
                    reason: "验证器 Argon2id 时间参数超出安全边界".into(),
                };
            }
        };
        let p = match obj.get("p").and_then(json_exact_u32) {
            Some(n) if (MIN_ARGON2_P..=MAX_ARGON2_P).contains(&n) => n,
            _ => {
                return WipeVerifierInspection::Corrupted {
                    reason: "验证器 Argon2id 并行度超出安全边界".into(),
                };
            }
        };
        (alg, None, Some(m_kib), Some(t), Some(p))
    };

    let (Some(salt_b64), Some(hash_b64)) = (
        obj.get("saltB64").and_then(|v| v.as_str()),
        obj.get("hashB64").and_then(|v| v.as_str()),
    ) else {
        return WipeVerifierInspection::Corrupted {
            reason: "验证器缺少盐值或摘要字段".into(),
        };
    };

    let Ok(salt) = STANDARD.decode(salt_b64).map(Zeroizing::new) else {
        return WipeVerifierInspection::Corrupted {
            reason: "验证器 Base64 解码失败".into(),
        };
    };
    let Ok(hash_vec) = STANDARD.decode(hash_b64).map(Zeroizing::new) else {
        return WipeVerifierInspection::Corrupted {
            reason: "验证器 Base64 解码失败".into(),
        };
    };

    if !(MIN_SALT_LEN..=MAX_SALT_LEN).contains(&salt.len()) {
        return WipeVerifierInspection::Corrupted {
            reason: "验证器盐长度非法".into(),
        };
    }

    if hash_vec.len() != WIPE_HASH_LEN {
        return WipeVerifierInspection::Corrupted {
            reason: "验证器摘要长度非法".into(),
        };
    }
    let mut expected_hash = Zeroizing::new([0u8; WIPE_HASH_LEN]);
    expected_hash.copy_from_slice(&hash_vec);

    WipeVerifierInspection::Valid {
        record: WipeVerifierRecord {
            v: version,
            alg,
            iters,
            m_kib,
            t,
            p,
            salt_b64: salt_b64.to_string(),
            hash_b64: hash_b64.to_string(),
        },
        salt,
        expected_hash,
    }
}

fn derive_for_record(
    passphrase_bytes: &[u8],
    salt: &[u8],
    record: &WipeVerifierRecord,
) -> Result<Zeroizing<[u8; WIPE_HASH_LEN]>, CoreError> {
    match record.v {
        1 => {
            let iters = record
                .iters
                .ok_or_else(|| CoreError::InvalidInput("缺少 PBKDF2 迭代次数".into()))?;
            derive_pbkdf2_sha256(passphrase_bytes, salt, iters)
        }
        2 => {
            let m_kib = record
                .m_kib
                .ok_or_else(|| CoreError::InvalidInput("缺少 Argon2id 内存参数".into()))?;
            let t = record
                .t
                .ok_or_else(|| CoreError::InvalidInput("缺少 Argon2id 时间参数".into()))?;
            let p = record
                .p
                .ok_or_else(|| CoreError::InvalidInput("缺少 Argon2id 并行度参数".into()))?;
            derive_argon2id(passphrase_bytes, salt, m_kib, t, p)
        }
        _ => Err(CoreError::InvalidInput("不支持的验证器版本".into())),
    }
}

/// Constant-time verification of a backup verifier passphrase returning a structured outcome that
/// keeps `Match`, `Mismatch`, `Absent`, and `Corrupted` strictly distinct.
pub fn verify_wipe_passphrase_detailed(
    passphrase: &str,
    stored_raw: Option<&str>,
) -> Result<PassphraseVerifyOutcome, CoreError> {
    let (record, salt, expected_hash) = match inspect_wipe_verifier(stored_raw) {
        WipeVerifierInspection::Absent => return Ok(PassphraseVerifyOutcome::Absent),
        WipeVerifierInspection::Corrupted { reason } => {
            return Ok(PassphraseVerifyOutcome::Corrupted { reason });
        }
        WipeVerifierInspection::Valid {
            record,
            salt,
            expected_hash,
        } => (record, salt, expected_hash),
    };
    if passphrase.is_empty() {
        return Ok(PassphraseVerifyOutcome::Mismatch);
    }
    let pass_buf = Zeroizing::new(passphrase.as_bytes().to_vec());
    let actual = derive_for_record(&pass_buf, &salt, &record)?;
    if bool::from(actual.as_ref().ct_eq(expected_hash.as_ref())) {
        Ok(PassphraseVerifyOutcome::Match)
    } else {
        Ok(PassphraseVerifyOutcome::Mismatch)
    }
}

/// Constant-time verification of a primary passphrase returning a structured outcome that
/// keeps `Match`, `Mismatch`, `Absent`, and `Corrupted` strictly distinct.
pub fn verify_primary_passphrase_detailed(
    passphrase: &str,
    stored_raw: Option<&str>,
) -> Result<PassphraseVerifyOutcome, CoreError> {
    let (record, salt, expected_hash) = match inspect_wipe_verifier(stored_raw) {
        WipeVerifierInspection::Absent => return Ok(PassphraseVerifyOutcome::Absent),
        WipeVerifierInspection::Corrupted { reason } => {
            return Ok(PassphraseVerifyOutcome::Corrupted { reason });
        }
        WipeVerifierInspection::Valid {
            record,
            salt,
            expected_hash,
        } => (record, salt, expected_hash),
    };
    if passphrase.is_empty() {
        return Ok(PassphraseVerifyOutcome::Mismatch);
    }
    let mut prefixed = Zeroizing::new(Vec::with_capacity(
        PRIMARY_PASS_DOMAIN_PREFIX.len() + passphrase.len(),
    ));
    prefixed.extend_from_slice(PRIMARY_PASS_DOMAIN_PREFIX.as_bytes());
    prefixed.extend_from_slice(passphrase.as_bytes());
    let actual = derive_for_record(&prefixed, &salt, &record)?;
    if bool::from(actual.as_ref().ct_eq(expected_hash.as_ref())) {
        Ok(PassphraseVerifyOutcome::Match)
    } else {
        Ok(PassphraseVerifyOutcome::Mismatch)
    }
}

/// Convenience boolean wrapper over [`verify_wipe_passphrase_detailed`].
///
/// Security-sensitive callers that must distinguish corrupted/absent records from genuine
/// mismatches should call [`verify_wipe_passphrase_detailed`].
pub fn verify_wipe_passphrase(passphrase: &str, stored_raw: Option<&str>) -> bool {
    matches!(
        verify_wipe_passphrase_detailed(passphrase, stored_raw),
        Ok(PassphraseVerifyOutcome::Match)
    )
}

/// Convenience boolean wrapper over [`verify_primary_passphrase_detailed`].
///
/// Security-sensitive callers that must distinguish corrupted/absent records from genuine
/// mismatches should call [`verify_primary_passphrase_detailed`].
pub fn verify_primary_passphrase(passphrase: &str, stored_raw: Option<&str>) -> bool {
    matches!(
        verify_primary_passphrase_detailed(passphrase, stored_raw),
        Ok(PassphraseVerifyOutcome::Match)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_and_primary_verifier_roundtrip_and_detailed_outcomes() {
        let stored = create_wipe_verifier("burn-998877", 15_000).unwrap();
        assert!(!stored.contains("burn-998877"));
        assert_eq!(
            verify_wipe_passphrase_detailed("burn-998877", Some(&stored)).unwrap(),
            PassphraseVerifyOutcome::Match
        );
        assert_eq!(
            verify_wipe_passphrase_detailed("burn-998878", Some(&stored)).unwrap(),
            PassphraseVerifyOutcome::Mismatch
        );
        assert_eq!(
            verify_wipe_passphrase_detailed("", Some(&stored)).unwrap(),
            PassphraseVerifyOutcome::Mismatch
        );
        assert_eq!(
            verify_wipe_passphrase_detailed("burn-998877", None).unwrap(),
            PassphraseVerifyOutcome::Absent
        );
        assert!(matches!(
            verify_wipe_passphrase_detailed("burn-998877", Some("{corrupted")).unwrap(),
            PassphraseVerifyOutcome::Corrupted { .. }
        ));
        assert!(verify_wipe_passphrase("burn-998877", Some(&stored)));
        assert!(!verify_wipe_passphrase("burn-998878", Some(&stored)));
        assert!(!verify_primary_passphrase("burn-998877", Some(&stored)));

        let primary = create_primary_passphrase_verifier("MainPass#42", 15_000).unwrap();
        assert_eq!(
            verify_primary_passphrase_detailed("MainPass#42", Some(&primary)).unwrap(),
            PassphraseVerifyOutcome::Match
        );
        assert_eq!(
            verify_primary_passphrase_detailed("MainPass#43", Some(&primary)).unwrap(),
            PassphraseVerifyOutcome::Mismatch
        );
        assert_eq!(
            verify_primary_passphrase_detailed("MainPass#42", None).unwrap(),
            PassphraseVerifyOutcome::Absent
        );
        assert!(matches!(
            verify_primary_passphrase_detailed("MainPass#42", Some("{bad")).unwrap(),
            PassphraseVerifyOutcome::Corrupted { .. }
        ));
        assert!(!verify_wipe_passphrase("MainPass#42", Some(&primary)));
        assert_eq!(create_primary_passphrase_verifier("", 15_000).unwrap(), "");
    }

    #[test]
    fn unified_serialization_edge_cases_and_redacted_debug() {
        assert_eq!(inspect_wipe_verifier(None), WipeVerifierInspection::Absent);
        assert_eq!(inspect_wipe_verifier(Some("   ")), WipeVerifierInspection::Absent);

        let salt16 = STANDARD.encode([1u8; 16]);
        let hash32 = STANDARD.encode([2u8; 32]);

        // Integral float `310000.0` is accepted identically to JS Number.isInteger
        let float_int = format!(
            r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":310000.0,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#
        );
        let inspected = inspect_wipe_verifier(Some(&float_int));
        assert!(matches!(inspected, WipeVerifierInspection::Valid { .. }));
        // Debug output must redact secret/verifier fields
        let dbg_str = format!("{inspected:?}");
        assert!(!dbg_str.contains(&salt16));
        assert!(!dbg_str.contains(&hash32));
        assert!(dbg_str.contains("[REDACTED]"));

        // Non-canonical Base64 (unpadded or containing newline) rejected
        let salt_unpadded = salt16.trim_end_matches('=');
        let unpadded_json = format!(
            r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":10000,"saltB64":"{salt_unpadded}","hashB64":"{hash32}"}}"#
        );
        assert!(matches!(
            inspect_wipe_verifier(Some(&unpadded_json)),
            WipeVerifierInspection::Corrupted { .. }
        ));

        let salt_newline = format!("{}\n{}", &salt16[..8], &salt16[8..]);
        let newline_json = format!(
            r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":10000,"saltB64":"{}","hashB64":"{hash32}"}}"#,
            salt_newline.replace('\n', "\\n")
        );
        assert!(matches!(
            inspect_wipe_verifier(Some(&newline_json)),
            WipeVerifierInspection::Corrupted { .. }
        ));

        // Multibyte UTF-8 exceeding 4096 UTF-8 bytes even if < 4096 UTF-16 code units rejected
        let cjk_pad = "密".repeat(1500); // 1500 UTF-16 units, 4500 UTF-8 bytes
        let utf8_oversized = format!(
            r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":10000,"saltB64":"{salt16}","hashB64":"{hash32}","meta":"{cjk_pad}"}}"#
        );
        assert!(utf8_oversized.encode_utf16().count() < 4096);
        assert!(utf8_oversized.len() > 4096);
        assert!(matches!(
            inspect_wipe_verifier(Some(&utf8_oversized)),
            WipeVerifierInspection::Corrupted { .. }
        ));

        // Standard invalid cases
        let bad_cases = [
            "{not json",
            "[]",
            "null",
            &format!(r#"{{"v":2,"alg":"PBKDF2-SHA256","iters":10000,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            &format!(r#"{{"v":1,"alg":"SHA1","iters":10000,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            &format!(r#"{{"v":1,"alg":null,"iters":10000,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            &format!(r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":9999,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            &format!(r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":1000001,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            &format!(r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":10000.5,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            &format!(r#"{{"v":0.9999999999999999,"alg":"PBKDF2-SHA256","iters":10000,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            &format!(r#"{{"v":0.9999999999999998,"alg":"PBKDF2-SHA256","iters":10000,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            &format!(r#"{{"v":1.0000000000000002,"alg":"PBKDF2-SHA256","iters":10000,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            &format!(r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":10000,"saltB64":"!!!","hashB64":"{hash32}"}}"#),
            &format!(r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":10000,"saltB64":"{}","hashB64":"{hash32}"}}"#, STANDARD.encode([1u8; 7])),
            &format!(r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":10000,"saltB64":"{}","hashB64":"{hash32}"}}"#, STANDARD.encode([1u8; 65])),
            &format!(r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":10000,"saltB64":"{salt16}","hashB64":"{}"}}"#, STANDARD.encode([2u8; 31])),
        ];
        for raw in bad_cases {
            assert!(
                matches!(inspect_wipe_verifier(Some(raw)), WipeVerifierInspection::Corrupted { .. }),
                "expected Corrupted for: {raw}"
            );
            assert!(matches!(
                verify_wipe_passphrase_detailed("anything", Some(raw)).unwrap(),
                PassphraseVerifyOutcome::Corrupted { .. }
            ));
        }

        // Legacy record without `alg` field is accepted
        let legacy_no_alg = format!(
            r#"{{"v":1,"iters":10000,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#
        );
        assert!(matches!(
            inspect_wipe_verifier(Some(&legacy_no_alg)),
            WipeVerifierInspection::Valid { .. }
        ));
    }

    #[test]
    fn argon2id_v2_verifier_golden_vectors_and_bounds() {
        // Golden vector 1: exact match with @noble/hashes/argon2.js
        let out1 = derive_argon2id(b"password", b"somesalt", 8_192, 1, 1).unwrap();
        assert_eq!(
            hex::encode(out1.as_ref()),
            "07200454a4c2369a893741c6bf6355f29bf357857cc5eb8e8795104fbe70a38e"
        );

        // Golden vector 2: standard parameters (32 MiB, t=3, p=1) exact match with @noble/hashes/argon2.js
        let out2 = derive_argon2id(
            b"StrongPass!2026",
            &[7u8; 16],
            DEFAULT_ARGON2_M_KIB,
            DEFAULT_ARGON2_T,
            DEFAULT_ARGON2_P,
        )
        .unwrap();
        assert_eq!(
            hex::encode(out2.as_ref()),
            "a877e379ec210cca7534796d55a40b4881469a38f7c4c2d7c12f717e31d29f7a"
        );

        // Default v2 creation & verification roundtrip
        let v2_wipe = create_wipe_verifier_default("AltPass#2026").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&v2_wipe).unwrap();
        assert_eq!(parsed["v"], 2);
        assert_eq!(parsed["alg"], VERIFIER_ALG_ARGON2ID);
        assert_eq!(parsed["mKiB"], DEFAULT_ARGON2_M_KIB);
        assert_eq!(parsed["t"], DEFAULT_ARGON2_T);
        assert_eq!(parsed["p"], DEFAULT_ARGON2_P);
        assert!(parsed.get("iters").is_none());
        assert_eq!(
            verify_wipe_passphrase_detailed("AltPass#2026", Some(&v2_wipe)).unwrap(),
            PassphraseVerifyOutcome::Match
        );
        assert_eq!(
            verify_wipe_passphrase_detailed("AltPass#2027", Some(&v2_wipe)).unwrap(),
            PassphraseVerifyOutcome::Mismatch
        );
        assert_eq!(
            verify_primary_passphrase_detailed("AltPass#2026", Some(&v2_wipe)).unwrap(),
            PassphraseVerifyOutcome::Mismatch
        );

        let v2_primary = create_primary_passphrase_verifier_default("MainPass#2026").unwrap();
        assert_eq!(
            verify_primary_passphrase_detailed("MainPass#2026", Some(&v2_primary)).unwrap(),
            PassphraseVerifyOutcome::Match
        );
        assert_eq!(
            verify_primary_passphrase_detailed("WrongPass#2026", Some(&v2_primary)).unwrap(),
            PassphraseVerifyOutcome::Mismatch
        );
        assert_eq!(
            verify_wipe_passphrase_detailed("MainPass#2026", Some(&v2_primary)).unwrap(),
            PassphraseVerifyOutcome::Mismatch
        );
        assert_eq!(create_primary_passphrase_verifier_default("").unwrap(), "");

        // Strict v2 boundary rejections
        let salt16 = STANDARD.encode([3u8; 16]);
        let hash32 = STANDARD.encode([4u8; 32]);
        let bad_v2_cases = [
            format!(r#"{{"v":3,"alg":"ARGON2ID","mKiB":32768,"t":3,"p":1,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            format!(r#"{{"v":2,"mKiB":32768,"t":3,"p":1,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            format!(r#"{{"v":2,"alg":"ARGON2ID","mKiB":8191,"t":3,"p":1,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            format!(r#"{{"v":2,"alg":"ARGON2ID","mKiB":262145,"t":3,"p":1,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            format!(r#"{{"v":2,"alg":"ARGON2ID","mKiB":32768.5,"t":3,"p":1,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            format!(r#"{{"v":2,"alg":"ARGON2ID","mKiB":32768,"t":0,"p":1,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            format!(r#"{{"v":2,"alg":"ARGON2ID","mKiB":32768,"t":17,"p":1,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            format!(r#"{{"v":2,"alg":"ARGON2ID","mKiB":32768,"t":3,"p":0,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
            format!(r#"{{"v":2,"alg":"ARGON2ID","mKiB":32768,"t":3,"p":5,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
        ];
        for raw in bad_v2_cases {
            assert!(
                matches!(inspect_wipe_verifier(Some(&raw)), WipeVerifierInspection::Corrupted { .. }),
                "expected Corrupted for v2: {raw}"
            );
        }
    }
}
