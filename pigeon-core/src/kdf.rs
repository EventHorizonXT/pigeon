//! PBKDF2-SHA256 passphrase verifier derivation, strict inspection, and constant-time verification.
//!
//! Unified wire and policy contract shared identically with `src/lib/wipeProtection.ts`:
//! - PBKDF2-HMAC-SHA256, 32-byte derived hash, 16-byte random salt on creation
//! - Iteration bounds strictly enforced in `[10_000, 1_000_000]`, default `310_000`
//! - JSON schema: `{"v":1,"alg":"PBKDF2-SHA256","iters":310000,"saltB64":"...","hashB64":"..."}`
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
/// Maximum allowed serialized JSON length in UTF-8 bytes for a stored verifier record.
pub const MAX_VERIFIER_JSON_BYTES: usize = 4096;
/// Expected verifier algorithm tag.
pub const VERIFIER_ALG: &str = "PBKDF2-SHA256";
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
/// Implements redacted `Debug` so stored salt/hash fields are never printed in diagnostics.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WipeVerifierRecord {
    pub v: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    pub iters: u32,
    pub salt_b64: String,
    pub hash_b64: String,
}

impl fmt::Debug for WipeVerifierRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WipeVerifierRecord")
            .field("v", &self.v)
            .field("alg", &self.alg)
            .field("iters", &self.iters)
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

/// Create a PBKDF2-SHA256 backup wipe passphrase verifier JSON record.
///
/// Rejects passphrases shorter than 6 UTF-16 code units or iterations outside `[10_000, 1_000_000]`.
pub fn create_wipe_verifier(passphrase: &str, iters: u32) -> Result<String, CoreError> {
    if passphrase.is_empty() || passphrase.encode_utf16().count() < MIN_WIPE_PASSPHRASE_LEN {
        return Err(CoreError::InvalidInput("备用抹除口令至少需要 6 位字符".into()));
    }
    validate_iters(iters)?;
    let salt = random_array::<WIPE_SALT_LEN>()?;
    let pass_buf = Zeroizing::new(passphrase.as_bytes().to_vec());
    let hash = derive_pbkdf2_sha256(&pass_buf, salt.as_ref(), iters)?;
    let record = WipeVerifierRecord {
        v: 1,
        alg: Some(VERIFIER_ALG.to_string()),
        iters,
        salt_b64: STANDARD.encode(salt.as_ref()),
        hash_b64: STANDARD.encode(hash.as_ref()),
    };
    serde_json::to_string(&record).map_err(|e| CoreError::Crypto(format!("serialize verifier: {e}")))
}

/// Create an independent primary passphrase verifier JSON record (domain-separated with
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
        iters,
        salt_b64: STANDARD.encode(salt.as_ref()),
        hash_b64: STANDARD.encode(hash.as_ref()),
    };
    serde_json::to_string(&record).map_err(|e| CoreError::Crypto(format!("serialize verifier: {e}")))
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

    // Version must be exact integer 1
    if obj.get("v").and_then(json_exact_u32) != Some(1) {
        return WipeVerifierInspection::Corrupted {
            reason: "不支持的验证器版本".into(),
        };
    }

    // Algorithm is optional for legacy compatibility, but if present must be "PBKDF2-SHA256"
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

    // Iterations must be an exact integer within [MIN_WIPE_PBKDF2_ITERS, MAX_WIPE_PBKDF2_ITERS]
    let iters = match obj.get("iters").and_then(json_exact_u32) {
        Some(n) if (MIN_WIPE_PBKDF2_ITERS..=MAX_WIPE_PBKDF2_ITERS).contains(&n) => n,
        _ => {
            return WipeVerifierInspection::Corrupted {
                reason: "验证器迭代次数超出安全边界".into(),
            };
        }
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
            v: 1,
            alg,
            iters,
            salt_b64: salt_b64.to_string(),
            hash_b64: hash_b64.to_string(),
        },
        salt,
        expected_hash,
    }
}

/// Constant-time verification of a backup wipe passphrase returning a structured outcome that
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
    let actual = derive_pbkdf2_sha256(&pass_buf, &salt, record.iters)?;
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
    let actual = derive_pbkdf2_sha256(&prefixed, &salt, record.iters)?;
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
}
