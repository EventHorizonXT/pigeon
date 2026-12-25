//! Bundle v2, PQ keyring lifecycle, key rotation, dual signatures, organization certificate
//! chains, revocations, Safety Number v2, and PBKDF2 + XChaCha20-Poly1305 keyring protection.
//!
//! Exact wire-format and behavioral parity with `src/lib/bundle.ts` and key inspection in `src/lib/km.ts`:
//! - `BUNDLE_VERSION = 2`, `MAX_RETIRING_EPOCHS = 8`, `MAX_KEYRING_RETIRING_LIST = 32`
//! - Dual signing: Ed25519 (Pigeon Strict Profile) + ML-DSA-65 (FIPS 204) AND-combined
//! - Identity anchor: `hex(SHA3-256("<edPk>:<mldsaPk>:anchor:2"))`
//! - Current epoch fingerprint: `hex(SHA3-256("<edPk>:<mldsaPk>:<kemPk>:<xPk>:2"))`
//! - Certificate chain verification: cycle detection, depth <= 8, validity window, org continuity,
//!   64-hex `subjectPq` + key binding, role hierarchy (`root -> admin|member`, `admin -> member`),
//!   root-only self-signed termination, optional trusted roots
//! - Fail-closed revocation verification: self-revocation only unless `certs` or custom authorizer
//! - Safety Number v2: UTF-16 sorted `"pgpFpr:pqFpr"` double SHA-256 with `"pigeon-safety-v2"` -> 12x5 digits
//! - Keyring protection: `PBKDF2-SHA256/XChaCha20-Poly1305` (default 310,000 iters, bounds `[10_000, 1_000_000]`),
//!   mathematical pair self-test on Ed25519 / ML-DSA-65 / X25519 / ML-KEM-768, distinct
//!   `KeyringCorrupted` vs `KeyringPassphraseMismatch` outcomes
//! - Memory ownership scope: decoded secret keys, PBKDF2 derived keys, AEAD plaintext buffers, and
//!   passphrase buffers are wrapped in `Zeroizing` immediately upon creation/decode. Caller-owned
//!   `PqKeyring` Base64 string fields, `serde_json::Value` structures returned across IPC, allocator
//!   history, and JS strings live outside Rust `Zeroizing`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::canonical_json::{canonical_json, canonical_json_value, cmp_utf16};
use crate::kdf::{
    derive_argon2id, derive_pbkdf2_sha256, validate_argon2_params, DEFAULT_ARGON2_M_KIB,
    DEFAULT_ARGON2_P, DEFAULT_ARGON2_T, MAX_ARGON2_M_KIB, MAX_ARGON2_P, MAX_ARGON2_T,
    MIN_ARGON2_M_KIB, MIN_ARGON2_P, MIN_ARGON2_T, VERIFIER_ALG, VERIFIER_ALG_ARGON2ID,
};
use crate::pq::{
    aead_decrypt, aead_encrypt, dsa_keygen, dsa_sign, dsa_verify, ed25519_keygen,
    ed25519_keygen_from_seed, ed25519_sign, ed25519_verify, kem_decapsulate, kem_encapsulate,
    kem_keygen, random_array, sha256, sha3_256, x25519_keygen, x25519_keygen_from_seed,
    AEAD_NONCE_LEN, AEAD_TAG_LEN, ED25519_KEY_LEN, ED25519_SIG_LEN, MLDSA65_PK_LEN,
    MLDSA65_SIG_LEN, MLDSA65_SK_LEN, MLKEM768_PK_LEN, MLKEM768_SK_LEN, X25519_KEY_LEN,
};
use crate::CoreError;

/// Bundle v2 protocol version.
pub const BUNDLE_VERSION: u32 = 2;
/// Maximum number of retiring KEM epochs kept on rotation.
pub const MAX_RETIRING_EPOCHS: usize = 8;
/// Maximum accepted length of `kemRetiringList` during structural validation.
pub const MAX_KEYRING_RETIRING_LIST: usize = 32;
/// Keyring at-rest encryption algorithm tag (v1 legacy PBKDF2-SHA256).
pub const KEYRING_ENC_ALG: &str = "PBKDF2-SHA256/XChaCha20-Poly1305";
/// Keyring at-rest encryption algorithm tag (v2 default Argon2id).
pub const KEYRING_ENC_ALG_V2: &str = "ARGON2ID/XChaCha20-Poly1305";
/// Default PBKDF2-SHA256 iteration count for legacy v1 keyring protection.
pub const KEYRING_PBKDF2_ITERS: u32 = 310_000;
/// Minimum allowed PBKDF2 iteration count for keyring protection.
pub const MIN_KEYRING_PBKDF2_ITERS: u32 = 10_000;
/// Maximum allowed PBKDF2 iteration count for keyring protection.
pub const MAX_KEYRING_PBKDF2_ITERS: u32 = 1_000_000;
/// Maximum accepted cleartext keyring JSON UTF-8 byte length (2 MiB).
pub const MAX_KEYRING_PLAINTEXT_BYTES: usize = 2 * 1024 * 1024;
/// Backward-compatible alias for [`MAX_KEYRING_PLAINTEXT_BYTES`].
pub const MAX_KEYRING_JSON_BYTES: usize = MAX_KEYRING_PLAINTEXT_BYTES;
/// Maximum accepted stored (encrypted or cleartext) keyring UTF-8 byte length (3 MiB),
/// comfortably covering Base64 + AEAD tag + JSON wrapper overhead for a full 2 MiB cleartext keyring.
pub const MAX_KEYRING_STORED_BYTES: usize = 3 * 1024 * 1024;
/// Minimum salt byte length accepted when unprotecting a keyring.
pub const MIN_KEYRING_SALT_LEN: usize = 8;
/// Maximum salt byte length accepted when unprotecting a keyring.
pub const MAX_KEYRING_SALT_LEN: usize = 64;
/// Salt byte length generated when protecting a keyring.
pub const KEYRING_SALT_LEN: usize = 16;
/// Fixed probe message used for ML-DSA-65 mathematical pair self-test.
pub const KEYRING_PAIR_CHECK_MSG: &[u8] = b"pigeon-keyring-pair-selftest-v1";
const MS_PER_DAY: i64 = 86_400_000;
const MAX_SAFE_INT_I64: i64 = 9_007_199_254_740_991;
const MAX_SAFE_INT_F64: f64 = 9_007_199_254_740_991.0;

/// Exact ECMAScript WhiteSpace + LineTerminator character class (identical to JS `/\s/` and
/// `String.prototype.trim()` across all Unicode scalar values: includes `U+FEFF`, excludes `U+0085`).
pub(crate) fn is_ecmascript_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{0009}'..='\u{000D}'
            | '\u{0020}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
            | '\u{FEFF}'
    )
}

pub(crate) fn trim_ecmascript_whitespace(s: &str) -> &str {
    s.trim_matches(is_ecmascript_whitespace)
}

/// Normalize a fingerprint string: trim, whole-string lowercase (matching JS `.toLowerCase()`
/// context-sensitive Unicode casing such as Greek final sigma), and strip all ECMAScript `\s`
/// whitespace (matching `normalizeFpr` in `src/lib/bundle.ts`).
pub fn normalize_fpr(fpr: &str) -> String {
    trim_ecmascript_whitespace(fpr)
        .to_lowercase()
        .chars()
        .filter(|c| !is_ecmascript_whitespace(*c))
        .collect()
}

/// Parse an exact finite non-negative integer JSON number into `u32`, matching JS
/// `Number.isSafeInteger` semantics (with `serde_json/float_roundtrip` enabled).
pub(crate) fn json_exact_u32(val: &serde_json::Value) -> Option<u32> {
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

/// Parse an exact finite integer JSON number within JS safe integer range
/// (`-(2^53 - 1)..=(2^53 - 1)`) into `i64`.
pub(crate) fn json_exact_i64(val: &serde_json::Value) -> Option<i64> {
    if let Some(i) = val.as_i64() {
        return (-MAX_SAFE_INT_I64..=MAX_SAFE_INT_I64).contains(&i).then_some(i);
    }
    if let Some(u) = val.as_u64() {
        return i64::try_from(u)
            .ok()
            .filter(|i| (-MAX_SAFE_INT_I64..=MAX_SAFE_INT_I64).contains(i));
    }
    if let Some(f) = val.as_f64() {
        if f.is_finite() && (-MAX_SAFE_INT_F64..=MAX_SAFE_INT_F64).contains(&f) && f.fract() == 0.0
        {
            return Some(f as i64);
        }
    }
    None
}

fn contains_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    haystack.to_ascii_lowercase().contains(needle_lower)
}

pub(crate) fn decode_strict_b64(raw: &str, label: &'static str) -> Result<Vec<u8>, CoreError> {
    STANDARD
        .decode(raw)
        .map_err(|e| CoreError::InvalidBase64(format!("{label}: {e}")))
}

fn decode_fixed_secret_b64(
    raw: &str,
    expected_len: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if raw.is_empty() {
        return Err(CoreError::KeyringCorrupted(format!(
            "PQ 密钥环缺少字段：{label}"
        )));
    }
    let Ok(bytes) = STANDARD.decode(raw).map(Zeroizing::new) else {
        return Err(CoreError::KeyringCorrupted(format!(
            "PQ 密钥环字段 Base64 损坏：{label}"
        )));
    };
    if bytes.len() != expected_len {
        return Err(CoreError::KeyringCorrupted(format!(
            "PQ 密钥环字段长度无效：{label}（预期 {expected_len} 字节，实际 {} 字节）",
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// Serde helper distinguishing absent field (`None`) from explicit JSON `null` (`Some(None)`).
mod double_option {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn deserialize<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
    where
        T: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        Deserialize::deserialize(deserializer).map(Some)
    }

    pub fn serialize<T, S>(val: &Option<Option<T>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        T: Serialize,
        S: Serializer,
    {
        match val {
            Some(inner) => inner.serialize(serializer),
            None => serializer.serialize_none(),
        }
    }
}

/// Serde helper accepting integral JSON floats (e.g. `2.0`, `1e0`) while rejecting fractions (`0.9999999999999999`).
pub(crate) mod exact_u32_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<u32, D::Error>
    where
        D: Deserializer<'de>,
    {
        let val = serde_json::Value::deserialize(deserializer)?;
        super::json_exact_u32(&val)
            .ok_or_else(|| serde::de::Error::custom("expected exact non-negative u32 JSON integer"))
    }

    pub fn serialize<S>(val: &u32, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u32(*val)
    }
}

pub(crate) mod opt_exact_u32_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let val = serde_json::Value::deserialize(deserializer)?;
        if val.is_null() {
            return Ok(None);
        }
        super::json_exact_u32(&val)
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom("expected exact non-negative u32 JSON integer"))
    }

    pub fn serialize<S>(val: &Option<u32>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match val {
            Some(v) => serializer.serialize_u32(*v),
            None => serializer.serialize_none(),
        }
    }
}

pub(crate) mod exact_i64_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<i64, D::Error>
    where
        D: Deserializer<'de>,
    {
        let val = serde_json::Value::deserialize(deserializer)?;
        super::json_exact_i64(&val)
            .ok_or_else(|| serde::de::Error::custom("expected exact finite i64 JSON integer"))
    }

    pub fn serialize<S>(val: &i64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_i64(*val)
    }
}

pub(crate) mod opt_exact_i64_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let val = serde_json::Value::deserialize(deserializer)?;
        if val.is_null() {
            return Ok(None);
        }
        super::json_exact_i64(&val)
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom("expected exact finite i64 JSON integer"))
    }

    pub fn serialize<S>(val: &Option<i64>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match val {
            Some(v) => serializer.serialize_i64(*v),
            None => serializer.serialize_none(),
        }
    }
}

// ---------- PQ Keyring & Key Rotation ----------

/// Single X25519 + ML-KEM-768 encapsulation epoch inside [`PqKeyring`].
///
/// Implements redacted `Debug` so secret keys are never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KemEpoch {
    pub pk: String,
    pub sk: String,
    pub x_pk: String,
    pub x_sk: String,
    #[serde(default, with = "exact_i64_serde")]
    pub created_at: i64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_exact_i64_serde"
    )]
    pub until: Option<i64>,
}

impl Zeroize for KemEpoch {
    fn zeroize(&mut self) {
        self.pk.zeroize();
        self.sk.zeroize();
        self.x_pk.zeroize();
        self.x_sk.zeroize();
        self.created_at = 0;
        self.until = None;
    }
}

impl fmt::Debug for KemEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemEpoch")
            .field("pk_len", &self.pk.len())
            .field("sk", &"[REDACTED]")
            .field("x_pk_len", &self.x_pk.len())
            .field("x_sk", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("until", &self.until)
            .finish()
    }
}

/// Local PQ keyring containing Ed25519 + ML-DSA-65 identity keys and rotating X25519 + ML-KEM-768 epochs.
///
/// Implements redacted `Debug` so secret key fields are never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PqKeyring {
    pub ed_pk: String,
    pub ed_sk: String,
    pub mldsa_pk: String,
    pub mldsa_sk: String,
    pub kem: KemEpoch,
    pub kem_retiring: Option<KemEpoch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_retiring_list: Option<Vec<KemEpoch>>,
    /// Public-only previous encapsulation keys retained after expiring retiring private keys
    /// under the same `gen`, so `BundleV2` `materialHash` stays stable on already-deployed relays
    /// until the next `gen + 1` rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_prev_pk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_prev_pk: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_exact_u32_serde"
    )]
    pub gen: Option<u32>,
    #[serde(default, with = "exact_i64_serde")]
    pub created_at: i64,
}

impl Zeroize for PqKeyring {
    fn zeroize(&mut self) {
        self.ed_pk.zeroize();
        self.ed_sk.zeroize();
        self.mldsa_pk.zeroize();
        self.mldsa_sk.zeroize();
        self.kem.zeroize();
        if let Some(ref mut r) = self.kem_retiring {
            r.zeroize();
        }
        self.kem_retiring = None;
        if let Some(ref mut list) = self.kem_retiring_list {
            for item in list.iter_mut() {
                item.zeroize();
            }
            list.clear();
        }
        self.kem_retiring_list = None;
        if let Some(ref mut pk) = self.kem_prev_pk {
            pk.zeroize();
        }
        self.kem_prev_pk = None;
        if let Some(ref mut xpk) = self.x_prev_pk {
            xpk.zeroize();
        }
        self.x_prev_pk = None;
        self.gen = None;
        self.created_at = 0;
    }
}

impl fmt::Debug for PqKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqKeyring")
            .field("ed_pk_len", &self.ed_pk.len())
            .field("ed_sk", &"[REDACTED]")
            .field("mldsa_pk_len", &self.mldsa_pk.len())
            .field("mldsa_sk", &"[REDACTED]")
            .field("kem", &self.kem)
            .field("kem_retiring", &self.kem_retiring)
            .field("kem_retiring_list", &self.kem_retiring_list)
            .field("kem_prev_pk_len", &self.kem_prev_pk.as_ref().map(String::len))
            .field("x_prev_pk_len", &self.x_prev_pk.as_ref().map(String::len))
            .field("gen", &self.gen)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Create a fresh PQ keyring (Ed25519 + ML-DSA-65 + X25519 + ML-KEM-768) stamped with `now_ms`.
pub fn create_keyring(now_ms: i64) -> Result<PqKeyring, CoreError> {
    let ed_kp = ed25519_keygen()?;
    let dsa_kp = dsa_keygen()?;
    let kem_kp = kem_keygen()?;
    let x_kp = x25519_keygen()?;
    Ok(PqKeyring {
        ed_pk: STANDARD.encode(ed_kp.public_key),
        ed_sk: STANDARD.encode(ed_kp.secret_key.as_slice()),
        mldsa_pk: STANDARD.encode(&dsa_kp.public_key),
        mldsa_sk: STANDARD.encode(dsa_kp.secret_key.as_slice()),
        kem: KemEpoch {
            pk: STANDARD.encode(&kem_kp.public_key),
            sk: STANDARD.encode(kem_kp.secret_key.as_slice()),
            x_pk: STANDARD.encode(x_kp.public_key),
            x_sk: STANDARD.encode(x_kp.secret_key.as_slice()),
            created_at: now_ms,
            until: None,
        },
        kem_retiring: None,
        kem_retiring_list: Some(Vec::new()),
        kem_prev_pk: None,
        x_prev_pk: None,
        gen: Some(1),
        created_at: now_ms,
    })
}

/// Stable PQ identity anchor bound only to long-term Ed25519 + ML-DSA-65 public keys.
pub fn pq_identity_anchor(ed_pk: &str, mldsa_pk: &str) -> String {
    let input = format!("{ed_pk}:{mldsa_pk}:anchor:{BUNDLE_VERSION}");
    hex::encode(sha3_256(input.as_bytes()))
}

/// Compute the stable PQ identity anchor from a [`PqKeyring`].
pub fn keyring_identity_anchor(keyring: &PqKeyring) -> String {
    pq_identity_anchor(&keyring.ed_pk, &keyring.mldsa_pk)
}

/// Current epoch PQ fingerprint (`SHA3-256(edPk:mldsaPk:kemPk:xPk:2)`).
pub fn pq_fingerprint(ed_pk: &str, mldsa_pk: &str, kem_pk: &str, x_pk: &str) -> String {
    let input = format!("{ed_pk}:{mldsa_pk}:{kem_pk}:{x_pk}:{BUNDLE_VERSION}");
    hex::encode(sha3_256(input.as_bytes()))
}

/// Compute the current epoch PQ fingerprint from a [`PqKeyring`].
pub fn keyring_fingerprint(keyring: &PqKeyring) -> String {
    pq_fingerprint(
        &keyring.ed_pk,
        &keyring.mldsa_pk,
        &keyring.kem.pk,
        &keyring.kem.x_pk,
    )
}

/// Return all non-expired retiring KEM epochs (newest-first, deduplicated by `pk`).
pub fn active_retiring_epochs(keyring: &PqKeyring, now_ms: i64) -> Vec<KemEpoch> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let list_iter = keyring
        .kem_retiring_list
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .chain(keyring.kem_retiring.iter());
    for epoch in list_iter {
        if seen.contains(epoch.pk.as_str()) {
            continue;
        }
        if epoch.until.is_some_and(|until| now_ms > until) {
            continue;
        }
        seen.insert(epoch.pk.clone());
        out.push(epoch.clone());
    }
    out
}

/// Count unique stored retiring KEM epochs in `keyring`.
pub fn stored_retiring_epoch_count(keyring: &PqKeyring) -> u32 {
    let mut seen = HashSet::new();
    let iter = keyring
        .kem_retiring_list
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .chain(keyring.kem_retiring.iter());
    for epoch in iter {
        seen.insert(epoch.pk.as_str());
    }
    seen.len() as u32
}

/// Return the earliest positive `until` expiry timestamp (in ms) across all stored retiring KEM
/// epochs, or `0` when no retiring epochs with a positive expiry exist.
pub fn earliest_retiring_expiry_ms(keyring: &PqKeyring) -> i64 {
    let mut earliest: Option<i64> = None;
    let iter = keyring
        .kem_retiring_list
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .chain(keyring.kem_retiring.iter());
    for epoch in iter {
        if let Some(until) = epoch.until {
            if until > 0 {
                earliest = Some(match earliest {
                    Some(cur) => cur.min(until),
                    None => until,
                });
            }
        }
    }
    earliest.unwrap_or(0)
}

/// Fast-check whether `keyring` contains at least one expired retiring KEM epoch at `now_ms`.
pub fn has_expired_retiring_epochs(keyring: &PqKeyring, now_ms: i64) -> bool {
    let list = keyring.kem_retiring_list.as_deref().unwrap_or(&[]);
    let has_expired_single = keyring
        .kem_retiring
        .as_ref()
        .is_some_and(|e| e.until.is_some_and(|until| now_ms > until));
    let has_expired_in_list = list
        .iter()
        .any(|e| e.until.is_some_and(|until| now_ms > until));
    has_expired_single || has_expired_in_list
}

/// Prune all expired retiring KEM epochs (`until < now_ms`) from `keyring` without incrementing
/// `gen` or changing the active encapsulation epoch.
///
/// Erases 100% of expired secret decapsulation keys (`sk` / `xSk`) while preserving the
/// already-public `(kemPrevPk, xPrevPk)` pointer for the current `gen` so `BundleV2`'s
/// `materialHash` remains identical on all relays until the next `gen + 1` rotation.
pub fn prune_expired_retiring_epochs(keyring: &PqKeyring, now_ms: i64) -> Option<PqKeyring> {
    if !has_expired_retiring_epochs(keyring, now_ms) {
        return None;
    }
    let published_prev_pk = keyring
        .kem_prev_pk
        .clone()
        .or_else(|| keyring.kem_retiring.as_ref().map(|e| e.pk.clone()));
    let published_x_prev_pk = keyring
        .x_prev_pk
        .clone()
        .or_else(|| keyring.kem_retiring.as_ref().map(|e| e.x_pk.clone()));
    let next_list = active_retiring_epochs(keyring, now_ms);
    let next_single = next_list.first().cloned();
    let keep_pub_pointer = next_single
        .as_ref()
        .map(|e| Some(&e.pk) != published_prev_pk.as_ref() || Some(&e.x_pk) != published_x_prev_pk.as_ref())
        .unwrap_or(published_prev_pk.is_some() && published_x_prev_pk.is_some());
    Some(PqKeyring {
        ed_pk: keyring.ed_pk.clone(),
        ed_sk: keyring.ed_sk.clone(),
        mldsa_pk: keyring.mldsa_pk.clone(),
        mldsa_sk: keyring.mldsa_sk.clone(),
        gen: keyring.gen,
        kem: keyring.kem.clone(),
        kem_retiring: next_single,
        kem_retiring_list: Some(next_list),
        kem_prev_pk: if keep_pub_pointer { published_prev_pk } else { None },
        x_prev_pk: if keep_pub_pointer { published_x_prev_pk } else { None },
        created_at: keyring.created_at,
    })
}

/// Rotate the X25519 + ML-KEM-768 encapsulation epoch, preserving up to [`MAX_RETIRING_EPOCHS`]
/// non-expired prior epochs and incrementing `gen` monotonically.
pub fn rotate_keyring(
    keyring: &PqKeyring,
    grace_days: u32,
    now_ms: i64,
) -> Result<PqKeyring, CoreError> {
    let kem_kp = kem_keygen()?;
    let x_kp = x25519_keygen()?;
    let grace_ms = i64::from(grace_days)
        .checked_mul(MS_PER_DAY)
        .ok_or_else(|| CoreError::InvalidInput("grace_days overflow".into()))?;
    let until = now_ms
        .checked_add(grace_ms)
        .ok_or_else(|| CoreError::InvalidInput("rotation grace timestamp overflow".into()))?;
    let retired_current = KemEpoch {
        until: Some(until),
        ..keyring.kem.clone()
    };
    let mut next_list = Vec::with_capacity(MAX_RETIRING_EPOCHS);
    next_list.push(retired_current.clone());
    for prev in active_retiring_epochs(keyring, now_ms) {
        if prev.pk == retired_current.pk {
            continue;
        }
        if next_list.len() >= MAX_RETIRING_EPOCHS {
            break;
        }
        next_list.push(prev);
    }
    let current_gen = keyring.gen.unwrap_or(1);
    if current_gen == 0 {
        return Err(CoreError::KeyringCorrupted("PQ 密钥环代次无效".into()));
    }
    let next_gen = current_gen
        .checked_add(1)
        .ok_or_else(|| CoreError::InvalidInput("keyring generation overflow".into()))?;
    Ok(PqKeyring {
        ed_pk: keyring.ed_pk.clone(),
        ed_sk: keyring.ed_sk.clone(),
        mldsa_pk: keyring.mldsa_pk.clone(),
        mldsa_sk: keyring.mldsa_sk.clone(),
        gen: Some(next_gen),
        kem_retiring: Some(retired_current),
        kem_retiring_list: Some(next_list),
        kem_prev_pk: None,
        x_prev_pk: None,
        kem: KemEpoch {
            pk: STANDARD.encode(&kem_kp.public_key),
            sk: STANDARD.encode(kem_kp.secret_key.as_slice()),
            x_pk: STANDARD.encode(x_kp.public_key),
            x_sk: STANDARD.encode(x_kp.secret_key.as_slice()),
            created_at: now_ms,
            until: None,
        },
        created_at: keyring.created_at,
    })
}

// ---------- Dual Signatures (Ed25519 Strict Profile AND ML-DSA-65) ----------

/// Dual signature pair (`ed` = Ed25519 Base64, `pq` = ML-DSA-65 Base64).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigPair {
    pub ed: String,
    pub pq: String,
}

/// Raw secret signing keys for dual Ed25519 + ML-DSA-65 signing (wrapped in `Zeroizing`).
#[derive(Clone)]
pub struct SignKeys {
    pub ed_sk: Zeroizing<[u8; ED25519_KEY_LEN]>,
    pub pq_sk: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for SignKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignKeys")
            .field("ed_sk", &"[REDACTED]")
            .field("pq_sk", &"[REDACTED]")
            .finish()
    }
}

impl SignKeys {
    /// Construct [`SignKeys`] from raw byte slices, validating exact key lengths.
    pub fn from_slices(ed_sk: &[u8], pq_sk: &[u8]) -> Result<Self, CoreError> {
        if ed_sk.len() != ED25519_KEY_LEN {
            return Err(CoreError::InvalidLength {
                label: "Ed25519 secret key",
                expected: ED25519_KEY_LEN,
                actual: ed_sk.len(),
            });
        }
        if pq_sk.len() != MLDSA65_SK_LEN {
            return Err(CoreError::InvalidLength {
                label: "ML-DSA-65 secret key",
                expected: MLDSA65_SK_LEN,
                actual: pq_sk.len(),
            });
        }
        let mut ed_arr = Zeroizing::new([0u8; ED25519_KEY_LEN]);
        ed_arr.copy_from_slice(ed_sk);
        Ok(Self {
            ed_sk: ed_arr,
            pq_sk: Zeroizing::new(pq_sk.to_vec()),
        })
    }
}

/// Extract zeroizing [`SignKeys`] from a [`PqKeyring`].
pub fn keyring_sign_keys(keyring: &PqKeyring) -> Result<SignKeys, CoreError> {
    let ed_vec = decode_fixed_secret_b64(&keyring.ed_sk, ED25519_KEY_LEN, "edSk")?;
    let pq_vec = decode_fixed_secret_b64(&keyring.mldsa_sk, MLDSA65_SK_LEN, "mldsaSk")?;
    let mut ed_arr = Zeroizing::new([0u8; ED25519_KEY_LEN]);
    ed_arr.copy_from_slice(ed_vec.as_slice());
    Ok(SignKeys {
        ed_sk: ed_arr,
        pq_sk: pq_vec,
    })
}

/// Derive the 32-byte local at-rest DEK directly from a [`PqKeyring`]'s long-term signing seeds.
pub fn derive_local_dek_from_keyring(keyring: &PqKeyring) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let keys = keyring_sign_keys(keyring)?;
    crate::local_crypto::derive_local_dek(keys.ed_sk.as_slice(), keys.pq_sk.as_slice())
}

/// Sign `message` with both Ed25519 and ML-DSA-65.
pub fn dual_sign(keys: &SignKeys, message: &[u8]) -> Result<SigPair, CoreError> {
    let ed_sig = ed25519_sign(keys.ed_sk.as_slice(), message)?;
    let pq_sig = dsa_sign(keys.pq_sk.as_slice(), message)?;
    Ok(SigPair {
        ed: STANDARD.encode(ed_sig),
        pq: STANDARD.encode(&pq_sig),
    })
}

/// Verify both Ed25519 (Pigeon Strict Profile) and ML-DSA-65 signatures (AND-combined).
pub fn dual_verify(ed_pk: &[u8], pq_pk: &[u8], message: &[u8], sigs: &SigPair) -> bool {
    let Ok(ed_sig) = decode_strict_b64(&sigs.ed, "sigs.ed") else {
        return false;
    };
    let Ok(pq_sig) = decode_strict_b64(&sigs.pq, "sigs.pq") else {
        return false;
    };
    ed25519_verify(ed_pk, message, &ed_sig) && dsa_verify(pq_pk, message, &pq_sig)
}

// ---------- BundleV2 ----------

mod opt_vec_no_null {
    use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<T: Serialize, S: Serializer>(
        val: &Option<Vec<T>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match val {
            Some(items) => items.serialize(s),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, T: DeserializeOwned, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Vec<T>>, D::Error> {
        let raw = serde_json::Value::deserialize(d)?;
        match raw {
            serde_json::Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(serde_json::from_value(item).map_err(serde::de::Error::custom)?);
                }
                Ok(Some(out))
            }
            _ => Err(serde::de::Error::custom("optional collection must be an array, not null")),
        }
    }
}

fn validate_dual_sig_pair_value(val: &serde_json::Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    let (Some(ed_b64), Some(pq_b64)) = (
        obj.get("ed").and_then(|v| v.as_str()),
        obj.get("pq").and_then(|v| v.as_str()),
    ) else {
        return false;
    };
    matches!(decode_strict_b64(ed_b64, "sigs.ed"), Ok(b) if b.len() == ED25519_SIG_LEN)
        && matches!(decode_strict_b64(pq_b64, "sigs.pq"), Ok(b) if b.len() == MLDSA65_SIG_LEN)
}

fn validate_optional_certs_value(val: &serde_json::Value) -> bool {
    let Some(items) = val.as_array() else {
        return false;
    };
    for c in items {
        let Some(obj) = c.as_object() else {
            return false;
        };
        if obj.get("v").and_then(json_exact_u32).is_none()
            || obj.get("org").and_then(|v| v.as_str()).is_none()
            || obj.get("subject").and_then(|v| v.as_str()).is_none()
            || obj.get("subjectPq").and_then(|v| v.as_str()).is_none()
            || !matches!(
                obj.get("role").and_then(|v| v.as_str()),
                Some("root" | "admin" | "member")
            )
            || obj.get("notBefore").and_then(json_exact_i64).is_none()
            || obj.get("notAfter").and_then(json_exact_i64).is_none()
            || obj.get("issuer").and_then(|v| v.as_str()).is_none()
        {
            return false;
        }
        let Some(sigs) = obj.get("sigs") else {
            return false;
        };
        if !validate_dual_sig_pair_value(sigs) {
            return false;
        }
    }
    true
}

fn validate_optional_revocations_value(val: &serde_json::Value) -> bool {
    let Some(items) = val.as_array() else {
        return false;
    };
    for r in items {
        let Some(obj) = r.as_object() else {
            return false;
        };
        if obj.get("v").and_then(json_exact_u32).is_none()
            || obj.get("subject").and_then(|v| v.as_str()).is_none()
            || obj.get("by").and_then(|v| v.as_str()).is_none()
            || obj.get("at").and_then(json_exact_i64).is_none()
            || obj.get("reason").and_then(|v| v.as_str()).is_none()
        {
            return false;
        }
        let Some(sigs) = obj.get("sigs") else {
            return false;
        };
        if !validate_dual_sig_pair_value(sigs) {
            return false;
        }
    }
    true
}

/// Public key bundle v2 matching `BundleV2` in `src/lib/bundle.ts`.
///
/// Preserves explicit `null` vs omitted `kemPrevPk`/`xPrevPk` and any extra JSON fields
/// so canonical hashing and self-signature verification match JavaScript byte-for-byte.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleV2 {
    #[serde(with = "exact_u32_serde")]
    pub v: u32,
    pub pgp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pgp_fpr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pgp_sig: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_exact_u32_serde"
    )]
    pub gen: Option<u32>,
    pub ed_pk: String,
    pub mldsa_pk: String,
    pub kem_pk: String,
    pub x_pk: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub kem_prev_pk: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub x_prev_pk: Option<Option<String>>,
    pub pq_fpr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_anchor: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_vec_no_null"
    )]
    pub certs: Option<Vec<Cert>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_vec_no_null"
    )]
    pub revocations: Option<Vec<Revocation>>,
    pub sigs: SigPair,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Inputs for building a self-signed [`BundleV2`].
pub struct BundleSource<'a> {
    pub pgp_public: &'a str,
    pub pgp_fpr: Option<&'a str>,
    pub pgp_sig: Option<&'a str>,
    pub gen: Option<u32>,
    pub keyring: &'a PqKeyring,
    pub certs: Vec<Cert>,
    pub revocations: Vec<Revocation>,
}

/// Construct the canonical PGP cross-signature binding payload matching `bundlePgpBindingPayload`.
pub fn bundle_pgp_binding_payload(
    v: u32,
    pgp_fpr: &str,
    ed_pk: &str,
    mldsa_pk: &str,
    kem_pk: &str,
    x_pk: &str,
    gen: u32,
) -> Result<Vec<u8>, CoreError> {
    let val = serde_json::json!({
        "domain": "pigeon-bundle-pgp-binding-v2",
        "v": v,
        "pgpFpr": normalize_fpr(pgp_fpr),
        "edPk": ed_pk,
        "mldsaPk": mldsa_pk,
        "kemPk": kem_pk,
        "xPk": x_pk,
        "gen": gen,
    });
    Ok(canonical_json_value(&val)?.into_bytes())
}

/// Canonical SHA-256 hex digest of a [`BundleV2`], matching `bundleCanonicalHash`.
pub fn bundle_canonical_hash(bundle: &BundleV2) -> Result<String, CoreError> {
    let json = canonical_json(bundle)?;
    Ok(hex::encode(sha256(json.as_bytes())))
}

/// Canonical SHA-256 hex digest of a raw JSON [`BundleV2`] value.
pub fn bundle_canonical_hash_value(val: &serde_json::Value) -> Result<String, CoreError> {
    let json = canonical_json_value(val)?;
    Ok(hex::encode(sha256(json.as_bytes())))
}

/// Build and dual-sign a [`BundleV2`] matching `buildBundle` in `src/lib/bundle.ts`.
pub fn build_bundle(src: &BundleSource<'_>) -> Result<BundleV2, CoreError> {
    let gen = src.gen.or(src.keyring.gen).unwrap_or(1);
    let pgp_fpr = src
        .pgp_fpr
        .filter(|s| !s.is_empty())
        .map(normalize_fpr);
    let pgp_sig = src.pgp_sig.filter(|s| !s.is_empty()).map(str::to_string);
    let kem_prev_pk = Some(
        src.keyring
            .kem_prev_pk
            .clone()
            .or_else(|| src.keyring.kem_retiring.as_ref().map(|e| e.pk.clone())),
    );
    let x_prev_pk = Some(
        src.keyring
            .x_prev_pk
            .clone()
            .or_else(|| src.keyring.kem_retiring.as_ref().map(|e| e.x_pk.clone())),
    );
    let pq_fpr = keyring_fingerprint(src.keyring);
    let pq_anchor = Some(keyring_identity_anchor(src.keyring));

    let mut base_bundle = BundleV2 {
        v: BUNDLE_VERSION,
        pgp: src.pgp_public.to_string(),
        pgp_fpr,
        pgp_sig,
        gen: Some(gen),
        ed_pk: src.keyring.ed_pk.clone(),
        mldsa_pk: src.keyring.mldsa_pk.clone(),
        kem_pk: src.keyring.kem.pk.clone(),
        x_pk: src.keyring.kem.x_pk.clone(),
        kem_prev_pk,
        x_prev_pk,
        pq_fpr,
        pq_anchor,
        certs: Some(src.certs.clone()),
        revocations: Some(src.revocations.clone()),
        sigs: SigPair {
            ed: String::new(),
            pq: String::new(),
        },
        extra: BTreeMap::new(),
    };

    let mut base_val = serde_json::to_value(&base_bundle)
        .map_err(|e| CoreError::Crypto(format!("serialize bundle base: {e}")))?;
    if let Some(obj) = base_val.as_object_mut() {
        obj.remove("sigs");
    }
    let canonical = canonical_json_value(&base_val)?;
    let keys = keyring_sign_keys(src.keyring)?;
    base_bundle.sigs = dual_sign(&keys, canonical.as_bytes())?;
    Ok(base_bundle)
}

/// Verify a raw JSON [`BundleV2`] value's structure, fingerprint/anchor consistency, private-key
/// rejection, and self dual-signature (preserving any extra JSON fields in `base`).
pub fn verify_bundle_self_sig_value(val: &serde_json::Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    if obj.get("v").and_then(json_exact_u32) != Some(BUNDLE_VERSION) {
        return false;
    }
    let (Some(pgp), Some(ed_pk), Some(mldsa_pk), Some(kem_pk), Some(x_pk), Some(pq_fpr)) = (
        obj.get("pgp").and_then(|v| v.as_str()),
        obj.get("edPk").and_then(|v| v.as_str()),
        obj.get("mldsaPk").and_then(|v| v.as_str()),
        obj.get("kemPk").and_then(|v| v.as_str()),
        obj.get("xPk").and_then(|v| v.as_str()),
        obj.get("pqFpr").and_then(|v| v.as_str()),
    ) else {
        return false;
    };
    let Some(sigs_obj) = obj.get("sigs").and_then(|v| v.as_object()) else {
        return false;
    };
    let (Some(sig_ed), Some(sig_pq)) = (
        sigs_obj.get("ed").and_then(|v| v.as_str()),
        sigs_obj.get("pq").and_then(|v| v.as_str()),
    ) else {
        return false;
    };
    if contains_ascii_case_insensitive(pgp, "begin pgp private key block") {
        return false;
    }
    if let Some(gen_val) = obj.get("gen") {
        match json_exact_u32(gen_val) {
            Some(g) if g >= 1 => {}
            _ => return false,
        }
    }
    if let Some(certs_val) = obj.get("certs") {
        if !validate_optional_certs_value(certs_val) {
            return false;
        }
    }
    if let Some(revs_val) = obj.get("revocations") {
        if !validate_optional_revocations_value(revs_val) {
            return false;
        }
    }
    if !validate_dual_sig_pair_value(obj.get("sigs").unwrap()) {
        return false;
    }
    if pq_fingerprint(ed_pk, mldsa_pk, kem_pk, x_pk) != pq_fpr {
        return false;
    }
    if let Some(anchor_val) = obj.get("pqAnchor") {
        match anchor_val.as_str() {
            Some(anchor) if anchor == pq_identity_anchor(ed_pk, mldsa_pk) => {}
            _ => return false,
        }
    }

    let Ok(ed_pk_bytes) = decode_strict_b64(ed_pk, "bundle.edPk") else {
        return false;
    };
    let Ok(mldsa_pk_bytes) = decode_strict_b64(mldsa_pk, "bundle.mldsaPk") else {
        return false;
    };
    let Ok(kem_pk_bytes) = decode_strict_b64(kem_pk, "bundle.kemPk") else {
        return false;
    };
    let Ok(x_pk_bytes) = decode_strict_b64(x_pk, "bundle.xPk") else {
        return false;
    };
    if ed_pk_bytes.len() != ED25519_KEY_LEN
        || mldsa_pk_bytes.len() != MLDSA65_PK_LEN
        || kem_pk_bytes.len() != MLKEM768_PK_LEN
        || x_pk_bytes.len() != X25519_KEY_LEN
    {
        return false;
    }
    let mut base = val.clone();
    if let Some(m) = base.as_object_mut() {
        m.remove("sigs");
    }
    let Ok(canonical) = canonical_json_value(&base) else {
        return false;
    };
    let sigs = SigPair {
        ed: sig_ed.to_string(),
        pq: sig_pq.to_string(),
    };
    dual_verify(&ed_pk_bytes, &mldsa_pk_bytes, canonical.as_bytes(), &sigs)
}

/// Verify a [`BundleV2`]'s structure, fingerprint/anchor consistency, private-key rejection, and self dual-signature.
pub fn verify_bundle_self_sig(bundle: &BundleV2) -> bool {
    let Ok(val) = serde_json::to_value(bundle) else {
        return false;
    };
    verify_bundle_self_sig_value(&val)
}

// ---------- Key Material Inspection (exact parity with src/lib/km.ts) ----------

/// Result of structurally inspecting pasted/stored key material.
#[derive(Debug, Clone, PartialEq)]
pub enum KeyMaterialInspection {
    Empty,
    BundleV2(Box<BundleV2>),
    PgpV1 { pgp_armor: String },
    Invalid { reason: String },
}

/// Key-order-independent inspection of contact key material matching `inspectKeyMaterial` in
/// `src/lib/km.ts`. Uses ECMAScript whitespace trimming (including leading/trailing `U+FEFF` BOM)
/// solely for contact import text, separate from strict stored keyring and binary seal decoding.
pub fn inspect_key_material_structural(raw: Option<&str>) -> KeyMaterialInspection {
    let Some(raw) = raw else {
        return KeyMaterialInspection::Empty;
    };
    let t = trim_ecmascript_whitespace(raw);
    if t.is_empty() {
        return KeyMaterialInspection::Empty;
    }
    if contains_ascii_case_insensitive(t, "begin pgp private key block") {
        return KeyMaterialInspection::Invalid {
            reason: "检测到私钥块，禁止作为联系人公钥使用".into(),
        };
    }
    if t.starts_with('{') {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(t) else {
            return KeyMaterialInspection::Invalid {
                reason: "密钥束 JSON 解析失败".into(),
            };
        };
        let Some(obj) = val.as_object() else {
            return KeyMaterialInspection::Invalid {
                reason: "密钥束格式无效".into(),
            };
        };
        if obj.get("v").and_then(json_exact_u32) != Some(BUNDLE_VERSION) {
            return KeyMaterialInspection::Invalid {
                reason: format!(
                    "不支持的密钥束版本: {}",
                    obj.get("v")
                        .map(serde_json::Value::to_string)
                        .unwrap_or_else(|| "undefined".into())
                ),
            };
        }
        if !verify_bundle_self_sig_value(&val) {
            return KeyMaterialInspection::Invalid {
                reason: "密钥束自签名或完整性校验失败".into(),
            };
        }
        let Ok(bundle) = serde_json::from_value::<BundleV2>(val) else {
            return KeyMaterialInspection::Invalid {
                reason: "密钥束结构无效".into(),
            };
        };
        return KeyMaterialInspection::BundleV2(Box::new(bundle));
    }
    if contains_ascii_case_insensitive(t, "begin pgp public key block") {
        return KeyMaterialInspection::PgpV1 {
            pgp_armor: t.to_string(),
        };
    }
    KeyMaterialInspection::Invalid {
        reason: "无法识别的公钥格式".into(),
    }
}

/// Safely extract the OpenPGP public key armor from either a valid [`BundleV2`] JSON or a v1 PGP armor block.
pub fn extract_pgp_public_key(raw: Option<&str>) -> Option<String> {
    match inspect_key_material_structural(raw) {
        KeyMaterialInspection::BundleV2(b) => Some(b.pgp),
        KeyMaterialInspection::PgpV1 { pgp_armor } => Some(pgp_armor),
        KeyMaterialInspection::Empty | KeyMaterialInspection::Invalid { .. } => None,
    }
}

// ---------- Organization Certificate Chains & Revocations ----------

/// Hierarchical organization role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CertRole {
    Root,
    Admin,
    Member,
}

/// Organization certificate signed by `issuer` (`root | admin | member`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cert {
    #[serde(with = "exact_u32_serde")]
    pub v: u32,
    pub org: String,
    pub subject: String,
    pub subject_pq: String,
    pub role: CertRole,
    #[serde(with = "exact_i64_serde")]
    pub not_before: i64,
    #[serde(with = "exact_i64_serde")]
    pub not_after: i64,
    pub issuer: String,
    pub sigs: SigPair,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Key revocation statement signed by the subject (self-revocation) or an authorized superior.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Revocation {
    #[serde(with = "exact_u32_serde")]
    pub v: u32,
    pub subject: String,
    pub by: String,
    #[serde(with = "exact_i64_serde")]
    pub at: i64,
    pub reason: String,
    pub sigs: SigPair,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Signing context for issuing certificates and revocations.
pub struct SignContext<'a> {
    pub keys: &'a SignKeys,
    pub issuer_fpr: &'a str,
}

/// Options for [`issue_cert`].
pub struct IssueCertOptions<'a> {
    pub org: &'a str,
    pub subject: &'a str,
    pub subject_pq: &'a str,
    pub role: CertRole,
    pub days: Option<u32>,
}

/// Issue a dual-signed organization certificate valid from `now_ms` for `days` (default 365).
pub fn issue_cert(
    ctx: &SignContext<'_>,
    opts: &IssueCertOptions<'_>,
    now_ms: i64,
) -> Result<Cert, CoreError> {
    let days = i64::from(opts.days.unwrap_or(365));
    let span = days
        .checked_mul(MS_PER_DAY)
        .ok_or_else(|| CoreError::InvalidInput("cert validity days overflow".into()))?;
    let not_after = now_ms
        .checked_add(span)
        .ok_or_else(|| CoreError::InvalidInput("cert notAfter overflow".into()))?;
    let mut cert = Cert {
        v: 1,
        org: opts.org.to_string(),
        subject: opts.subject.to_string(),
        subject_pq: opts.subject_pq.to_string(),
        role: opts.role,
        not_before: now_ms,
        not_after,
        issuer: ctx.issuer_fpr.to_string(),
        sigs: SigPair {
            ed: String::new(),
            pq: String::new(),
        },
        extra: BTreeMap::new(),
    };
    let mut base_val = serde_json::to_value(&cert)
        .map_err(|e| CoreError::Crypto(format!("serialize cert base: {e}")))?;
    if let Some(m) = base_val.as_object_mut() {
        m.remove("sigs");
    }
    let canonical = canonical_json_value(&base_val)?;
    cert.sigs = dual_sign(ctx.keys, canonical.as_bytes())?;
    Ok(cert)
}

/// Verify a single certificate's validity window and dual signature against the issuer's public keys.
pub fn verify_cert(cert: &Cert, issuer_ed_pk: &[u8], issuer_pq_pk: &[u8], now_ms: i64) -> bool {
    if now_ms < cert.not_before || now_ms > cert.not_after {
        return false;
    }
    let Ok(mut val) = serde_json::to_value(cert) else {
        return false;
    };
    if let Some(m) = val.as_object_mut() {
        m.remove("sigs");
    }
    let Ok(canonical) = canonical_json_value(&val) else {
        return false;
    };
    dual_verify(issuer_ed_pk, issuer_pq_pk, canonical.as_bytes(), &cert.sigs)
}

/// Public key entry returned by the certificate/revocation lookup callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLookupKey {
    pub ed_pk: Vec<u8>,
    pub pq_pk: Vec<u8>,
    pub pq_anchor: Option<String>,
    pub pq_fpr: Option<String>,
}

/// Result of [`verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerifyResult {
    pub ok: bool,
    pub role: Option<CertRole>,
    pub org: Option<String>,
    pub root_fpr: Option<String>,
    pub reason: Option<String>,
}

impl ChainVerifyResult {
    fn fail(reason: impl Into<String>) -> Self {
        Self {
            ok: false,
            role: None,
            org: None,
            root_fpr: None,
            reason: Some(reason.into()),
        }
    }
}

/// Optional parameters for [`verify_chain`].
pub struct VerifyChainOptions<'a> {
    pub trusted_roots: Option<&'a HashSet<String>>,
}

/// Check hierarchical delegation authority (`root -> admin|member`, `admin -> member`).
pub fn can_issue_role(issuer_role: CertRole, child_role: CertRole) -> bool {
    match issuer_role {
        CertRole::Root => matches!(child_role, CertRole::Admin | CertRole::Member),
        CertRole::Admin => matches!(child_role, CertRole::Member),
        CertRole::Member => false,
    }
}

fn is_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Verify an organization certificate chain from `subject_fpr` up to a self-signed `root`.
pub fn verify_chain<F>(
    certs: &[Cert],
    subject_fpr: &str,
    mut lookup: F,
    now_ms: i64,
    opts: Option<&VerifyChainOptions<'_>>,
) -> ChainVerifyResult
where
    F: FnMut(&str) -> Option<ChainLookupKey>,
{
    let norm_subject = normalize_fpr(subject_fpr);
    let mut by_subject: HashMap<String, &Cert> = HashMap::new();
    for c in certs {
        by_subject.insert(normalize_fpr(&c.subject), c);
    }
    let Some(first) = by_subject.get(&norm_subject).copied() else {
        return ChainVerifyResult::fail("无证书");
    };
    if first.org.is_empty() {
        return ChainVerifyResult::fail("证书组织名无效");
    }

    let mut cert = first;
    let mut visited = HashSet::new();
    let mut depth = 0usize;
    let root_fpr: String;

    loop {
        let cur_sub = normalize_fpr(&cert.subject);
        let cur_iss = normalize_fpr(&cert.issuer);
        if visited.contains(&cur_sub) {
            return ChainVerifyResult::fail("证书链存在环路");
        }
        visited.insert(cur_sub.clone());
        if depth > 8 {
            return ChainVerifyResult::fail("证书链过深");
        }
        depth += 1;
        if now_ms < cert.not_before || now_ms > cert.not_after {
            return ChainVerifyResult::fail("证书不在有效期");
        }
        if cert.org != first.org {
            return ChainVerifyResult::fail("证书链组织不一致");
        }
        if !is_hex_64(&cert.subject_pq) {
            return ChainVerifyResult::fail("证书缺少有效 subjectPq 绑定");
        }

        if let Some(sub_key) = lookup(&cur_sub) {
            let explicit_anchor = sub_key.pq_anchor.as_deref().filter(|s| !s.is_empty());
            let explicit_fpr = sub_key.pq_fpr.as_deref().filter(|s| !s.is_empty());
            let expected_anchor = explicit_anchor.map(str::to_string).unwrap_or_else(|| {
                pq_identity_anchor(
                    &STANDARD.encode(&sub_key.ed_pk),
                    &STANDARD.encode(&sub_key.pq_pk),
                )
            });
            let norm_sub_pq = cert.subject_pq.to_ascii_lowercase();
            let matches_anchor = norm_sub_pq == expected_anchor.to_ascii_lowercase();
            let matches_fpr = explicit_fpr.is_some_and(|f| norm_sub_pq == f.to_ascii_lowercase());
            let has_explicit_binding = explicit_anchor.is_some() || explicit_fpr.is_some();
            if has_explicit_binding && !matches_anchor && !matches_fpr {
                return ChainVerifyResult::fail("证书 subjectPq 与主体 PQ 密钥不匹配");
            }
        }

        let Some(issuer_key) = lookup(&cur_iss) else {
            let short: String = cur_iss.chars().take(8).collect();
            return ChainVerifyResult::fail(format!("缺少 {short} 的公钥"));
        };
        if !verify_cert(cert, &issuer_key.ed_pk, &issuer_key.pq_pk, now_ms) {
            return ChainVerifyResult::fail("签名无效");
        }

        if cur_iss == cur_sub {
            if cert.role != CertRole::Root {
                return ChainVerifyResult::fail("非根角色不允许自签终止");
            }
            if opts
                .and_then(|o| o.trusted_roots)
                .is_some_and(|roots| !roots.contains(&cur_sub))
            {
                return ChainVerifyResult::fail("根证书不在受信任根列表中");
            }
            root_fpr = cur_sub;
            break;
        }

        if cert.role == CertRole::Root {
            return ChainVerifyResult::fail("根证书只能自签");
        }
        let Some(issuer_cert) = by_subject.get(&cur_iss).copied() else {
            let short: String = cur_iss.chars().take(8).collect();
            return ChainVerifyResult::fail(format!("缺少 {short} 的证书"));
        };
        if issuer_cert.org != first.org {
            return ChainVerifyResult::fail("签发者证书属于不同组织");
        }
        if !can_issue_role(issuer_cert.role, cert.role) {
            let iss_role = match issuer_cert.role {
                CertRole::Root => "root",
                CertRole::Admin => "admin",
                CertRole::Member => "member",
            };
            let sub_role = match cert.role {
                CertRole::Root => "root",
                CertRole::Admin => "admin",
                CertRole::Member => "member",
            };
            return ChainVerifyResult::fail(format!("角色 {iss_role} 无权签发 {sub_role}"));
        }
        cert = issuer_cert;
    }

    ChainVerifyResult {
        ok: true,
        role: Some(first.role),
        org: Some(first.org.clone()),
        root_fpr: Some(root_fpr),
        reason: None,
    }
}

/// Issue a dual-signed revocation statement for `subject`.
pub fn issue_revocation(
    ctx: &SignContext<'_>,
    subject: &str,
    reason: &str,
    now_ms: i64,
) -> Result<Revocation, CoreError> {
    let mut rev = Revocation {
        v: 1,
        subject: normalize_fpr(subject),
        by: normalize_fpr(ctx.issuer_fpr),
        at: now_ms,
        reason: reason.to_string(),
        sigs: SigPair {
            ed: String::new(),
            pq: String::new(),
        },
        extra: BTreeMap::new(),
    };
    let mut base_val = serde_json::to_value(&rev)
        .map_err(|e| CoreError::Crypto(format!("serialize revocation base: {e}")))?;
    if let Some(m) = base_val.as_object_mut() {
        m.remove("sigs");
    }
    let canonical = canonical_json_value(&base_val)?;
    rev.sigs = dual_sign(ctx.keys, canonical.as_bytes())?;
    Ok(rev)
}

/// Check whether `by_fpr` is authorized to revoke `subject_fpr` (self or superior in same org root).
pub fn is_authorized_revoker<F>(
    by_fpr: &str,
    subject_fpr: &str,
    certs: &[Cert],
    mut lookup: F,
    now_ms: i64,
    trusted_roots: Option<&HashSet<String>>,
) -> bool
where
    F: FnMut(&str) -> Option<ChainLookupKey>,
{
    let norm_by = normalize_fpr(by_fpr);
    let norm_sub = normalize_fpr(subject_fpr);
    if norm_by.is_empty() || norm_sub.is_empty() {
        return false;
    }
    if norm_by == norm_sub {
        return true;
    }
    if certs.is_empty() {
        return false;
    }
    let chain_opts = VerifyChainOptions { trusted_roots };
    let sub_chain = verify_chain(certs, &norm_sub, &mut lookup, now_ms, Some(&chain_opts));
    let (Some(sub_org), Some(sub_root), Some(sub_role)) =
        (sub_chain.org, sub_chain.root_fpr, sub_chain.role)
    else {
        return false;
    };
    if !sub_chain.ok {
        return false;
    }
    let by_chain = verify_chain(certs, &norm_by, &mut lookup, now_ms, Some(&chain_opts));
    let (Some(by_org), Some(by_root), Some(by_role)) =
        (by_chain.org, by_chain.root_fpr, by_chain.role)
    else {
        return false;
    };
    if !by_chain.ok || sub_org != by_org || sub_root != by_root {
        return false;
    }
    can_issue_role(by_role, sub_role)
}

/// Options for [`find_active_revocation`].
pub struct FindRevocationOptions<'a> {
    pub certs: Option<&'a [Cert]>,
    pub trusted_roots: Option<&'a HashSet<String>>,
    pub now_ms: i64,
}

fn verify_revocation_sig(rev: &Revocation, key: &ChainLookupKey) -> bool {
    let Ok(mut val) = serde_json::to_value(rev) else {
        return false;
    };
    if let Some(m) = val.as_object_mut() {
        m.remove("sigs");
    }
    let Ok(canonical) = canonical_json_value(&val) else {
        return false;
    };
    dual_verify(&key.ed_pk, &key.pq_pk, canonical.as_bytes(), &rev.sigs)
}

/// Find the first valid and authorized revocation for `subject_fpr` (fail-closed default:
/// self-revocation only when `opts` or `opts.certs` is absent).
pub fn find_active_revocation<F>(
    revocations: &[Revocation],
    subject_fpr: &str,
    mut lookup: F,
    opts: Option<&FindRevocationOptions<'_>>,
) -> Option<Revocation>
where
    F: FnMut(&str) -> Option<ChainLookupKey>,
{
    let norm_sub = normalize_fpr(subject_fpr);
    if norm_sub.is_empty() {
        return None;
    }
    for rev in revocations {
        if normalize_fpr(&rev.subject) != norm_sub {
            continue;
        }
        let norm_by = normalize_fpr(&rev.by);
        let authorized = match opts.and_then(|o| o.certs.map(|c| (c, o.now_ms, o.trusted_roots))) {
            Some((certs, now_ms, trusted_roots)) => {
                is_authorized_revoker(&norm_by, &norm_sub, certs, &mut lookup, now_ms, trusted_roots)
            }
            None => norm_by == norm_sub,
        };
        if !authorized {
            continue;
        }
        let Some(key) = lookup(&norm_by) else {
            continue;
        };
        if verify_revocation_sig(rev, &key) {
            return Some(rev.clone());
        }
    }
    None
}

/// Variant of [`find_active_revocation`] accepting a custom authorization predicate.
pub fn find_active_revocation_with_authorizer<F, A>(
    revocations: &[Revocation],
    subject_fpr: &str,
    mut lookup: F,
    mut is_authorized: A,
) -> Option<Revocation>
where
    F: FnMut(&str) -> Option<ChainLookupKey>,
    A: FnMut(&str, &str) -> bool,
{
    let norm_sub = normalize_fpr(subject_fpr);
    if norm_sub.is_empty() {
        return None;
    }
    for rev in revocations {
        if normalize_fpr(&rev.subject) != norm_sub {
            continue;
        }
        let norm_by = normalize_fpr(&rev.by);
        if !is_authorized(&norm_by, &norm_sub) {
            continue;
        }
        let Some(key) = lookup(&norm_by) else {
            continue;
        };
        if verify_revocation_sig(rev, &key) {
            return Some(rev.clone());
        }
    }
    None
}

// ---------- Safety Number v2 ----------

/// Compute the 60-digit Safety Number v2 (12 space-separated 5-digit groups), matching
/// `safetyNumberV2` in `src/lib/bundle.ts` byte-for-byte.
pub fn safety_number_v2(
    a_pgp_fpr: &str,
    a_pq_fpr: &str,
    b_pgp_fpr: &str,
    b_pq_fpr: &str,
) -> String {
    let norm_pair = |pgp: &str, pq: &str| -> String {
        let p: String = pgp
            .to_lowercase()
            .chars()
            .filter(|c| !is_ecmascript_whitespace(*c))
            .collect();
        let q = pq.to_lowercase();
        format!("{p}:{q}")
    };
    let mut parts = [norm_pair(a_pgp_fpr, a_pq_fpr), norm_pair(b_pgp_fpr, b_pq_fpr)];
    parts.sort_by(|x, y| cmp_utf16(x, y));
    let input = format!("{}|{}", parts[0], parts[1]);
    let h1 = sha256(input.as_bytes());
    let mut h2_in = Vec::with_capacity(32 + b"pigeon-safety-v2".len());
    h2_in.extend_from_slice(&h1);
    h2_in.extend_from_slice(b"pigeon-safety-v2");
    let h2 = sha256(&h2_in);
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(&h1);
    buf[32..].copy_from_slice(&h2);
    let mut groups = Vec::with_capacity(12);
    for g in 0..12 {
        let mut v = 0u64;
        for i in 0..5 {
            v = (v << 8) | u64::from(buf[g * 5 + i]);
        }
        groups.push(format!("{:05}", v % 100_000));
    }
    groups.join(" ")
}

// ---------- Keyring Validation & PBKDF2 + XChaCha20-Poly1305 Protection ----------

fn validate_kem_epoch_value(val: &serde_json::Value, label: &str) -> Result<KemEpoch, CoreError> {
    let Some(obj) = val.as_object() else {
        return Err(CoreError::KeyringCorrupted(format!(
            "PQ 密钥环封装钥结构无效：{label}"
        )));
    };
    let pk_str = obj
        .get("pk")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::KeyringCorrupted(format!("PQ 密钥环缺少字段：{label}.pk")))?;
    let sk_str = obj
        .get("sk")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::KeyringCorrupted(format!("PQ 密钥环缺少字段：{label}.sk")))?;
    let x_pk_str = obj
        .get("xPk")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::KeyringCorrupted(format!("PQ 密钥环缺少字段：{label}.xPk")))?;
    let x_sk_str = obj
        .get("xSk")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::KeyringCorrupted(format!("PQ 密钥环缺少字段：{label}.xSk")))?;

    let ml_pk = decode_fixed_secret_b64(pk_str, MLKEM768_PK_LEN, &format!("{label}.pk"))?;
    let ml_sk = decode_fixed_secret_b64(sk_str, MLKEM768_SK_LEN, &format!("{label}.sk"))?;
    let x_pk = decode_fixed_secret_b64(x_pk_str, X25519_KEY_LEN, &format!("{label}.xPk"))?;
    let x_sk = decode_fixed_secret_b64(x_sk_str, X25519_KEY_LEN, &format!("{label}.xSk"))?;

    let derived_x_pk = x25519_keygen_from_seed(x_sk.as_slice())
        .map_err(|_| CoreError::KeyringCorrupted(format!("PQ 密钥环封装钥校验失败：{label}")))?
        .public_key;
    if !bool::from(derived_x_pk.ct_eq(x_pk.as_slice())) {
        return Err(CoreError::KeyringCorrupted(format!(
            "PQ 密钥环 X25519 公私钥不成对：{label}"
        )));
    }

    let encap = kem_encapsulate(ml_pk.as_slice())
        .map_err(|_| CoreError::KeyringCorrupted(format!("PQ 密钥环封装钥校验失败：{label}")))?;
    let decapped = kem_decapsulate(&encap.ciphertext, ml_sk.as_slice())
        .map_err(|_| CoreError::KeyringCorrupted(format!("PQ 密钥环封装钥校验失败：{label}")))?;
    if !bool::from(encap.shared_secret.as_slice().ct_eq(decapped.as_slice())) {
        return Err(CoreError::KeyringCorrupted(format!(
            "PQ 密钥环 ML-KEM-768 公私钥不成对：{label}"
        )));
    }

    let created_at = match obj.get("createdAt") {
        None => 0,
        Some(v) => json_exact_i64(v).ok_or_else(|| {
            CoreError::KeyringCorrupted(format!("PQ 密钥环时间戳无效：{label}.createdAt"))
        })?,
    };
    let until = match obj.get("until") {
        None => None,
        Some(v) if v.is_null() => None,
        Some(v) => Some(json_exact_i64(v).ok_or_else(|| {
            CoreError::KeyringCorrupted(format!("PQ 密钥环宽限期无效：{label}.until"))
        })?),
    };

    Ok(KemEpoch {
        pk: pk_str.to_string(),
        sk: sk_str.to_string(),
        x_pk: x_pk_str.to_string(),
        x_sk: x_sk_str.to_string(),
        created_at,
        until,
    })
}

/// Strictly validate a raw JSON [`PqKeyring`] value, including strict canonical Base64,
/// exact lengths, `gen >= 1`, `kemRetiringList.len() <= 32`, and mathematical keypair self-tests
/// on Ed25519, ML-DSA-65, X25519, and ML-KEM-768.
pub fn validate_pq_keyring_structure_value(
    val: &serde_json::Value,
) -> Result<PqKeyring, CoreError> {
    let Some(obj) = val.as_object() else {
        return Err(CoreError::KeyringCorrupted("PQ 密钥环结构无效".into()));
    };
    if obj.contains_key("enc") {
        return Err(CoreError::KeyringCorrupted("PQ 密钥环结构无效".into()));
    }
    let ed_sk_str = obj
        .get("edSk")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::KeyringCorrupted("PQ 密钥环缺少字段：edSk".into()))?;
    let ed_pk_str = obj
        .get("edPk")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::KeyringCorrupted("PQ 密钥环缺少字段：edPk".into()))?;
    let ed_sk = decode_fixed_secret_b64(ed_sk_str, ED25519_KEY_LEN, "edSk")?;
    let ed_pk = decode_fixed_secret_b64(ed_pk_str, ED25519_KEY_LEN, "edPk")?;
    let derived_ed_pk = ed25519_keygen_from_seed(ed_sk.as_slice())
        .map_err(|_| CoreError::KeyringCorrupted("PQ 密钥环 Ed25519 校验失败".into()))?
        .public_key;
    if !bool::from(derived_ed_pk.ct_eq(ed_pk.as_slice())) {
        return Err(CoreError::KeyringCorrupted(
            "PQ 密钥环 Ed25519 公私钥不成对".into(),
        ));
    }

    let mldsa_pk_str = obj
        .get("mldsaPk")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::KeyringCorrupted("PQ 密钥环缺少字段：mldsaPk".into()))?;
    let mldsa_sk_str = obj
        .get("mldsaSk")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::KeyringCorrupted("PQ 密钥环缺少字段：mldsaSk".into()))?;
    let mldsa_pk = decode_fixed_secret_b64(mldsa_pk_str, MLDSA65_PK_LEN, "mldsaPk")?;
    let mldsa_sk = decode_fixed_secret_b64(mldsa_sk_str, MLDSA65_SK_LEN, "mldsaSk")?;
    let probe_sig = dsa_sign(mldsa_sk.as_slice(), KEYRING_PAIR_CHECK_MSG)
        .map_err(|_| CoreError::KeyringCorrupted("PQ 密钥环 ML-DSA-65 校验失败".into()))?;
    if !dsa_verify(mldsa_pk.as_slice(), KEYRING_PAIR_CHECK_MSG, &probe_sig) {
        return Err(CoreError::KeyringCorrupted(
            "PQ 密钥环 ML-DSA-65 公私钥不成对".into(),
        ));
    }

    let kem_val = obj
        .get("kem")
        .ok_or_else(|| CoreError::KeyringCorrupted("PQ 密钥环封装钥结构无效：kem".into()))?;
    let kem = validate_kem_epoch_value(kem_val, "kem")?;

    let gen = match obj.get("gen") {
        None => None,
        Some(v) => match json_exact_u32(v) {
            Some(g) if g >= 1 => Some(g),
            _ => return Err(CoreError::KeyringCorrupted("PQ 密钥环代次无效".into())),
        },
    };

    let kem_retiring_list = match obj.get("kemRetiringList") {
        None => None,
        Some(v) => {
            let Some(arr) = v.as_array() else {
                return Err(CoreError::KeyringCorrupted("PQ 密钥环历史列表损坏".into()));
            };
            if arr.len() > MAX_KEYRING_RETIRING_LIST {
                return Err(CoreError::KeyringCorrupted("PQ 密钥环历史列表损坏".into()));
            }
            let mut list = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                list.push(validate_kem_epoch_value(
                    item,
                    &format!("kemRetiringList[{idx}]"),
                )?);
            }
            Some(list)
        }
    };

    let kem_retiring = match obj.get("kemRetiring") {
        None => None,
        Some(v) if v.is_null() => None,
        Some(v) => Some(validate_kem_epoch_value(v, "kemRetiring")?),
    };

    let kem_prev_pk = match obj.get("kemPrevPk") {
        None => None,
        Some(v) if v.is_null() => None,
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                CoreError::KeyringCorrupted("PQ 密钥环前代封装公钥字段无效：kemPrevPk".into())
            })?;
            let _ = decode_fixed_secret_b64(s, MLKEM768_PK_LEN, "kemPrevPk")?;
            Some(s.to_string())
        }
    };
    let x_prev_pk = match obj.get("xPrevPk") {
        None => None,
        Some(v) if v.is_null() => None,
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                CoreError::KeyringCorrupted("PQ 密钥环前代封装公钥字段无效：xPrevPk".into())
            })?;
            let _ = decode_fixed_secret_b64(s, X25519_KEY_LEN, "xPrevPk")?;
            Some(s.to_string())
        }
    };
    if kem_prev_pk.is_some() != x_prev_pk.is_some() {
        return Err(CoreError::KeyringCorrupted(
            "PQ 密钥环前代公开封装公钥不成对".into(),
        ));
    }

    let created_at = match obj.get("createdAt") {
        None => 0,
        Some(v) => json_exact_i64(v)
            .ok_or_else(|| CoreError::KeyringCorrupted("PQ 密钥环创建时间无效".into()))?,
    };

    Ok(PqKeyring {
        ed_pk: ed_pk_str.to_string(),
        ed_sk: ed_sk_str.to_string(),
        mldsa_pk: mldsa_pk_str.to_string(),
        mldsa_sk: mldsa_sk_str.to_string(),
        kem,
        kem_retiring,
        kem_retiring_list,
        kem_prev_pk,
        x_prev_pk,
        gen,
        created_at,
    })
}

/// Strictly validate a [`PqKeyring`] struct (lengths, Base64, mathematical keypair self-tests).
pub fn validate_pq_keyring_structure(keyring: &PqKeyring) -> Result<(), CoreError> {
    let val = serde_json::to_value(keyring)
        .map_err(|_| CoreError::KeyringCorrupted("PQ 密钥环结构无效".into()))?;
    validate_pq_keyring_structure_value(&val)?;
    Ok(())
}

#[derive(Serialize)]
struct EncryptedKeyringEnvelope {
    enc: &'static str,
    iters: u32,
    salt: String,
    nonce: String,
    ct: String,
}

#[derive(Serialize)]
struct EncryptedKeyringEnvelopeV2 {
    v: u32,
    kdf: &'static str,
    enc: &'static str,
    #[serde(rename = "mKiB")]
    m_kib: u32,
    t: u32,
    p: u32,
    salt: String,
    nonce: String,
    ct: String,
}

fn encrypt_validated_keyring_json(
    keyring_json: &str,
    passphrase: &str,
    iters: u32,
) -> Result<String, CoreError> {
    if keyring_json.len() > MAX_KEYRING_PLAINTEXT_BYTES {
        return Err(CoreError::KeyringCorrupted("PQ 密钥数据异常过大".into()));
    }
    if passphrase.is_empty() {
        return Ok(keyring_json.to_string());
    }
    if !(MIN_KEYRING_PBKDF2_ITERS..=MAX_KEYRING_PBKDF2_ITERS).contains(&iters) {
        return Err(CoreError::InvalidInput("PQ 密钥迭代参数超出安全边界".into()));
    }
    let salt = random_array::<KEYRING_SALT_LEN>()?;
    let pass_buf = Zeroizing::new(passphrase.as_bytes().to_vec());
    let key_material = derive_pbkdf2_sha256(&pass_buf, salt.as_ref(), iters)?;
    let nonce = random_array::<AEAD_NONCE_LEN>()?;
    let ct = aead_encrypt(
        key_material.as_slice(),
        nonce.as_ref(),
        keyring_json.as_bytes(),
        None,
    )?;
    let env = EncryptedKeyringEnvelope {
        enc: KEYRING_ENC_ALG,
        iters,
        salt: STANDARD.encode(salt.as_ref()),
        nonce: STANDARD.encode(nonce.as_ref()),
        ct: STANDARD.encode(&ct),
    };
    let out = serde_json::to_string(&env)
        .map_err(|e| CoreError::Crypto(format!("serialize protected keyring: {e}")))?;
    if out.len() > MAX_KEYRING_STORED_BYTES {
        return Err(CoreError::KeyringCorrupted("PQ 密钥封装数据异常过大".into()));
    }
    Ok(out)
}

fn encrypt_validated_keyring_json_argon2id(
    keyring_json: &str,
    passphrase: &str,
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<String, CoreError> {
    if keyring_json.len() > MAX_KEYRING_PLAINTEXT_BYTES {
        return Err(CoreError::KeyringCorrupted("PQ 密钥数据异常过大".into()));
    }
    if passphrase.is_empty() {
        return Ok(keyring_json.to_string());
    }
    validate_argon2_params(m_kib, t, p)?;
    let salt = random_array::<KEYRING_SALT_LEN>()?;
    let pass_buf = Zeroizing::new(passphrase.as_bytes().to_vec());
    let key_material = derive_argon2id(&pass_buf, salt.as_ref(), m_kib, t, p)?;
    let nonce = random_array::<AEAD_NONCE_LEN>()?;
    let ct = aead_encrypt(
        key_material.as_slice(),
        nonce.as_ref(),
        keyring_json.as_bytes(),
        None,
    )?;
    let env = EncryptedKeyringEnvelopeV2 {
        v: 2,
        kdf: VERIFIER_ALG_ARGON2ID,
        enc: KEYRING_ENC_ALG_V2,
        m_kib,
        t,
        p,
        salt: STANDARD.encode(salt.as_ref()),
        nonce: STANDARD.encode(nonce.as_ref()),
        ct: STANDARD.encode(&ct),
    };
    let out = serde_json::to_string(&env)
        .map_err(|e| CoreError::Crypto(format!("serialize protected keyring: {e}")))?;
    if out.len() > MAX_KEYRING_STORED_BYTES {
        return Err(CoreError::KeyringCorrupted("PQ 密钥封装数据异常过大".into()));
    }
    Ok(out)
}

/// Protect a [`PqKeyring`] using Argon2id (`v: 2`, `32 MiB, t=3, p=1`) + XChaCha20-Poly1305 (no AAD).
/// When `passphrase` is empty, returns the validated plaintext JSON string.
pub fn protect_keyring(keyring: &PqKeyring, passphrase: &str) -> Result<String, CoreError> {
    protect_keyring_argon2id(
        keyring,
        passphrase,
        DEFAULT_ARGON2_M_KIB,
        DEFAULT_ARGON2_T,
        DEFAULT_ARGON2_P,
    )
}

/// Protect a [`PqKeyring`] using Argon2id (`v: 2`) with explicit validated cost parameters.
pub fn protect_keyring_argon2id(
    keyring: &PqKeyring,
    passphrase: &str,
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<String, CoreError> {
    validate_pq_keyring_structure(keyring)?;
    let json = Zeroizing::new(
        serde_json::to_string(keyring)
            .map_err(|e| CoreError::Crypto(format!("serialize keyring: {e}")))?,
    );
    encrypt_validated_keyring_json_argon2id(&json, passphrase, m_kib, t, p)
}

/// Protect a [`PqKeyring`] with an explicit legacy v1 PBKDF2 iteration count in `[10_000, 1_000_000]`.
pub fn protect_keyring_with_iters(
    keyring: &PqKeyring,
    passphrase: &str,
    iters: u32,
) -> Result<String, CoreError> {
    validate_pq_keyring_structure(keyring)?;
    let json = Zeroizing::new(
        serde_json::to_string(keyring)
            .map_err(|e| CoreError::Crypto(format!("serialize keyring: {e}")))?,
    );
    encrypt_validated_keyring_json(&json, passphrase, iters)
}

/// Validate a raw JSON keyring string and encrypt it with an explicit legacy v1 PBKDF2 iteration count in
/// `[10_000, 1_000_000]`.
pub fn protect_keyring_json_with_iters(
    keyring_json: &str,
    passphrase: &str,
    iters: u32,
) -> Result<String, CoreError> {
    if keyring_json.len() > MAX_KEYRING_PLAINTEXT_BYTES {
        return Err(CoreError::KeyringCorrupted("PQ 密钥数据异常过大".into()));
    }
    let val: serde_json::Value = serde_json::from_str(keyring_json)
        .map_err(|_| CoreError::KeyringCorrupted("PQ 密钥环结构无效".into()))?;
    validate_pq_keyring_structure_value(&val)?;
    encrypt_validated_keyring_json(keyring_json, passphrase, iters)
}

/// Validate a raw JSON keyring string and encrypt it with Argon2id (`v: 2`, `32 MiB, t=3, p=1`) +
/// XChaCha20-Poly1305.
pub fn protect_keyring_json(keyring_json: &str, passphrase: &str) -> Result<String, CoreError> {
    if keyring_json.len() > MAX_KEYRING_PLAINTEXT_BYTES {
        return Err(CoreError::KeyringCorrupted("PQ 密钥数据异常过大".into()));
    }
    let val: serde_json::Value = serde_json::from_str(keyring_json)
        .map_err(|_| CoreError::KeyringCorrupted("PQ 密钥环结构无效".into()))?;
    validate_pq_keyring_structure_value(&val)?;
    encrypt_validated_keyring_json_argon2id(
        keyring_json,
        passphrase,
        DEFAULT_ARGON2_M_KIB,
        DEFAULT_ARGON2_T,
        DEFAULT_ARGON2_P,
    )
}

/// Structured outcome for [`unprotect_keyring_detailed`] and Tauri IPC `core_unprotect_keyring`
/// so corrupted storage is NEVER conflated with a wrong passphrase (`P0-01`).
///
/// Implements redacted `Debug` so decrypted secret keys are never printed in diagnostics.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum UnprotectKeyringOutcome {
    Ok { keyring: serde_json::Value },
    PassphraseMismatch { reason: String },
    Corrupted { reason: String },
}

impl fmt::Debug for UnprotectKeyringOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok { .. } => f
                .debug_struct("UnprotectKeyringOutcome::Ok")
                .field("keyring", &"[REDACTED]")
                .finish(),
            Self::PassphraseMismatch { reason } => f
                .debug_struct("UnprotectKeyringOutcome::PassphraseMismatch")
                .field("reason", reason)
                .finish(),
            Self::Corrupted { reason } => f
                .debug_struct("UnprotectKeyringOutcome::Corrupted")
                .field("reason", reason)
                .finish(),
        }
    }
}

fn unprotect_keyring_internal(
    stored: &str,
    passphrase: &str,
) -> Result<(PqKeyring, serde_json::Value), CoreError> {
    if stored.len() > MAX_KEYRING_STORED_BYTES {
        return Err(CoreError::KeyringCorrupted("PQ 密钥数据异常过大".into()));
    }
    let parsed: serde_json::Value = serde_json::from_str(stored)
        .map_err(|_| CoreError::KeyringCorrupted("PQ 密钥数据损坏".into()))?;
    let Some(obj) = parsed.as_object() else {
        return Err(CoreError::KeyringCorrupted("PQ 密钥数据损坏".into()));
    };

    let Some(enc_val) = obj.get("enc") else {
        if stored.len() > MAX_KEYRING_PLAINTEXT_BYTES {
            return Err(CoreError::KeyringCorrupted("PQ 密钥数据异常过大".into()));
        }
        let kr = validate_pq_keyring_structure_value(&parsed)?;
        return Ok((kr, parsed));
    };

    enum KeyringKdfParams {
        Pbkdf2 { iters: u32 },
        Argon2id { m_kib: u32, t: u32, p: u32 },
    }

    let kdf_params = match enc_val.as_str() {
        Some(KEYRING_ENC_ALG) => {
            if let Some(v_val) = obj.get("v") {
                if json_exact_u32(v_val) != Some(1) {
                    return Err(CoreError::KeyringCorrupted("不支持的 PQ 密钥封装版本".into()));
                }
            }
            if let Some(kdf_val) = obj.get("kdf") {
                if kdf_val.as_str() != Some(VERIFIER_ALG) {
                    return Err(CoreError::KeyringCorrupted("不支持的 PQ 密钥派生算法".into()));
                }
            }
            let iters = match obj.get("iters") {
                None => KEYRING_PBKDF2_ITERS,
                Some(v) => json_exact_u32(v).ok_or_else(|| {
                    CoreError::KeyringCorrupted("PQ 密钥迭代参数超出安全边界".into())
                })?,
            };
            if !(MIN_KEYRING_PBKDF2_ITERS..=MAX_KEYRING_PBKDF2_ITERS).contains(&iters) {
                return Err(CoreError::KeyringCorrupted(
                    "PQ 密钥迭代参数超出安全边界".into(),
                ));
            }
            KeyringKdfParams::Pbkdf2 { iters }
        }
        Some(KEYRING_ENC_ALG_V2) => {
            if obj.get("v").and_then(json_exact_u32) != Some(2) {
                return Err(CoreError::KeyringCorrupted("不支持的 PQ 密钥封装版本".into()));
            }
            if obj.get("kdf").and_then(|v| v.as_str()) != Some(VERIFIER_ALG_ARGON2ID) {
                return Err(CoreError::KeyringCorrupted("不支持的 PQ 密钥派生算法".into()));
            }
            let m_kib = obj
                .get("mKiB")
                .and_then(json_exact_u32)
                .filter(|n| (MIN_ARGON2_M_KIB..=MAX_ARGON2_M_KIB).contains(n))
                .ok_or_else(|| {
                    CoreError::KeyringCorrupted("PQ 密钥 Argon2id 内存参数超出安全边界".into())
                })?;
            let t = obj
                .get("t")
                .and_then(json_exact_u32)
                .filter(|n| (MIN_ARGON2_T..=MAX_ARGON2_T).contains(n))
                .ok_or_else(|| {
                    CoreError::KeyringCorrupted("PQ 密钥 Argon2id 时间参数超出安全边界".into())
                })?;
            let p = obj
                .get("p")
                .and_then(json_exact_u32)
                .filter(|n| (MIN_ARGON2_P..=MAX_ARGON2_P).contains(n))
                .ok_or_else(|| {
                    CoreError::KeyringCorrupted("PQ 密钥 Argon2id 并行度超出安全边界".into())
                })?;
            KeyringKdfParams::Argon2id { m_kib, t, p }
        }
        _ => {
            return Err(CoreError::KeyringCorrupted(
                "不支持的 PQ 密钥封装算法".into(),
            ));
        }
    };

    let (Some(salt_b64), Some(nonce_b64), Some(ct_b64)) = (
        obj.get("salt").and_then(|v| v.as_str()),
        obj.get("nonce").and_then(|v| v.as_str()),
        obj.get("ct").and_then(|v| v.as_str()),
    ) else {
        return Err(CoreError::KeyringCorrupted("PQ 密钥封装字段不完整".into()));
    };

    let Ok(salt) = STANDARD.decode(salt_b64).map(Zeroizing::new) else {
        return Err(CoreError::KeyringCorrupted(
            "PQ 密钥 Base64 数据损坏".into(),
        ));
    };
    let Ok(nonce) = STANDARD.decode(nonce_b64).map(Zeroizing::new) else {
        return Err(CoreError::KeyringCorrupted(
            "PQ 密钥 Base64 数据损坏".into(),
        ));
    };
    let Ok(ct) = STANDARD.decode(ct_b64).map(Zeroizing::new) else {
        return Err(CoreError::KeyringCorrupted(
            "PQ 密钥 Base64 数据损坏".into(),
        ));
    };

    if !(MIN_KEYRING_SALT_LEN..=MAX_KEYRING_SALT_LEN).contains(&salt.len())
        || nonce.len() != AEAD_NONCE_LEN
        || ct.len() < AEAD_TAG_LEN
    {
        return Err(CoreError::KeyringCorrupted(
            "PQ 密钥盐值或 nonce 长度非法".into(),
        ));
    }
    if ct.len() - AEAD_TAG_LEN > MAX_KEYRING_PLAINTEXT_BYTES {
        return Err(CoreError::KeyringCorrupted("PQ 密钥数据异常过大".into()));
    }

    if passphrase.is_empty() {
        return Err(CoreError::KeyringPassphraseMismatch(
            "PQ 私钥受口令保护，请输入口令".into(),
        ));
    }

    let pass_buf = Zeroizing::new(passphrase.as_bytes().to_vec());
    let key_material = match kdf_params {
        KeyringKdfParams::Pbkdf2 { iters } => {
            derive_pbkdf2_sha256(&pass_buf, salt.as_slice(), iters)?
        }
        KeyringKdfParams::Argon2id { m_kib, t, p } => {
            derive_argon2id(&pass_buf, salt.as_slice(), m_kib, t, p)?
        }
    };
    let mut plain = Zeroizing::new(
        aead_decrypt(key_material.as_slice(), nonce.as_slice(), ct.as_slice(), None)
            .map_err(|_| CoreError::KeyringPassphraseMismatch("口令错误，无法解锁 PQ 私钥".into()))?,
    );
    if plain.len() > MAX_KEYRING_PLAINTEXT_BYTES {
        return Err(CoreError::KeyringCorrupted("PQ 密钥数据异常过大".into()));
    }

    let plain_str = match String::from_utf8(std::mem::take(&mut *plain)) {
        Ok(s) => Zeroizing::new(s),
        Err(err) => {
            let mut bad = err.into_bytes();
            bad.zeroize();
            return Err(CoreError::KeyringCorrupted("PQ 密钥明文 UTF-8 损坏".into()));
        }
    };
    let decoded: serde_json::Value = serde_json::from_str(&plain_str)
        .map_err(|_| CoreError::KeyringCorrupted("PQ 密钥明文 JSON 损坏".into()))?;
    let kr = validate_pq_keyring_structure_value(&decoded)?;
    Ok((kr, decoded))
}

/// Check whether a stored keyring JSON string is encrypted with v1 PBKDF2 or v2 Argon2id.
pub fn is_keyring_encrypted(stored: &str) -> bool {
    if stored.len() > MAX_KEYRING_STORED_BYTES {
        return false;
    }
    serde_json::from_str::<serde_json::Value>(stored)
        .ok()
        .and_then(|v| {
            v.as_object()
                .and_then(|o| o.get("enc"))
                .and_then(|e| e.as_str())
                .map(|s| s == KEYRING_ENC_ALG || s == KEYRING_ENC_ALG_V2)
        })
        .unwrap_or(false)
}

/// Unprotect a stored keyring JSON string, returning typed [`CoreError::KeyringCorrupted`] vs
/// [`CoreError::KeyringPassphraseMismatch`].
pub fn unprotect_keyring(stored: &str, passphrase: &str) -> Result<PqKeyring, CoreError> {
    let (kr, _) = unprotect_keyring_internal(stored, passphrase)?;
    Ok(kr)
}

/// Unprotect a stored keyring JSON string into a structured [`UnprotectKeyringOutcome`]
/// suitable for fail-closed Tauri IPC serialization.
///
/// Cryptographic derivation / unexpected internal errors return `Err(CoreError)` so callers never
/// conflate runtime failures with wrong passphrase or storage corruption.
pub fn unprotect_keyring_detailed(
    stored: &str,
    passphrase: &str,
) -> Result<UnprotectKeyringOutcome, CoreError> {
    match unprotect_keyring_internal(stored, passphrase) {
        Ok((_, val)) => Ok(UnprotectKeyringOutcome::Ok { keyring: val }),
        Err(CoreError::KeyringPassphraseMismatch(reason)) => {
            Ok(UnprotectKeyringOutcome::PassphraseMismatch { reason })
        }
        Err(CoreError::KeyringCorrupted(reason)) => Ok(UnprotectKeyringOutcome::Corrupted { reason }),
        Err(other) => Err(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyring_rotation_bundle_and_safety_number() {
        let now = 1_734_400_000_000i64;
        let kr1 = create_keyring(now).unwrap();
        validate_pq_keyring_structure(&kr1).unwrap();
        let dbg_kr = format!("{kr1:?}");
        assert!(!dbg_kr.contains(&kr1.ed_sk));
        assert!(!dbg_kr.contains(&kr1.mldsa_sk));
        assert!(!dbg_kr.contains(&kr1.kem.sk));
        assert!(dbg_kr.contains("[REDACTED]"));

        let b1 = build_bundle(&BundleSource {
            pgp_public: "-----BEGIN PGP PUBLIC KEY BLOCK-----\ntest\n-----END PGP PUBLIC KEY BLOCK-----",
            pgp_fpr: Some("AA BB CC"),
            pgp_sig: Some("c2ln"),
            gen: None,
            keyring: &kr1,
            certs: Vec::new(),
            revocations: Vec::new(),
        })
        .unwrap();
        assert!(verify_bundle_self_sig(&b1));
        assert_eq!(b1.pgp_fpr.as_deref(), Some("aabbcc"));
        assert_eq!(b1.kem_prev_pk, Some(None));

        // Private key block rejected
        let priv_bundle = build_bundle(&BundleSource {
            pgp_public: "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsecret\n-----END PGP PRIVATE KEY BLOCK-----",
            pgp_fpr: None,
            pgp_sig: None,
            gen: None,
            keyring: &kr1,
            certs: Vec::new(),
            revocations: Vec::new(),
        })
        .unwrap();
        assert!(!verify_bundle_self_sig(&priv_bundle));

        // Key rotation preserves anchor and retires old epochs
        let kr2 = rotate_keyring(&kr1, 14, now + 1000).unwrap();
        assert_eq!(kr2.gen, Some(2));
        assert_eq!(keyring_identity_anchor(&kr2), keyring_identity_anchor(&kr1));
        assert_ne!(keyring_fingerprint(&kr2), keyring_fingerprint(&kr1));
        assert_eq!(active_retiring_epochs(&kr2, now + 2000).len(), 1);
        assert!(active_retiring_epochs(&kr2, now + 15 * MS_PER_DAY).is_empty());

        // True WFS expiry pruning scrubs expired retiring secret keys without bumping gen,
        // while preserving public (kem_prev_pk, x_prev_pk) so same-gen BundleV2 materialHash
        // stays identical on all relays until the next gen+1 rotation (C-1).
        assert_eq!(earliest_retiring_expiry_ms(&kr1), 0);
        assert_eq!(earliest_retiring_expiry_ms(&kr2), now + 1000 + 14 * MS_PER_DAY);
        assert!(prune_expired_retiring_epochs(&kr2, now + 2000).is_none());
        let b2_before_prune = build_bundle(&BundleSource {
            pgp_public: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----",
            pgp_fpr: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            pgp_sig: None,
            gen: None,
            keyring: &kr2,
            certs: Vec::new(),
            revocations: Vec::new(),
        })
        .unwrap();
        let pruned = prune_expired_retiring_epochs(&kr2, now + 15 * MS_PER_DAY)
            .expect("expired retiring epoch must be pruned");
        assert_eq!(pruned.gen, Some(2));
        assert!(pruned.kem_retiring.is_none());
        assert!(pruned.kem_retiring_list.as_deref().unwrap_or(&[]).is_empty());
        assert_eq!(pruned.kem_prev_pk.as_deref(), Some(kr1.kem.pk.as_str()));
        assert_eq!(pruned.x_prev_pk.as_deref(), Some(kr1.kem.x_pk.as_str()));
        validate_pq_keyring_structure(&pruned).expect("pruned keyring stays structurally valid");
        let b2_after_prune = build_bundle(&BundleSource {
            pgp_public: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----",
            pgp_fpr: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            pgp_sig: None,
            gen: None,
            keyring: &pruned,
            certs: Vec::new(),
            revocations: Vec::new(),
        })
        .unwrap();
        assert_eq!(b2_after_prune.gen, Some(2));
        assert_eq!(b2_after_prune.kem_prev_pk, b2_before_prune.kem_prev_pk);
        assert_eq!(b2_after_prune.x_prev_pk, b2_before_prune.x_prev_pk);
        assert_eq!(earliest_retiring_expiry_ms(&pruned), 0);
        assert!(prune_expired_retiring_epochs(&pruned, now + 16 * MS_PER_DAY).is_none());
        // Next rotation clears the public-only pointer cleanly
        let kr3 = rotate_keyring(&pruned, 14, now + 16 * MS_PER_DAY).unwrap();
        assert_eq!(kr3.gen, Some(3));
        assert!(kr3.kem_prev_pk.is_none() && kr3.x_prev_pk.is_none());
        // Non-positive `until` must be ignored by earliest_retiring_expiry_ms (Rust/TS parity)
        let mut neg_kr = kr2.clone();
        neg_kr.kem_retiring.as_mut().unwrap().until = Some(-5);
        neg_kr.kem_retiring_list.as_mut().unwrap()[0].until = Some(0);
        assert_eq!(earliest_retiring_expiry_ms(&neg_kr), 0);

        // Safety number symmetry and format
        let sn1 = safety_number_v2("AA BB", &b1.pq_fpr, "CC DD", &keyring_fingerprint(&kr2));
        let sn2 = safety_number_v2("ccdd", &keyring_fingerprint(&kr2), "aabb", &b1.pq_fpr);
        assert_eq!(sn1, sn2);
        assert_eq!(sn1.len(), 71);
        assert_eq!(sn1.split(' ').count(), 12);
    }

    #[test]
    fn cert_chain_and_revocation_authority() {
        let now = 1_734_400_000_000i64;
        let root_kr = create_keyring(now).unwrap();
        let admin_kr = create_keyring(now).unwrap();
        let member_kr = create_keyring(now).unwrap();
        let root_fpr = "a".repeat(40);
        let admin_fpr = "b".repeat(40);
        let member_fpr = "c".repeat(40);

        let root_keys = keyring_sign_keys(&root_kr).unwrap();
        let admin_keys = keyring_sign_keys(&admin_kr).unwrap();
        let member_keys = keyring_sign_keys(&member_kr).unwrap();

        let root_cert = issue_cert(
            &SignContext { keys: &root_keys, issuer_fpr: &root_fpr },
            &IssueCertOptions {
                org: "OrgA",
                subject: &root_fpr,
                subject_pq: &keyring_identity_anchor(&root_kr),
                role: CertRole::Root,
                days: Some(365),
            },
            now,
        )
        .unwrap();
        let admin_cert = issue_cert(
            &SignContext { keys: &root_keys, issuer_fpr: &root_fpr },
            &IssueCertOptions {
                org: "OrgA",
                subject: &admin_fpr,
                subject_pq: &keyring_identity_anchor(&admin_kr),
                role: CertRole::Admin,
                days: Some(180),
            },
            now,
        )
        .unwrap();
        let member_cert = issue_cert(
            &SignContext { keys: &admin_keys, issuer_fpr: &admin_fpr },
            &IssueCertOptions {
                org: "OrgA",
                subject: &member_fpr,
                subject_pq: &keyring_identity_anchor(&member_kr),
                role: CertRole::Member,
                days: Some(90),
            },
            now,
        )
        .unwrap();
        let certs = [root_cert, admin_cert, member_cert];
        let lookup = |fpr: &str| -> Option<ChainLookupKey> {
            let kr = if fpr == root_fpr {
                &root_kr
            } else if fpr == admin_fpr {
                &admin_kr
            } else if fpr == member_fpr {
                &member_kr
            } else {
                return None;
            };
            Some(ChainLookupKey {
                ed_pk: STANDARD.decode(&kr.ed_pk).unwrap(),
                pq_pk: STANDARD.decode(&kr.mldsa_pk).unwrap(),
                pq_anchor: Some(keyring_identity_anchor(kr)),
                pq_fpr: Some(keyring_fingerprint(kr)),
            })
        };

        let res = verify_chain(&certs, &member_fpr, lookup, now + 1000, None);
        assert!(res.ok);
        assert_eq!(res.role, Some(CertRole::Member));
        assert_eq!(res.org.as_deref(), Some("OrgA"));
        assert_eq!(res.root_fpr.as_deref(), Some(root_fpr.as_str()));

        let rev = issue_revocation(
            &SignContext { keys: &admin_keys, issuer_fpr: &admin_fpr },
            &member_fpr,
            "offboard",
            now + 2000,
        )
        .unwrap();
        // Fail-closed without certs
        assert!(find_active_revocation(std::slice::from_ref(&rev), &member_fpr, lookup, None).is_none());
        // Authorized with certs
        let opts = FindRevocationOptions {
            certs: Some(&certs),
            trusted_roots: None,
            now_ms: now + 2000,
        };
        assert_eq!(
            find_active_revocation(&[rev], &member_fpr, lookup, Some(&opts))
                .unwrap()
                .reason,
            "offboard"
        );
        // Member cannot revoke admin
        let bad_rev = issue_revocation(
            &SignContext { keys: &member_keys, issuer_fpr: &member_fpr },
            &admin_fpr,
            "coup",
            now + 2000,
        )
        .unwrap();
        assert!(find_active_revocation(&[bad_rev], &admin_fpr, lookup, Some(&opts)).is_none());
    }

    #[test]
    fn protect_and_unprotect_keyring_distinct_errors() {
        let kr = create_keyring(1_734_400_000_000).unwrap();
        let enc = protect_keyring_with_iters(&kr, "Pass#2026", 12_000).unwrap();

        let dec = unprotect_keyring(&enc, "Pass#2026").unwrap();
        assert_eq!(dec, kr);

        // Wrong passphrase & empty passphrase -> KeyringPassphraseMismatch
        assert!(matches!(
            unprotect_keyring(&enc, "WrongPass"),
            Err(CoreError::KeyringPassphraseMismatch(_))
        ));
        assert!(matches!(
            unprotect_keyring(&enc, ""),
            Err(CoreError::KeyringPassphraseMismatch(_))
        ));
        assert!(matches!(
            unprotect_keyring_detailed(&enc, "WrongPass").unwrap(),
            UnprotectKeyringOutcome::PassphraseMismatch { .. }
        ));

        // Corrupted JSON / bad iters / binary64 adjacent fraction -> KeyringCorrupted
        assert!(matches!(
            unprotect_keyring("{bad-json", "Pass#2026"),
            Err(CoreError::KeyringCorrupted(_))
        ));
        let bad_iters = enc.replace("12000", "9999.999999999999");
        assert!(matches!(
            unprotect_keyring(&bad_iters, "Pass#2026"),
            Err(CoreError::KeyringCorrupted(_))
        ));
        let bad_adj = enc.replace("12000", "12000.000000000002");
        assert!(matches!(
            unprotect_keyring(&bad_adj, "Pass#2026"),
            Err(CoreError::KeyringCorrupted(_))
        ));

        // Redacted Debug on UnprotectKeyringOutcome::Ok
        let ok_out = unprotect_keyring_detailed(&enc, "Pass#2026").unwrap();
        let dbg_out = format!("{ok_out:?}");
        assert!(!dbg_out.contains(&kr.ed_sk));
        assert!(dbg_out.contains("[REDACTED]"));

        // Default protect_keyring produces v2 Argon2id and round-trips cleanly
        let enc_v2 = protect_keyring(&kr, "ArgonPass#2026").unwrap();
        assert!(is_keyring_encrypted(&enc_v2));
        let v2_val: serde_json::Value = serde_json::from_str(&enc_v2).unwrap();
        assert_eq!(v2_val["v"], 2);
        assert_eq!(v2_val["kdf"], VERIFIER_ALG_ARGON2ID);
        assert_eq!(v2_val["enc"], KEYRING_ENC_ALG_V2);
        assert_eq!(v2_val["mKiB"], DEFAULT_ARGON2_M_KIB);
        assert_eq!(v2_val["t"], DEFAULT_ARGON2_T);
        assert_eq!(v2_val["p"], DEFAULT_ARGON2_P);
        assert_eq!(unprotect_keyring(&enc_v2, "ArgonPass#2026").unwrap(), kr);
        assert!(matches!(
            unprotect_keyring(&enc_v2, "WrongArgonPass"),
            Err(CoreError::KeyringPassphraseMismatch(_))
        ));

        // Invalid Argon2id parameter bounds -> KeyringCorrupted
        let bad_v2_m = enc_v2.replace("32768", "4096");
        assert!(matches!(
            unprotect_keyring(&bad_v2_m, "ArgonPass#2026"),
            Err(CoreError::KeyringCorrupted(_))
        ));
        let bad_v2_ver = enc_v2.replace(r#""v":2"#, r#""v":1"#);
        assert!(matches!(
            unprotect_keyring(&bad_v2_ver, "ArgonPass#2026"),
            Err(CoreError::KeyringCorrupted(_))
        ));
    }

    #[test]
    fn bundle_v2_optional_collections_and_entry_sigs_strict_parity() {
        let now = 1_734_400_000_000i64;
        let issuer_kr = create_keyring(now).unwrap();
        let issuer_keys = keyring_sign_keys(&issuer_kr).unwrap();
        let issuer_fpr = "a".repeat(40);
        let subj_fpr = "b".repeat(40);
        let valid_cert = issue_cert(
            &SignContext { keys: &issuer_keys, issuer_fpr: &issuer_fpr },
            &IssueCertOptions {
                org: "Org",
                subject: &subj_fpr,
                subject_pq: &keyring_identity_anchor(&issuer_kr),
                role: CertRole::Member,
                days: Some(30),
            },
            now,
        )
        .unwrap();
        let valid_rev = issue_revocation(
            &SignContext { keys: &issuer_keys, issuer_fpr: &issuer_fpr },
            &subj_fpr,
            "rotated",
            now + 1000,
        )
        .unwrap();
        let pgp_pub = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----";

        // Valid issued cert & revocation pass structural inspection
        let ok_bundle = build_bundle(&BundleSource {
            pgp_public: pgp_pub,
            pgp_fpr: Some(&issuer_fpr),
            pgp_sig: None,
            gen: Some(1),
            keyring: &issuer_kr,
            certs: vec![valid_cert.clone()],
            revocations: vec![valid_rev.clone()],
        })
        .unwrap();
        let ok_json = serde_json::to_string(&ok_bundle).unwrap();
        assert!(matches!(
            inspect_key_material_structural(Some(&ok_json)),
            KeyMaterialInspection::BundleV2(_)
        ));

        // Explicit null optional collections rejected by both structural inspection and serde Deserialize
        let make_raw_with_override = |field: &str, val: serde_json::Value| -> String {
            let mut b = ok_bundle.clone();
            b.certs = None;
            b.revocations = None;
            let mut v = serde_json::to_value(&b).unwrap();
            let obj = v.as_object_mut().unwrap();
            obj.insert(field.to_string(), val);
            obj.remove("sigs");
            let canonical = canonical_json_value(&v).unwrap();
            let sigs = dual_sign(&issuer_keys, canonical.as_bytes()).unwrap();
            v.as_object_mut()
                .unwrap()
                .insert("sigs".to_string(), serde_json::to_value(&sigs).unwrap());
            serde_json::to_string(&v).unwrap()
        };

        let null_certs = make_raw_with_override("certs", serde_json::Value::Null);
        assert!(matches!(
            inspect_key_material_structural(Some(&null_certs)),
            KeyMaterialInspection::Invalid { .. }
        ));
        assert!(serde_json::from_str::<BundleV2>(&null_certs).is_err());

        let null_revs = make_raw_with_override("revocations", serde_json::Value::Null);
        assert!(matches!(
            inspect_key_material_structural(Some(&null_revs)),
            KeyMaterialInspection::Invalid { .. }
        ));
        assert!(serde_json::from_str::<BundleV2>(&null_revs).is_err());

        // Object-valued optional collections rejected
        let obj_certs = make_raw_with_override("certs", serde_json::json!({ "bad": true }));
        assert!(matches!(
            inspect_key_material_structural(Some(&obj_certs)),
            KeyMaterialInspection::Invalid { .. }
        ));
        let obj_revs = make_raw_with_override("revocations", serde_json::json!({ "bad": true }));
        assert!(matches!(
            inspect_key_material_structural(Some(&obj_revs)),
            KeyMaterialInspection::Invalid { .. }
        ));

        // Short optional entry signatures (63B ed / 3308B pq) rejected
        let mut short_ed_cert = valid_cert.clone();
        short_ed_cert.sigs.ed = STANDARD.encode(vec![1u8; ED25519_SIG_LEN - 1]);
        let bad_ed = make_raw_with_override("certs", serde_json::json!([short_ed_cert]));
        assert!(matches!(
            inspect_key_material_structural(Some(&bad_ed)),
            KeyMaterialInspection::Invalid { .. }
        ));

        let mut short_pq_rev = valid_rev.clone();
        short_pq_rev.sigs.pq = STANDARD.encode(vec![2u8; MLDSA65_SIG_LEN - 1]);
        let bad_pq = make_raw_with_override("revocations", serde_json::json!([short_pq_rev]));
        assert!(matches!(
            inspect_key_material_structural(Some(&bad_pq)),
            KeyMaterialInspection::Invalid { .. }
        ));

        // Absent optional collections remain valid
        let mut omitted = serde_json::to_value(&ok_bundle).unwrap();
        let om = omitted.as_object_mut().unwrap();
        om.remove("certs");
        om.remove("revocations");
        om.remove("sigs");
        let om_canon = canonical_json_value(&omitted).unwrap();
        let om_sigs = dual_sign(&issuer_keys, om_canon.as_bytes()).unwrap();
        omitted
            .as_object_mut()
            .unwrap()
            .insert("sigs".to_string(), serde_json::to_value(&om_sigs).unwrap());
        let omitted_json = serde_json::to_string(&omitted).unwrap();
        assert!(matches!(
            inspect_key_material_structural(Some(&omitted_json)),
            KeyMaterialInspection::BundleV2(_)
        ));
    }
}
