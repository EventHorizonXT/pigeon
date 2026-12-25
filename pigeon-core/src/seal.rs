//! PigeonSeal v2: post-quantum multi-recipient authenticated encryption and signature format.
//!
//! Exact wire-format parity with `src/lib/seal.ts` and seal helpers in `src/lib/km.ts`:
//! - Random 32-byte CEK encrypts `canonicalJson({ text, ts })` with XChaCha20-Poly1305 (24B nonce)
//!   and AAD `pigeon/seal2/v2/<from>` or `pigeon/seal2/v2/<from>/<canonicalJson(ctx)>`
//! - Per-recipient hybrid KEM: ephemeral X25519 + ML-KEM-768 -> `hybrid_combine` -> HKDF-SHA256
//!   with salt `<recFpr>` and info `"pigeon/seal2/cek"` -> XChaCha20-Poly1305 wrap of CEK with
//!   AAD `pigeon/seal2/wrap/<from>/<recFpr>`
//! - Optional `sb` sender bundle anchored by `sbHash = bundleCanonicalHash(sb)` inside the
//!   Ed25519 (Pigeon Strict Profile) + ML-DSA-65 dual-signed canonical header
//! - Decryption tries current `kem` epoch first, then active non-expired retiring epochs in order
//! - Memory ownership scope: CEK, ephemeral/static secret keys, shared secrets, wrap keys, and
//!   decrypted UTF-8 buffers before conversion (and on UTF-8 error) are wrapped in `Zeroizing` /
//!   zeroized on drop; `SealOpenResult` implements redacted `Debug` so plaintext `text` is never logged.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::bundle::{
    active_retiring_epochs, bundle_canonical_hash, decode_strict_b64, dual_sign, dual_verify,
    exact_u32_serde, json_exact_i64, json_exact_u32, keyring_sign_keys, normalize_fpr,
    verify_bundle_self_sig, BundleV2, KemEpoch, PqKeyring, SigPair,
};
use crate::canonical_json::{canonical_json, cmp_utf16};
use crate::pq::{
    aead_decrypt, aead_encrypt, derive_key, hybrid_combine, kem_decapsulate, kem_encapsulate,
    random_array, x25519_keygen, x25519_shared, AEAD_KEY_LEN, AEAD_NONCE_LEN,
};
use crate::CoreError;

/// PigeonSeal protocol version.
pub const SEAL_VERSION: u32 = 2;
/// PigeonSeal v2 wire magic marker.
pub const SEAL_MAGIC: &str = "PSEAL2";
/// Expected KEM suite identifier.
pub const SEAL_ALG_KEM: &str = "X25519+MLKEM768";
/// Expected AEAD suite identifier.
pub const SEAL_ALG_AEAD: &str = "XChaCha20-Poly1305";
/// Expected dual-signature suite identifier.
pub const SEAL_ALG_SIG: &str = "Ed25519+MLDSA65";

/// Per-recipient wrapped CEK entry inside [`SealV2`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealRecipient {
    pub fpr: String,
    pub ex: String,
    pub ct: String,
    pub wk: String,
    pub wn: String,
}

/// Authenticated routing/anti-replay context bound into both header dual-sig and payload AAD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msg_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipients: Option<Vec<String>>,
}

/// Algorithm suite header inside [`SealV2`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealAlgorithms {
    pub kem: String,
    pub aead: String,
    pub sig: String,
}

impl Default for SealAlgorithms {
    fn default() -> Self {
        Self {
            kem: SEAL_ALG_KEM.to_string(),
            aead: SEAL_ALG_AEAD.to_string(),
            sig: SEAL_ALG_SIG.to_string(),
        }
    }
}

/// PigeonSeal v2 wire envelope matching `SealV2` in `src/lib/seal.ts`.
///
/// Field declaration order matches TypeScript's wire layout (`sigs` before optional `sb`), and
/// unknown top-level transport extensions are preserved losslessly in `extra` without entering
/// the 9-field signed canonical header reconstructed in [`open_seal_v2`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealV2 {
    #[serde(with = "exact_u32_serde")]
    pub v: u32,
    pub fmt: String,
    pub from: String,
    pub rec: Vec<SealRecipient>,
    pub alg: SealAlgorithms,
    pub nonce: String,
    pub ct: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctx: Option<SealContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sb_hash: Option<String>,
    pub sigs: SigPair,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sb: Option<BundleV2>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Recipient input for [`seal_v2`].
pub struct SealRecipientInput<'a> {
    pub fpr: &'a str,
    pub bundle: &'a BundleV2,
}

/// Optional parameters for [`seal_v2`].
#[derive(Default)]
pub struct SealV2Options<'a> {
    pub bundle: Option<&'a BundleV2>,
    pub ctx: Option<&'a SealContext>,
    /// When `true`, pads the inner encrypted JSON payload with a backward-compatible random
    /// `"pad"` field to fixed bucket tiers (512 B / 2048 B / 8192 B / 4096 B steps up to 64 KiB)
    /// to resist ciphertext-length traffic analysis.
    pub pad_bucket: bool,
}

const PAD_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const MAX_PAD_BASE_BYTES: usize = 65_536;
const PAD_KEY_OVERHEAD: usize = 9; // `,"pad":""`

/// Compute the bucket-padded inner JSON byte length for a base JSON length, or `None` if > 64 KiB.
pub fn seal_padding_target_bytes(base_len: usize) -> Option<usize> {
    if base_len > MAX_PAD_BASE_BYTES {
        return None;
    }
    let min_with_key = base_len.saturating_add(PAD_KEY_OVERHEAD);
    if min_with_key <= 512 {
        Some(512)
    } else if min_with_key <= 2048 {
        Some(2048)
    } else if min_with_key <= 8192 {
        Some(8192)
    } else {
        Some(min_with_key.div_ceil(4096).saturating_mul(4096))
    }
}

fn build_random_pad_string(len: usize) -> Result<String, CoreError> {
    let mut out = String::with_capacity(len);
    let mut remaining = len;
    while remaining > 0 {
        let rnd = random_array::<64>()?;
        let take = remaining.min(rnd.len());
        for &b in &rnd[..take] {
            out.push(PAD_ALPHABET[(b & 63) as usize] as char);
        }
        remaining -= take;
    }
    Ok(out)
}

/// Options for [`open_seal_v2`].
pub struct OpenSealOptions<'a> {
    pub now_ms: i64,
    pub expected_from: Option<&'a str>,
    pub expected_room_id: Option<&'a str>,
    pub expected_msg_id: Option<&'a str>,
    pub current_sender_bundle_gen: Option<u32>,
    pub require_recipients: bool,
}

/// Decrypted result returned by [`open_seal_v2`].
///
/// Implements redacted `Debug` so decrypted plaintext `text` is never emitted in logs.
#[derive(Clone, PartialEq, Eq)]
pub struct SealOpenResult {
    pub text: String,
    pub ts: i64,
    pub sig_ok: bool,
    pub via_retiring_key: bool,
    pub bundle_updated: bool,
    pub sb_authentic: bool,
    pub context_ok: bool,
    pub ctx: Option<SealContext>,
}

impl fmt::Debug for SealOpenResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealOpenResult")
            .field("text", &"[REDACTED]")
            .field("ts", &self.ts)
            .field("sig_ok", &self.sig_ok)
            .field("via_retiring_key", &self.via_retiring_key)
            .field("bundle_updated", &self.bundle_updated)
            .field("sb_authentic", &self.sb_authentic)
            .field("context_ok", &self.context_ok)
            .field("ctx", &self.ctx)
            .finish()
    }
}

/// Normalize an optional [`SealContext`] matching `normalizeSealCtx` in `src/lib/seal.ts`.
pub fn normalize_seal_ctx(ctx: Option<&SealContext>) -> Option<SealContext> {
    let ctx = ctx?;
    let room_id = ctx
        .room_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let msg_id = ctx
        .msg_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let recipients = ctx.recipients.as_ref().and_then(|list| {
        if list.is_empty() {
            return None;
        }
        let mut seen = HashSet::new();
        let mut norm: Vec<String> = Vec::new();
        for f in list {
            let n = normalize_fpr(f);
            if !n.is_empty() && seen.insert(n.clone()) {
                norm.push(n);
            }
        }
        norm.sort_by(|a, b| cmp_utf16(a, b));
        Some(norm)
    });
    if room_id.is_none() && msg_id.is_none() && recipients.is_none() {
        return None;
    }
    Some(SealContext {
        room_id,
        msg_id,
        recipients,
    })
}

fn payload_aad(from: &str, ctx: Option<&SealContext>) -> Result<Vec<u8>, CoreError> {
    match ctx {
        Some(c) => Ok(format!("pigeon/seal2/v2/{from}/{}", canonical_json(c)?).into_bytes()),
        None => Ok(format!("pigeon/seal2/v2/{from}").into_bytes()),
    }
}

fn wrap_aad(from: &str, to: &str) -> Vec<u8> {
    format!("pigeon/seal2/wrap/{from}/{to}").into_bytes()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SealHeaderRef<'a> {
    v: u32,
    fmt: &'a str,
    from: &'a str,
    rec: &'a [SealRecipient],
    alg: &'a SealAlgorithms,
    nonce: &'a str,
    ct: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ctx: Option<&'a SealContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sb_hash: Option<&'a str>,
}

/// Seal `text` for one or more recipients using PigeonSeal v2, stamping inner payload with `now_ms`.
pub fn seal_v2(
    text: &str,
    sender_fpr: &str,
    sender_keyring: &PqKeyring,
    recipients: &[SealRecipientInput<'_>],
    opts: &SealV2Options<'_>,
    now_ms: i64,
) -> Result<SealV2, CoreError> {
    if recipients.is_empty() {
        return Err(CoreError::InvalidInput("没有收件人".into()));
    }
    let from = normalize_fpr(sender_fpr);
    let norm_ctx = normalize_seal_ctx(opts.ctx);
    let cek = random_array::<AEAD_KEY_LEN>()?;
    let nonce = random_array::<AEAD_NONCE_LEN>()?;

    #[derive(Serialize)]
    struct SealInnerPlain<'a> {
        text: &'a str,
        ts: i64,
    }
    let base_inner = Zeroizing::new(
        serde_json::to_string(&SealInnerPlain { text, ts: now_ms })
            .map_err(|e| CoreError::Crypto(format!("serialize seal inner: {e}")))?,
    );
    let inner = if opts.pad_bucket {
        if let Some(target) = seal_padding_target_bytes(base_inner.len()) {
            let pad_len = target.saturating_sub(base_inner.len() + PAD_KEY_OVERHEAD);
            let pad = Zeroizing::new(build_random_pad_string(pad_len)?);
            let mut padded = Zeroizing::new(String::with_capacity(target));
            padded.push_str("{\"pad\":\"");
            padded.push_str(pad.as_str());
            padded.push_str("\",");
            padded.push_str(&base_inner[1..]);
            padded
        } else {
            base_inner
        }
    } else {
        base_inner
    };
    let aad = payload_aad(&from, norm_ctx.as_ref())?;
    let ct = aead_encrypt(cek.as_slice(), nonce.as_ref(), inner.as_bytes(), Some(&aad))?;

    let sb_hash = match opts.bundle {
        Some(b) => Some(bundle_canonical_hash(b)?),
        None => None,
    };

    let mut rec_entries = Vec::with_capacity(recipients.len());
    for r in recipients {
        let rec_fpr = normalize_fpr(r.fpr);
        let rec_x_pk = decode_strict_b64(&r.bundle.x_pk, "recipient.bundle.xPk")?;
        let rec_kem_pk = decode_strict_b64(&r.bundle.kem_pk, "recipient.bundle.kemPk")?;

        let eph = x25519_keygen()?;
        let ss_x = x25519_shared(eph.secret_key.as_slice(), &rec_x_pk)?;
        let enc = kem_encapsulate(&rec_kem_pk)?;
        let combined = hybrid_combine(
            enc.shared_secret.as_slice(),
            ss_x.as_slice(),
            &enc.ciphertext,
            &rec_kem_pk,
        )?;
        let wrap_key = derive_key(
            combined.as_slice(),
            rec_fpr.as_bytes(),
            "pigeon/seal2/cek",
            AEAD_KEY_LEN,
        )?;
        let wn = random_array::<AEAD_NONCE_LEN>()?;
        let wk = aead_encrypt(
            wrap_key.as_slice(),
            wn.as_ref(),
            cek.as_slice(),
            Some(&wrap_aad(&from, &rec_fpr)),
        )?;
        rec_entries.push(SealRecipient {
            fpr: rec_fpr,
            ex: STANDARD.encode(eph.public_key),
            ct: STANDARD.encode(&enc.ciphertext),
            wk: STANDARD.encode(&wk),
            wn: STANDARD.encode(wn.as_ref()),
        });
    }

    let alg = SealAlgorithms::default();
    let nonce_b64 = STANDARD.encode(nonce.as_ref());
    let ct_b64 = STANDARD.encode(&ct);

    let header = SealHeaderRef {
        v: SEAL_VERSION,
        fmt: SEAL_MAGIC,
        from: &from,
        rec: &rec_entries,
        alg: &alg,
        nonce: &nonce_b64,
        ct: &ct_b64,
        ctx: norm_ctx.as_ref(),
        sb_hash: sb_hash.as_deref(),
    };
    let canonical_header = canonical_json(&header)?;
    let sign_keys = keyring_sign_keys(sender_keyring)?;
    let sigs = dual_sign(&sign_keys, canonical_header.as_bytes())?;

    Ok(SealV2 {
        v: SEAL_VERSION,
        fmt: SEAL_MAGIC.to_string(),
        from,
        rec: rec_entries,
        alg,
        nonce: nonce_b64,
        ct: ct_b64,
        ctx: norm_ctx,
        sb_hash,
        sigs,
        sb: opts.bundle.cloned(),
        extra: BTreeMap::new(),
    })
}

fn try_open_with_epoch(
    seal: &SealV2,
    epoch: &KemEpoch,
    recipient_fpr: &str,
) -> Option<Zeroizing<Vec<u8>>> {
    let norm_rec = normalize_fpr(recipient_fpr);
    let rec = seal.rec.iter().find(|r| normalize_fpr(&r.fpr) == norm_rec)?;

    let epoch_x_sk = STANDARD.decode(&epoch.x_sk).map(Zeroizing::new).ok()?;
    let epoch_sk = STANDARD.decode(&epoch.sk).map(Zeroizing::new).ok()?;
    let epoch_pk = STANDARD.decode(&epoch.pk).ok()?;
    let rec_ex = STANDARD.decode(&rec.ex).ok()?;
    let rec_ct = STANDARD.decode(&rec.ct).ok()?;
    let rec_wn = STANDARD.decode(&rec.wn).ok()?;
    let rec_wk = STANDARD.decode(&rec.wk).ok()?;
    let seal_nonce = STANDARD.decode(&seal.nonce).ok()?;
    let seal_ct = STANDARD.decode(&seal.ct).ok()?;

    let ss_x = x25519_shared(epoch_x_sk.as_slice(), &rec_ex).ok()?;
    let ss_kem = kem_decapsulate(&rec_ct, epoch_sk.as_slice()).ok()?;
    let combined = hybrid_combine(ss_kem.as_slice(), ss_x.as_slice(), &rec_ct, &epoch_pk).ok()?;
    let wrap_key = derive_key(
        combined.as_slice(),
        rec.fpr.as_bytes(),
        "pigeon/seal2/cek",
        AEAD_KEY_LEN,
    )
    .ok()?;
    let cek = Zeroizing::new(
        aead_decrypt(
            wrap_key.as_slice(),
            &rec_wn,
            &rec_wk,
            Some(&wrap_aad(&seal.from, &rec.fpr)),
        )
        .ok()?,
    );
    let aad = payload_aad(&seal.from, seal.ctx.as_ref()).ok()?;
    aead_decrypt(cek.as_slice(), &seal_nonce, &seal_ct, Some(&aad))
        .map(Zeroizing::new)
        .ok()
}

/// Open a [`SealV2`] envelope: verify header dual-signature, try current KEM epoch then active
/// retiring epochs, authenticate optional `sb` via `sbHash` and monotonic `gen`, and validate context.
pub fn open_seal_v2(
    seal: &SealV2,
    my_fpr: &str,
    my_keyring: &PqKeyring,
    sender_ed_pk: &str,
    sender_mldsa_pk: &str,
    opts: &OpenSealOptions<'_>,
) -> Result<SealOpenResult, CoreError> {
    let header = SealHeaderRef {
        v: seal.v,
        fmt: &seal.fmt,
        from: &seal.from,
        rec: &seal.rec,
        alg: &seal.alg,
        nonce: &seal.nonce,
        ct: &seal.ct,
        ctx: seal.ctx.as_ref(),
        sb_hash: seal.sb_hash.as_deref(),
    };
    let sig_ok = match (
        canonical_json(&header),
        decode_strict_b64(sender_ed_pk, "sender.edPk"),
        decode_strict_b64(sender_mldsa_pk, "sender.mldsaPk"),
    ) {
        (Ok(canon), Ok(ed_pk), Ok(pq_pk)) => {
            dual_verify(&ed_pk, &pq_pk, canon.as_bytes(), &seal.sigs)
        }
        _ => false,
    };

    let mut via_retiring_key = false;
    let mut plain_opt = try_open_with_epoch(seal, &my_keyring.kem, my_fpr);
    if plain_opt.is_none() {
        for epoch in active_retiring_epochs(my_keyring, opts.now_ms) {
            if let Some(p) = try_open_with_epoch(seal, &epoch, my_fpr) {
                plain_opt = Some(p);
                via_retiring_key = true;
                break;
            }
        }
    }
    let mut plain = plain_opt.ok_or_else(|| {
        CoreError::Integrity("无法解封：密文不匹配本身份（或对应封装钥宽限期已过期）".into())
    })?;

    let sb_authentic = match (seal.sb.as_ref(), seal.sb_hash.as_deref()) {
        (Some(sb), Some(hash)) => bundle_canonical_hash(sb).ok().as_deref() == Some(hash),
        _ => false,
    };

    let bundle_updated = if sig_ok && sb_authentic {
        seal.sb.as_ref().is_some_and(|sb| {
            let min_gen = opts.current_sender_bundle_gen.unwrap_or(1);
            verify_bundle_self_sig(sb)
                && sb.mldsa_pk == sender_mldsa_pk
                && sb.ed_pk == sender_ed_pk
                && sb.gen.unwrap_or(1) >= min_gen
        })
    } else {
        false
    };

    let mut context_ok = true;
    let my_norm = normalize_fpr(my_fpr);
    if opts
        .expected_from
        .filter(|s| !s.is_empty())
        .is_some_and(|exp_from| normalize_fpr(&seal.from) != normalize_fpr(exp_from))
    {
        context_ok = false;
    }
    if opts
        .expected_room_id
        .filter(|s| !s.is_empty())
        .is_some_and(|exp_room| seal.ctx.as_ref().and_then(|c| c.room_id.as_deref()) != Some(exp_room))
    {
        context_ok = false;
    }
    if opts
        .expected_msg_id
        .filter(|s| !s.is_empty())
        .is_some_and(|exp_msg| seal.ctx.as_ref().and_then(|c| c.msg_id.as_deref()) != Some(exp_msg))
    {
        context_ok = false;
    }
    if let Some(recs) = seal
        .ctx
        .as_ref()
        .and_then(|c| c.recipients.as_deref())
        .filter(|r| !r.is_empty())
    {
        if !recs.iter().any(|f| normalize_fpr(f) == my_norm) {
            context_ok = false;
        }
    } else if opts.require_recipients {
        context_ok = false;
    }

    let plain_str = match String::from_utf8(std::mem::take(&mut *plain)) {
        Ok(s) => Zeroizing::new(s),
        Err(err) => {
            let mut bad = err.into_bytes();
            bad.zeroize();
            return Err(CoreError::Integrity("PigeonSeal 密文内部 UTF-8 损坏".into()));
        }
    };
    let parsed_val: serde_json::Value = serde_json::from_str(&plain_str)
        .map_err(|_| CoreError::Integrity("PigeonSeal 密文内部 JSON 损坏".into()))?;
    let Some(obj) = parsed_val.as_object() else {
        return Err(CoreError::Integrity("PigeonSeal 密文内部结构无效".into()));
    };
    let text = obj
        .get("text")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::Integrity("PigeonSeal 密文缺少 text 字段".into()))?
        .to_string();
    let ts = obj
        .get("ts")
        .and_then(json_exact_i64)
        .ok_or_else(|| CoreError::Integrity("PigeonSeal 密文缺少有效 ts 字段".into()))?;

    Ok(SealOpenResult {
        text,
        ts,
        sig_ok,
        via_retiring_key,
        bundle_updated,
        sb_authentic,
        context_ok,
        ctx: seal.ctx.clone(),
    })
}

/// Extract an authenticated sender bundle from `seal` (`sbHash` matches and self-sig verifies).
pub fn extract_sender_bundle(seal: &SealV2) -> Option<BundleV2> {
    let sb = seal.sb.as_ref()?;
    let hash = seal.sb_hash.as_deref()?;
    if bundle_canonical_hash(sb).ok().as_deref() != Some(hash) {
        return None;
    }
    verify_bundle_self_sig(sb).then(|| sb.clone())
}

/// Detect whether raw bytes represent a PigeonSeal v2 envelope (key-order independent).
pub fn is_seal_v2(binary: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(binary) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(s) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    obj.get("v").and_then(json_exact_u32) == Some(SEAL_VERSION)
        && obj.get("fmt").and_then(|v| v.as_str()) == Some(SEAL_MAGIC)
}

/// Parse a [`SealV2`] envelope from UTF-8 JSON bytes.
pub fn parse_seal(binary: &[u8]) -> Result<SealV2, CoreError> {
    let s = std::str::from_utf8(binary)
        .map_err(|_| CoreError::Integrity("PigeonSeal 载荷包含非法 UTF-8 字节".into()))?;
    serde_json::from_str(s)
        .map_err(|_| CoreError::Integrity("PigeonSeal JSON 解析失败".into()))
}

/// Serialize a [`SealV2`] envelope to UTF-8 JSON bytes.
pub fn seal_to_bytes(seal: &SealV2) -> Result<Vec<u8>, CoreError> {
    serde_json::to_vec(seal)
        .map_err(|e| CoreError::Crypto(format!("serialize SealV2: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{build_bundle, create_keyring, rotate_keyring, BundleSource};

    #[test]
    fn seal_v2_roundtrip_retiring_context_and_tamper() {
        let now = 1_734_400_000_000i64;
        let a_kr = create_keyring(now).unwrap();
        let b_kr = create_keyring(now).unwrap();
        let a_fpr = "a".repeat(40);
        let b_fpr = "b".repeat(40);
        let a_bundle = build_bundle(&BundleSource {
            pgp_public: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nA\n-----END PGP PUBLIC KEY BLOCK-----",
            pgp_fpr: Some(&a_fpr),
            pgp_sig: None,
            gen: None,
            keyring: &a_kr,
            certs: Vec::new(),
            revocations: Vec::new(),
        })
        .unwrap();
        let b_bundle = build_bundle(&BundleSource {
            pgp_public: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nB\n-----END PGP PUBLIC KEY BLOCK-----",
            pgp_fpr: Some(&b_fpr),
            pgp_sig: None,
            gen: None,
            keyring: &b_kr,
            certs: Vec::new(),
            revocations: Vec::new(),
        })
        .unwrap();

        let ctx = SealContext {
            room_id: Some("room:alpha".into()),
            msg_id: Some("MSG00001".into()),
            recipients: Some(vec![b_fpr.to_uppercase(), b_fpr.clone()]),
        };
        let sealed = seal_v2(
            "你好，纯 Rust PigeonSeal v2",
            &a_fpr,
            &a_kr,
            &[SealRecipientInput {
                fpr: &b_fpr,
                bundle: &b_bundle,
            }],
            &SealV2Options {
                bundle: Some(&a_bundle),
                ctx: Some(&ctx),
                ..Default::default()
            },
            now + 500,
        )
        .unwrap();

        let bytes = seal_to_bytes(&sealed).unwrap();
        assert!(is_seal_v2(&bytes));
        let parsed = parse_seal(&bytes).unwrap();
        assert_eq!(parsed, sealed);

        // Open with current key
        let opened = open_seal_v2(
            &parsed,
            &b_fpr,
            &b_kr,
            &a_bundle.ed_pk,
            &a_bundle.mldsa_pk,
            &OpenSealOptions {
                now_ms: now + 1000,
                expected_from: Some(&a_fpr),
                expected_room_id: Some("room:alpha"),
                expected_msg_id: Some("MSG00001"),
                current_sender_bundle_gen: Some(1),
                require_recipients: true,
            },
        )
        .unwrap();
        assert_eq!(opened.text, "你好，纯 Rust PigeonSeal v2");
        assert_eq!(opened.ts, now + 500);
        assert!(opened.sig_ok);
        assert!(!opened.via_retiring_key);
        assert!(opened.sb_authentic);
        assert!(opened.bundle_updated);
        assert!(opened.context_ok);
        assert!(!format!("{opened:?}").contains("你好"));
        assert!(format!("{opened:?}").contains("[REDACTED]"));

        // Rotate B and open with retiring key (within grace vs expired)
        let b_rot = rotate_keyring(&b_kr, 14, now + 2000).unwrap();
        let opened_ret = open_seal_v2(
            &parsed,
            &b_fpr,
            &b_rot,
            &a_bundle.ed_pk,
            &a_bundle.mldsa_pk,
            &OpenSealOptions {
                now_ms: now + 5000,
                expected_from: Some(&a_fpr),
                expected_room_id: Some("room:alpha"),
                expected_msg_id: Some("MSG00001"),
                current_sender_bundle_gen: Some(2),
                require_recipients: true,
            },
        )
        .unwrap();
        assert!(opened_ret.via_retiring_key);
        assert!(!opened_ret.bundle_updated); // gen=1 < min_gen=2 rollback protection

        // Expired retiring key fails
        assert!(open_seal_v2(
            &parsed,
            &b_fpr,
            &b_rot,
            &a_bundle.ed_pk,
            &a_bundle.mldsa_pk,
            &OpenSealOptions {
                now_ms: now + 15 * 86_400_000,
                expected_from: None,
                expected_room_id: None,
                expected_msg_id: None,
                current_sender_bundle_gen: None,
                require_recipients: false,
            },
        )
        .is_err());

        // Tampered sb fails sbAuthentic & extract_sender_bundle
        let mut tampered_sb = parsed.clone();
        let a_rot = rotate_keyring(&a_kr, 14, now + 3000).unwrap();
        let a_b2 = build_bundle(&BundleSource {
            pgp_public: &a_bundle.pgp,
            pgp_fpr: Some(&a_fpr),
            pgp_sig: None,
            gen: None,
            keyring: &a_rot,
            certs: Vec::new(),
            revocations: Vec::new(),
        })
        .unwrap();
        tampered_sb.sb = Some(a_b2);
        assert!(extract_sender_bundle(&tampered_sb).is_none());
        let opened_tampered = open_seal_v2(
            &tampered_sb,
            &b_fpr,
            &b_kr,
            &a_bundle.ed_pk,
            &a_bundle.mldsa_pk,
            &OpenSealOptions {
                now_ms: now + 4000,
                expected_from: None,
                expected_room_id: Some("room:wrong"),
                expected_msg_id: None,
                current_sender_bundle_gen: None,
                require_recipients: false,
            },
        )
        .unwrap();
        assert!(!opened_tampered.sb_authentic);
        assert!(!opened_tampered.bundle_updated);
        assert!(!opened_tampered.context_ok);
    }

    #[test]
    fn seal_v2_bucket_padding_aligns_ciphertext_tiers_and_roundtrips() {
        let now = 1_700_000_000_000i64;
        let a_kr = create_keyring(now).unwrap();
        let b_kr = create_keyring(now).unwrap();
        let a_fpr = "1".repeat(40);
        let b_fpr = "2".repeat(40);
        let b_bundle = build_bundle(&BundleSource {
            pgp_public: "PGP-B",
            pgp_fpr: Some(&b_fpr),
            pgp_sig: None,
            gen: None,
            keyring: &b_kr,
            certs: Vec::new(),
            revocations: Vec::new(),
        })
        .unwrap();

        let rec = [SealRecipientInput {
            fpr: &b_fpr,
            bundle: &b_bundle,
        }];
        let opts = SealV2Options {
            bundle: None,
            ctx: None,
            pad_bucket: true,
        };

        let s_short = seal_v2("hi", &a_fpr, &a_kr, &rec, &opts, now + 100).unwrap();
        let s_med = seal_v2(&"x".repeat(300), &a_fpr, &a_kr, &rec, &opts, now + 100).unwrap();
        let s_tier2 = seal_v2(&"y".repeat(600), &a_fpr, &a_kr, &rec, &opts, now + 100).unwrap();

        let ct_short = decode_strict_b64(&s_short.ct, "ct").unwrap();
        let ct_med = decode_strict_b64(&s_med.ct, "ct").unwrap();
        let ct_tier2 = decode_strict_b64(&s_tier2.ct, "ct").unwrap();

        // Both short and medium messages land in the exact same 512-byte plaintext bucket (+16B AEAD tag)
        assert_eq!(ct_short.len(), 512 + 16);
        assert_eq!(ct_med.len(), 512 + 16);
        assert_eq!(ct_tier2.len(), 2048 + 16);

        let open_opts = OpenSealOptions {
            now_ms: now + 200,
            expected_from: None,
            expected_room_id: None,
            expected_msg_id: None,
            current_sender_bundle_gen: None,
            require_recipients: false,
        };
        let o1 = open_seal_v2(&s_short, &b_fpr, &b_kr, &a_kr.ed_pk, &a_kr.mldsa_pk, &open_opts).unwrap();
        assert_eq!(o1.text, "hi");
        assert!(o1.sig_ok);
        let o2 = open_seal_v2(&s_tier2, &b_fpr, &b_kr, &a_kr.ed_pk, &a_kr.mldsa_pk, &open_opts).unwrap();
        assert_eq!(o2.text, "y".repeat(600));
        assert!(o2.sig_ok);
    }
}
