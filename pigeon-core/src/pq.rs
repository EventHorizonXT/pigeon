//! Post-quantum and classical cryptographic primitives (PigeonPQ v1).
//!
//! Exact wire parity with `src/lib/pq.ts` and Ed25519 helpers in `src/lib/bundle.ts`:
//! - ML-KEM-768 (FIPS 203): 1184B pk, 2400B sk, 1088B ct, 32B ss, 64B deterministic seed (`d || z`)
//! - X25519 (RFC 7748): 32B pk, 32B sk, 32B ss (rejects low-order points)
//! - Hybrid combiner: `SHA3-256(ss_mlkem || ss_x25519 || ct || pk_mlkem || DOM_SEP || be_u64(len(DOM_SEP)))`
//! - HKDF-SHA256
//! - XChaCha20-Poly1305 AEAD (32B key, 24B nonce, 16B tag, optional AAD)
//! - ML-DSA-65 (FIPS 204): 1952B pk, 4032B sk, 3309B sig, 32B deterministic seed, empty context
//! - Ed25519 (RFC 8032): 32B pk, 32B seed sk, 64B sig

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use fips203::ml_kem_768;
use fips203::traits::{Decaps as KemDecaps, Encaps as KemEncaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::Sha3_256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::CoreError;

/// Protocol version label matching `PQ_VERSION` in `src/lib/pq.ts`.
pub const PQ_VERSION: &str = "PigeonPQ-v1";

/// Domain separator for the hybrid KEM combiner.
pub const HYBRID_KEM_DOM_SEP: &[u8] = b"pigeon/hybrid-kem/X25519-MLKEM768/v1";

/// ML-KEM-768 encapsulation (public) key length in bytes (FIPS 203 Table 3).
pub const MLKEM768_PK_LEN: usize = ml_kem_768::EK_LEN; // 1184
/// ML-KEM-768 decapsulation (secret) key length in bytes (FIPS 203 Table 3).
pub const MLKEM768_SK_LEN: usize = ml_kem_768::DK_LEN; // 2400
/// ML-KEM-768 ciphertext length in bytes (FIPS 203 Table 3).
pub const MLKEM768_CT_LEN: usize = ml_kem_768::CT_LEN; // 1088
/// ML-KEM-768 shared secret length in bytes.
pub const MLKEM768_SS_LEN: usize = fips203::SSK_LEN; // 32
/// ML-KEM-768 deterministic keygen seed length (`d || z`, 32 + 32 bytes).
pub const MLKEM768_SEED_LEN: usize = 64;

/// ML-DSA-65 public key length in bytes (FIPS 204 Table 2).
pub const MLDSA65_PK_LEN: usize = ml_dsa_65::PK_LEN; // 1952
/// ML-DSA-65 secret key length in bytes (FIPS 204 Table 2).
pub const MLDSA65_SK_LEN: usize = ml_dsa_65::SK_LEN; // 4032
/// ML-DSA-65 signature length in bytes (FIPS 204 Table 2).
pub const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN; // 3309
/// ML-DSA-65 deterministic keygen seed length (`xi`, 32 bytes).
pub const MLDSA65_SEED_LEN: usize = 32;

/// X25519 key and shared-secret length in bytes.
pub const X25519_KEY_LEN: usize = 32;
/// Ed25519 public/seed key length in bytes.
pub const ED25519_KEY_LEN: usize = 32;
/// Ed25519 signature length in bytes.
pub const ED25519_SIG_LEN: usize = 64;

/// XChaCha20-Poly1305 key length in bytes.
pub const AEAD_KEY_LEN: usize = 32;
/// XChaCha20-Poly1305 extended nonce length in bytes.
pub const AEAD_NONCE_LEN: usize = 24;
/// XChaCha20-Poly1305 authentication tag length in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// Maximum HKDF-SHA256 output length per RFC 5869 (`255 * HashLen`).
pub const HKDF_MAX_OUTPUT_LEN: usize = 255 * 32;

/// Fill a new zeroizing buffer with cryptographically secure random bytes.
pub fn random_bytes(len: usize) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut buf = Zeroizing::new(vec![0u8; len]);
    OsRng
        .try_fill_bytes(&mut buf)
        .map_err(|e| CoreError::Rng(e.to_string()))?;
    Ok(buf)
}

/// Fill a fixed-size array with cryptographically secure random bytes.
pub(crate) fn random_array<const N: usize>() -> Result<Zeroizing<[u8; N]>, CoreError> {
    let mut buf = Zeroizing::new([0u8; N]);
    OsRng
        .try_fill_bytes(buf.as_mut())
        .map_err(|e| CoreError::Rng(e.to_string()))?;
    Ok(buf)
}

fn slice_to_array<const N: usize>(slice: &[u8], label: &'static str) -> Result<[u8; N], CoreError> {
    slice.try_into().map_err(|_| CoreError::InvalidLength {
        label,
        expected: N,
        actual: slice.len(),
    })
}

fn slice_to_zeroizing_array<const N: usize>(
    slice: &[u8],
    label: &'static str,
) -> Result<Zeroizing<[u8; N]>, CoreError> {
    if slice.len() != N {
        return Err(CoreError::InvalidLength {
            label,
            expected: N,
            actual: slice.len(),
        });
    }
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(slice);
    Ok(out)
}

// ---------- ML-KEM-768 (FIPS 203) ----------

/// ML-KEM-768 key pair (1184B public key, 2400B zeroizing secret key).
pub struct KemKeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for KemKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemKeyPair")
            .field("public_key_len", &self.public_key.len())
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

/// Output of ML-KEM-768 encapsulation (1088B ciphertext, 32B zeroizing shared secret).
pub struct KemEncapsulation {
    pub ciphertext: Vec<u8>,
    pub shared_secret: Zeroizing<[u8; MLKEM768_SS_LEN]>,
}

impl fmt::Debug for KemEncapsulation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemEncapsulation")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("shared_secret", &"[REDACTED]")
            .finish()
    }
}

/// Generate a fresh random ML-KEM-768 key pair using the OS CSPRNG.
pub fn kem_keygen() -> Result<KemKeyPair, CoreError> {
    let (ek, dk) =
        ml_kem_768::KG::try_keygen().map_err(|e| CoreError::Crypto(format!("ML-KEM-768 keygen: {e}")))?;
    let sk_arr = Zeroizing::new(dk.into_bytes());
    Ok(KemKeyPair {
        public_key: ek.into_bytes().to_vec(),
        secret_key: Zeroizing::new(sk_arr.to_vec()),
    })
}

/// Deterministically generate an ML-KEM-768 key pair from a 64-byte seed (`d || z`),
/// matching `@noble/post-quantum` `ml_kem768.keygen(seed)` byte-for-byte.
pub fn kem_keygen_from_seed(seed: &[u8]) -> Result<KemKeyPair, CoreError> {
    if seed.len() != MLKEM768_SEED_LEN {
        return Err(CoreError::InvalidLength {
            label: "ml-kem-768 seed",
            expected: MLKEM768_SEED_LEN,
            actual: seed.len(),
        });
    }
    let mut d = Zeroizing::new([0u8; 32]);
    let mut z = Zeroizing::new([0u8; 32]);
    d.copy_from_slice(&seed[..32]);
    z.copy_from_slice(&seed[32..64]);
    let (ek, dk) = ml_kem_768::KG::keygen_from_seed(*d, *z);
    let sk_arr = Zeroizing::new(dk.into_bytes());
    Ok(KemKeyPair {
        public_key: ek.into_bytes().to_vec(),
        secret_key: Zeroizing::new(sk_arr.to_vec()),
    })
}

/// Encapsulate a fresh 32-byte shared secret to a peer's 1184-byte ML-KEM-768 public key.
pub fn kem_encapsulate(peer_public_key: &[u8]) -> Result<KemEncapsulation, CoreError> {
    let pk_arr = slice_to_array::<MLKEM768_PK_LEN>(peer_public_key, "ml-kem-768 public key")?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(pk_arr)
        .map_err(|e| CoreError::InvalidKey(format!("ML-KEM-768 public key: {e}")))?;
    let (ssk, ct) = ek
        .try_encaps()
        .map_err(|e| CoreError::Crypto(format!("ML-KEM-768 encaps: {e}")))?;
    let shared_secret = Zeroizing::new(ssk.into_bytes());
    Ok(KemEncapsulation {
        ciphertext: ct.into_bytes().to_vec(),
        shared_secret,
    })
}

/// Decapsulate a 1088-byte ML-KEM-768 ciphertext using a 2400-byte secret key.
///
/// Follows FIPS 203 implicit rejection for valid keys and rejects malformed keys/lengths.
pub fn kem_decapsulate(
    ciphertext: &[u8],
    secret_key: &[u8],
) -> Result<Zeroizing<[u8; MLKEM768_SS_LEN]>, CoreError> {
    let ct_arr = slice_to_array::<MLKEM768_CT_LEN>(ciphertext, "ml-kem-768 ciphertext")?;
    let sk_arr = slice_to_zeroizing_array::<MLKEM768_SK_LEN>(secret_key, "ml-kem-768 secret key")?;
    let dk = ml_kem_768::DecapsKey::try_from_bytes(*sk_arr)
        .map_err(|e| CoreError::InvalidKey(format!("ML-KEM-768 secret key: {e}")))?;
    let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| CoreError::InvalidInput(format!("ML-KEM-768 ciphertext: {e}")))?;
    let ssk = dk
        .try_decaps(&ct)
        .map_err(|e| CoreError::Crypto(format!("ML-KEM-768 decaps: {e}")))?;
    Ok(Zeroizing::new(ssk.into_bytes()))
}

// ---------- X25519 (RFC 7748) ----------

/// X25519 key pair (32B public key, 32B zeroizing secret key).
pub struct X25519KeyPair {
    pub public_key: [u8; X25519_KEY_LEN],
    pub secret_key: Zeroizing<[u8; X25519_KEY_LEN]>,
}

impl fmt::Debug for X25519KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X25519KeyPair")
            .field("public_key_len", &self.public_key.len())
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

/// Generate a random X25519 key pair.
pub fn x25519_keygen() -> Result<X25519KeyPair, CoreError> {
    let seed = random_array::<X25519_KEY_LEN>()?;
    x25519_keygen_from_seed(seed.as_ref())
}

/// Deterministically derive an X25519 key pair from a 32-byte secret scalar seed,
/// matching `src/lib/pq.ts` `x25519Keygen(seed)` (preserves raw seed bytes in `secret_key`).
pub fn x25519_keygen_from_seed(seed: &[u8]) -> Result<X25519KeyPair, CoreError> {
    let sk_raw = slice_to_zeroizing_array::<X25519_KEY_LEN>(seed, "x25519 seed")?;
    let static_secret = X25519StaticSecret::from(*sk_raw);
    let pk = X25519PublicKey::from(&static_secret);
    Ok(X25519KeyPair {
        public_key: pk.to_bytes(),
        secret_key: sk_raw,
    })
}

/// Compute an X25519 Diffie-Hellman shared secret, rejecting low-order / non-contributory peer keys.
pub fn x25519_shared(
    secret_key: &[u8],
    peer_public_key: &[u8],
) -> Result<Zeroizing<[u8; X25519_KEY_LEN]>, CoreError> {
    let sk_raw = slice_to_zeroizing_array::<X25519_KEY_LEN>(secret_key, "x25519 secret key")?;
    let pk_raw = slice_to_array::<X25519_KEY_LEN>(peer_public_key, "x25519 public key")?;
    let static_secret = X25519StaticSecret::from(*sk_raw);
    let peer_pk = X25519PublicKey::from(pk_raw);
    let shared = static_secret.diffie_hellman(&peer_pk);
    if !shared.was_contributory() {
        return Err(CoreError::InvalidKey(
            "x25519 shared secret is all-zero (low-order peer public key)".into(),
        ));
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}

// ---------- Hybrid KEM Combiner ----------

/// OpenPGP PQ-draft style hybrid KEM combiner with domain separation and length binding:
///
/// `SHA3-256(ss_mlkem || ss_x25519 || kem_ct || kem_pk || DOM_SEP || big_endian_u64(len(DOM_SEP)))`
///
/// Matches `hybridCombine` in `src/lib/pq.ts` byte-for-byte.
pub fn hybrid_combine(
    ss_mlkem: &[u8],
    ss_x25519: &[u8],
    kem_ct: &[u8],
    kem_pk: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    if ss_mlkem.len() != MLKEM768_SS_LEN {
        return Err(CoreError::InvalidLength {
            label: "ml-kem-768 shared secret",
            expected: MLKEM768_SS_LEN,
            actual: ss_mlkem.len(),
        });
    }
    if ss_x25519.len() != X25519_KEY_LEN {
        return Err(CoreError::InvalidLength {
            label: "x25519 shared secret",
            expected: X25519_KEY_LEN,
            actual: ss_x25519.len(),
        });
    }
    if kem_ct.len() != MLKEM768_CT_LEN {
        return Err(CoreError::InvalidLength {
            label: "ml-kem-768 ciphertext",
            expected: MLKEM768_CT_LEN,
            actual: kem_ct.len(),
        });
    }
    if kem_pk.len() != MLKEM768_PK_LEN {
        return Err(CoreError::InvalidLength {
            label: "ml-kem-768 public key",
            expected: MLKEM768_PK_LEN,
            actual: kem_pk.len(),
        });
    }

    let mut out = Zeroizing::new([0u8; 32]);
    let mut hasher = Sha3_256::new();
    hasher.update(ss_mlkem);
    hasher.update(ss_x25519);
    hasher.update(kem_ct);
    hasher.update(kem_pk);
    hasher.update(HYBRID_KEM_DOM_SEP);
    hasher.update((HYBRID_KEM_DOM_SEP.len() as u64).to_be_bytes());
    // Write directly into the Zeroizing output buffer (no intermediate digest copy);
    // `sha3` with feature `zeroize` wipes the sponge state on drop.
    hasher.finalize_into(out.as_mut().into());
    Ok(out)
}

// ---------- HKDF-SHA256 ----------

/// Derive key material with HKDF-SHA256, matching `deriveKey` in `src/lib/pq.ts`.
pub fn derive_key(
    ikm: &[u8],
    salt: &[u8],
    info: &str,
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    derive_key_bytes(ikm, salt, info.as_bytes(), length)
}

/// Derive key material with HKDF-SHA256 using raw byte `info`.
pub fn derive_key_bytes(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if length == 0 || length > HKDF_MAX_OUTPUT_LEN {
        return Err(CoreError::InvalidInput(format!(
            "HKDF output length must be in 1..={HKDF_MAX_OUTPUT_LEN}, got {length}"
        )));
    }
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new(vec![0u8; length]);
    hk.expand(info, &mut okm)
        .map_err(|_| CoreError::Crypto("HKDF-SHA256 expand failed".into()))?;
    Ok(okm)
}

// ---------- XChaCha20-Poly1305 AEAD ----------

/// Encrypt plaintext with XChaCha20-Poly1305 (32-byte key, 24-byte nonce, optional AAD).
pub fn aead_encrypt(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: Option<&[u8]>,
) -> Result<Vec<u8>, CoreError> {
    let key_arr = slice_to_zeroizing_array::<AEAD_KEY_LEN>(key, "aead key")?;
    let nonce_arr = slice_to_array::<AEAD_NONCE_LEN>(nonce, "aead nonce")?;
    let cipher = XChaCha20Poly1305::new(key_arr.as_ref().into());
    let xnonce = XNonce::from_slice(&nonce_arr);
    let payload = Payload {
        msg: plaintext,
        aad: aad.unwrap_or(&[]),
    };
    cipher
        .encrypt(xnonce, payload)
        .map_err(|_| CoreError::Crypto("XChaCha20-Poly1305 encryption failed".into()))
}

/// Decrypt and authenticate ciphertext with XChaCha20-Poly1305 (32-byte key, 24-byte nonce, optional AAD).
pub fn aead_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: Option<&[u8]>,
) -> Result<Vec<u8>, CoreError> {
    let key_arr = slice_to_zeroizing_array::<AEAD_KEY_LEN>(key, "aead key")?;
    let nonce_arr = slice_to_array::<AEAD_NONCE_LEN>(nonce, "aead nonce")?;
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(CoreError::AeadAuthFailed);
    }
    let cipher = XChaCha20Poly1305::new(key_arr.as_ref().into());
    let xnonce = XNonce::from_slice(&nonce_arr);
    let payload = Payload {
        msg: ciphertext,
        aad: aad.unwrap_or(&[]),
    };
    cipher
        .decrypt(xnonce, payload)
        .map_err(|_| CoreError::AeadAuthFailed)
}

// ---------- ML-DSA-65 (FIPS 204) ----------

/// ML-DSA-65 key pair (1952B public key, 4032B zeroizing secret key).
pub struct DsaKeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for DsaKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DsaKeyPair")
            .field("public_key_len", &self.public_key.len())
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

/// Generate a fresh random ML-DSA-65 key pair using the OS CSPRNG.
pub fn dsa_keygen() -> Result<DsaKeyPair, CoreError> {
    let (pk, sk) =
        ml_dsa_65::KG::try_keygen().map_err(|e| CoreError::Crypto(format!("ML-DSA-65 keygen: {e}")))?;
    let sk_arr = Zeroizing::new(sk.into_bytes());
    Ok(DsaKeyPair {
        public_key: pk.into_bytes().to_vec(),
        secret_key: Zeroizing::new(sk_arr.to_vec()),
    })
}

/// Deterministically generate an ML-DSA-65 key pair from a 32-byte seed,
/// matching `@noble/post-quantum` `ml_dsa65.keygen(seed)` byte-for-byte.
pub fn dsa_keygen_from_seed(seed: &[u8]) -> Result<DsaKeyPair, CoreError> {
    let xi = slice_to_zeroizing_array::<MLDSA65_SEED_LEN>(seed, "ml-dsa-65 seed")?;
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
    let sk_arr = Zeroizing::new(sk.into_bytes());
    Ok(DsaKeyPair {
        public_key: pk.into_bytes().to_vec(),
        secret_key: Zeroizing::new(sk_arr.to_vec()),
    })
}

/// Sign `message` with a 4032-byte ML-DSA-65 secret key (FIPS 204 Algorithm 2, empty context).
pub fn dsa_sign(secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, CoreError> {
    let sk_arr = slice_to_zeroizing_array::<MLDSA65_SK_LEN>(secret_key, "ml-dsa-65 secret key")?;
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_arr)
        .map_err(|e| CoreError::InvalidKey(format!("ML-DSA-65 secret key: {e}")))?;
    let sig = sk
        .try_sign(message, &[])
        .map_err(|e| CoreError::Crypto(format!("ML-DSA-65 sign: {e}")))?;
    Ok(sig.to_vec())
}

/// Verify a 3309-byte ML-DSA-65 signature (FIPS 204 Algorithm 3, empty context).
///
/// Returns `false` on any malformed key, wrong length, or invalid signature.
pub fn dsa_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; MLDSA65_PK_LEN]>::try_from(public_key) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; MLDSA65_SIG_LEN]>::try_from(signature) else {
        return false;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    pk.verify(message, &sig_arr, &[])
}

// ---------- Ed25519 (RFC 8032) ----------

/// Ed25519 key pair (32B public key, 32B zeroizing seed secret key).
pub struct Ed25519KeyPair {
    pub public_key: [u8; ED25519_KEY_LEN],
    pub secret_key: Zeroizing<[u8; ED25519_KEY_LEN]>,
}

impl fmt::Debug for Ed25519KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519KeyPair")
            .field("public_key_len", &self.public_key.len())
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

/// Generate a fresh random Ed25519 key pair.
pub fn ed25519_keygen() -> Result<Ed25519KeyPair, CoreError> {
    let seed = random_array::<ED25519_KEY_LEN>()?;
    ed25519_keygen_from_seed(seed.as_ref())
}

/// Deterministically derive an Ed25519 key pair from a 32-byte seed,
/// matching `@noble/curves` `ed25519.getPublicKey(seed)`.
pub fn ed25519_keygen_from_seed(seed: &[u8]) -> Result<Ed25519KeyPair, CoreError> {
    let sk_raw = slice_to_zeroizing_array::<ED25519_KEY_LEN>(seed, "ed25519 seed")?;
    let signing_key = EdSigningKey::from_bytes(&sk_raw);
    let pk = signing_key.verifying_key().to_bytes();
    Ok(Ed25519KeyPair {
        public_key: pk,
        secret_key: sk_raw,
    })
}

/// Sign `message` with a 32-byte Ed25519 secret seed (RFC 8032 deterministic Ed25519).
pub fn ed25519_sign(secret_key: &[u8], message: &[u8]) -> Result<[u8; ED25519_SIG_LEN], CoreError> {
    let sk_raw = slice_to_zeroizing_array::<ED25519_KEY_LEN>(secret_key, "ed25519 secret key")?;
    let signing_key = EdSigningKey::from_bytes(&sk_raw);
    Ok(signing_key.sign(message).to_bytes())
}

/// Reject non-canonical Ed25519 compressed point `y >= 2^255 - 19` (`p = 0x7fff...ffed` LE).
///
/// `ed25519_dalek::VerifyingKey::from_bytes` accepts ZIP-215 unreduced `y` coordinates; checking
/// `0 <= y < p` here aligns Rust byte-for-byte with TypeScript `ed25519Verify` in `src/lib/pq.ts`.
fn is_canonical_ed25519_y(bytes: &[u8; ED25519_KEY_LEN]) -> bool {
    let top_is_max = (bytes[31] & 0x7f) == 0x7f;
    let mid_all_ff = bytes[1..31].iter().all(|&b| b == 0xff);
    !(top_is_max && mid_all_ff && bytes[0] >= 0xed)
}

/// Verify a 64-byte Ed25519 signature under the unified **Pigeon Ed25519 Strict Profile**,
/// matching `ed25519Verify` in `src/lib/pq.ts` rule-for-rule:
/// 1. Exact lengths (`pk = 32B`, `sig = 64B`).
/// 2. Canonical compressed point encoding (`0 <= y < 2^255 - 19`, canonical sign bit) for both `A` and `R`.
/// 3. Canonical scalar (`0 <= S < L`).
/// 4. Rejection of all small-order (8-torsion) public keys `A` and commitment points `R`.
/// 5. Cofactorless verification equation `[S]B == R + [k]A` (rejects torsion-perturbed signatures).
pub fn ed25519_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; ED25519_KEY_LEN]>::try_from(public_key) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; ED25519_SIG_LEN]>::try_from(signature) else {
        return false;
    };
    if !is_canonical_ed25519_y(&pk_arr) {
        return false;
    }
    let Ok(vk) = EdVerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let sig = EdSignature::from_bytes(&sig_arr);
    // `verify_strict` enforces: 0 <= S < L, valid curve point R, !A.is_small_order(),
    // !R.is_small_order(), and canonical cofactorless `([S]B - [k]A).compress() == R_bytes`.
    vk.verify_strict(message, &sig).is_ok()
}

// ---------- Hashes ----------

/// Compute SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Compute SHA3-256 digest.
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mlkem768_roundtrip_and_implicit_rejection() {
        let kp = kem_keygen().unwrap();
        assert_eq!(kp.public_key.len(), 1184);
        assert_eq!(kp.secret_key.len(), 2400);
        let enc = kem_encapsulate(&kp.public_key).unwrap();
        assert_eq!(enc.ciphertext.len(), 1088);
        let ss = kem_decapsulate(&enc.ciphertext, &kp.secret_key).unwrap();
        assert_eq!(ss.as_ref(), enc.shared_secret.as_ref());

        // Different secret key must implicitly reject to a different shared secret
        let other = kem_keygen().unwrap();
        let bad = kem_decapsulate(&enc.ciphertext, &other.secret_key).unwrap();
        assert_ne!(bad.as_ref(), enc.shared_secret.as_ref());

        // Malformed lengths return errors, never panic
        assert!(kem_encapsulate(&[0u8; 10]).is_err());
        assert!(kem_decapsulate(&[0u8; 10], &kp.secret_key).is_err());
        assert!(kem_decapsulate(&enc.ciphertext, &[0u8; 10]).is_err());
    }

    #[test]
    fn x25519_roundtrip_and_low_order_rejection() {
        let a = x25519_keygen().unwrap();
        let b = x25519_keygen().unwrap();
        let ss_a = x25519_shared(a.secret_key.as_slice(), &b.public_key).unwrap();
        let ss_b = x25519_shared(b.secret_key.as_slice(), &a.public_key).unwrap();
        assert_eq!(ss_a.as_ref(), ss_b.as_ref());

        // All-zero low-order peer key must be rejected
        assert!(x25519_shared(a.secret_key.as_slice(), &[0u8; 32]).is_err());
    }

    #[test]
    fn hybrid_combiner_deterministic_and_sensitive() {
        let kem = kem_keygen().unwrap();
        let enc = kem_encapsulate(&kem.public_key).unwrap();
        let a = x25519_keygen().unwrap();
        let b = x25519_keygen().unwrap();
        let ss_x = x25519_shared(a.secret_key.as_slice(), &b.public_key).unwrap();

        let k1 = hybrid_combine(enc.shared_secret.as_slice(), ss_x.as_slice(), &enc.ciphertext, &kem.public_key).unwrap();
        let k2 = hybrid_combine(enc.shared_secret.as_slice(), ss_x.as_slice(), &enc.ciphertext, &kem.public_key).unwrap();
        assert_eq!(k1.as_ref(), k2.as_ref());

        let enc2 = kem_encapsulate(&kem.public_key).unwrap();
        let k3 = hybrid_combine(enc2.shared_secret.as_slice(), ss_x.as_slice(), &enc2.ciphertext, &kem.public_key).unwrap();
        assert_ne!(k1.as_ref(), k3.as_ref());
    }

    #[test]
    fn mldsa65_and_ed25519_sign_verify_and_tamper() {
        let msg = b"pigeon post-quantum dual signature";

        let dsa = dsa_keygen().unwrap();
        assert_eq!(dsa.public_key.len(), 1952);
        assert_eq!(dsa.secret_key.len(), 4032);
        let sig = dsa_sign(&dsa.secret_key, msg).unwrap();
        assert_eq!(sig.len(), 3309);
        assert!(dsa_verify(&dsa.public_key, msg, &sig));
        assert!(!dsa_verify(&dsa.public_key, b"tampered", &sig));
        assert!(!dsa_verify(&[0u8; 10], msg, &sig));

        let ed = ed25519_keygen().unwrap();
        let ed_sig = ed25519_sign(ed.secret_key.as_slice(), msg).unwrap();
        assert!(ed25519_verify(&ed.public_key, msg, &ed_sig));
        assert!(!ed25519_verify(&ed.public_key, b"tampered", &ed_sig));
        assert!(!ed25519_verify(&[0u8; 10], msg, &ed_sig));
    }

    #[test]
    fn aead_and_hkdf_roundtrip_and_tamper() {
        let ikm = [0x42u8; 32];
        let salt = b"pigeon-salt";
        let key = derive_key(&ikm, salt, "pigeon-info", 32).unwrap();
        let nonce = [0x07u8; 24];
        let aad = b"pigeon-aad";
        let ct = aead_encrypt(&key, &nonce, b"secret message", Some(aad)).unwrap();
        let pt = aead_decrypt(&key, &nonce, &ct, Some(aad)).unwrap();
        assert_eq!(pt, b"secret message");

        // Empty plaintext roundtrip
        let ct_empty = aead_encrypt(&key, &nonce, b"", None).unwrap();
        assert_eq!(ct_empty.len(), 16);
        assert_eq!(aead_decrypt(&key, &nonce, &ct_empty, None).unwrap(), b"");

        // Wrong AAD or bit flip fails
        assert!(aead_decrypt(&key, &nonce, &ct, Some(b"wrong-aad")).is_err());
        let mut flipped = ct.clone();
        flipped[0] ^= 0x01;
        assert!(aead_decrypt(&key, &nonce, &flipped, Some(aad)).is_err());

        // HKDF length bounds: 0 and 8161 fail; 1 and 8160 succeed
        assert!(derive_key(&ikm, salt, "pigeon-info", 0).is_err());
        assert_eq!(derive_key(&ikm, salt, "pigeon-info", 1).unwrap().len(), 1);
        assert_eq!(
            derive_key(&ikm, salt, "pigeon-info", HKDF_MAX_OUTPUT_LEN)
                .unwrap()
                .len(),
            HKDF_MAX_OUTPUT_LEN
        );
        assert!(derive_key(&ikm, salt, "pigeon-info", HKDF_MAX_OUTPUT_LEN + 1).is_err());
    }

    #[test]
    fn ed25519_strict_profile_rejects_small_order_non_canonical_and_torsion_edges() {
        let msg = b"ed25519 strict conformance";
        let kp = ed25519_keygen_from_seed(&[0x42u8; 32]).unwrap();
        let valid_sig = ed25519_sign(kp.secret_key.as_ref(), msg).unwrap();
        assert!(ed25519_verify(&kp.public_key, msg, &valid_sig));

        // 1) Small-order public key A = identity [1, 0, ..., 0] with R = identity, S = 0
        // (accepted under permissive ZIP-215 / cofactored verifiers, rejected here)
        let mut identity_pt = [0u8; 32];
        identity_pt[0] = 1;
        let mut forged_zero_sig = [0u8; 64];
        forged_zero_sig[0] = 1;
        assert!(!ed25519_verify(&identity_pt, msg, &forged_zero_sig));

        // 2) Small-order commitment R = identity with valid prime-order public key
        let mut small_r_sig = valid_sig;
        small_r_sig[..32].copy_from_slice(&identity_pt);
        assert!(!ed25519_verify(&kp.public_key, msg, &small_r_sig));

        // 3) Non-canonical scalar S = L (exact group order)
        let l_bytes: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut non_canon_s = valid_sig;
        non_canon_s[32..64].copy_from_slice(&l_bytes);
        assert!(!ed25519_verify(&kp.public_key, msg, &non_canon_s));

        // 4) Non-canonical y >= p public key (e.g. y = p + 1 = 0x7fff...ffee)
        let mut non_canon_pk = [0xffu8; 32];
        non_canon_pk[0] = 0xee;
        non_canon_pk[31] = 0x7f;
        assert!(!is_canonical_ed25519_y(&non_canon_pk));
        assert!(!ed25519_verify(&non_canon_pk, msg, &valid_sig));

        // 5) Mutated R and mutated S
        let mut bad_r = valid_sig;
        bad_r[0] ^= 0x01;
        assert!(!ed25519_verify(&kp.public_key, msg, &bad_r));
        let mut bad_s = valid_sig;
        bad_s[32] ^= 0x01;
        assert!(!ed25519_verify(&kp.public_key, msg, &bad_s));
    }
}
