//! Encrypted-at-rest-in-RAM custody (`RamSealedSecret`) in pure safe Rust.
//!
//! Protects unlocked session secrets (OpenPGP secret keys, PQ keyrings, local DEKs,
//! pending key material) from opportunistic heap inspection and accidental leakage by
//! keeping them encrypted with an ephemeral random `XChaCha20-Poly1305` key whose bytes
//! are XOR-split across `masked_key` and `mask`.
//!
//! Secrets are decrypted only inside the short-lived `open_with` closure into a local
//! `Zeroizing<Vec<u8>>` buffer that is unconditionally wiped before returning.

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use crate::pq::{aead_decrypt, aead_encrypt, random_array, AEAD_KEY_LEN, AEAD_NONCE_LEN};
use crate::CoreError;

/// Ephemerally encrypted in-RAM secret container using XOR-masked XChaCha20-Poly1305 custody.
///
/// - `masked_key` and `mask` are stored separately and combined only for the duration of a single
///   AEAD decrypt inside [`RamSealedSecret::open_with`].
/// - `aad` cryptographically binds the sealed blob to its session/purpose domain so cross-slot
///   substitution fails authentication.
/// - Implements redacted `Debug` and explicit `Drop` zeroization.
pub struct RamSealedSecret {
    masked_key: Zeroizing<[u8; AEAD_KEY_LEN]>,
    mask: Zeroizing<[u8; AEAD_KEY_LEN]>,
    nonce: [u8; AEAD_NONCE_LEN],
    aad: Vec<u8>,
    ciphertext: Zeroizing<Vec<u8>>,
}

impl RamSealedSecret {
    /// Seal `plaintext` under a freshly generated random XChaCha20-Poly1305 key and mask,
    /// bound to `aad`. The unmasked key is zeroized before returning.
    pub fn seal(plaintext: &[u8], aad: &[u8]) -> Result<Self, CoreError> {
        let key = random_array::<AEAD_KEY_LEN>()?;
        let mask = random_array::<AEAD_KEY_LEN>()?;
        let nonce_arr = random_array::<AEAD_NONCE_LEN>()?;
        let ciphertext = Zeroizing::new(aead_encrypt(
            key.as_slice(),
            nonce_arr.as_slice(),
            plaintext,
            Some(aad),
        )?);
        let mut masked_key = Zeroizing::new([0u8; AEAD_KEY_LEN]);
        for i in 0..AEAD_KEY_LEN {
            masked_key[i] = key[i] ^ mask[i];
        }
        let nonce = *nonce_arr;
        drop(key);
        drop(nonce_arr);
        Ok(Self {
            masked_key,
            mask,
            nonce,
            aad: aad.to_vec(),
            ciphertext,
        })
    }

    /// Decrypt the sealed secret into a local `Zeroizing<Vec<u8>>` for the duration of `f`,
    /// zeroizing the reconstructed key immediately after AEAD open and zeroizing the plaintext
    /// unconditionally when `f` returns or errors.
    pub fn open_with<T, F>(&self, f: F) -> Result<T, CoreError>
    where
        F: FnOnce(&[u8]) -> Result<T, CoreError>,
    {
        let mut key = Zeroizing::new([0u8; AEAD_KEY_LEN]);
        for i in 0..AEAD_KEY_LEN {
            key[i] = self.masked_key[i] ^ self.mask[i];
        }
        let plain = Zeroizing::new(aead_decrypt(
            key.as_slice(),
            &self.nonce,
            self.ciphertext.as_slice(),
            Some(&self.aad),
        )?);
        drop(key);
        f(plain.as_slice())
    }

    /// Length of the authenticated ciphertext in bytes (excluding plaintext exposure).
    pub fn ciphertext_len(&self) -> usize {
        self.ciphertext.len()
    }

    #[cfg(test)]
    pub(crate) fn ciphertext_bytes(&self) -> &[u8] {
        self.ciphertext.as_slice()
    }
}

impl Drop for RamSealedSecret {
    fn drop(&mut self) {
        self.masked_key.zeroize();
        self.mask.zeroize();
        self.nonce.zeroize();
        self.aad.zeroize();
        self.ciphertext.zeroize();
    }
}

impl fmt::Debug for RamSealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RamSealedSecret")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("aad_len", &self.aad.len())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ram_seal_roundtrip_hides_plaintext_and_redacts_debug() {
        let secret = b"TOP-SECRET-KEY-MATERIAL-99887766554433221100";
        let aad = b"pigeon/ram-seal/test/v1";
        let sealed = RamSealedSecret::seal(secret, aad).unwrap();

        // Ciphertext must never contain plaintext substrings
        assert!(!sealed
            .ciphertext_bytes()
            .windows(12)
            .any(|w| secret.windows(12).any(|s| w == s)));

        // Debug output must never leak secret bytes
        let dbg = format!("{sealed:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("TOP-SECRET"));

        // Re-sealing the same plaintext produces distinct ciphertext and nonce
        let sealed2 = RamSealedSecret::seal(secret, aad).unwrap();
        assert_ne!(sealed.ciphertext_bytes(), sealed2.ciphertext_bytes());
        assert_ne!(sealed.nonce, sealed2.nonce);

        // open_with yields exact plaintext
        let len = sealed
            .open_with(|plain| {
                assert_eq!(plain, secret);
                Ok(plain.len())
            })
            .unwrap();
        assert_eq!(len, secret.len());
    }

    #[test]
    fn ram_seal_rejects_tampered_aad_ciphertext_and_mask() {
        let secret = b"sensitive-private-scalar-bytes";
        let aad = b"pigeon/ram-seal/aad-a";

        // Tampered AAD fails authentication
        let mut bad_aad = RamSealedSecret::seal(secret, aad).unwrap();
        bad_aad.aad = b"pigeon/ram-seal/aad-b".to_vec();
        assert!(matches!(
            bad_aad.open_with(|_| Ok(())),
            Err(CoreError::AeadAuthFailed)
        ));

        // Tampered ciphertext fails authentication
        let mut bad_ct = RamSealedSecret::seal(secret, aad).unwrap();
        bad_ct.ciphertext[0] ^= 0x80;
        assert!(matches!(
            bad_ct.open_with(|_| Ok(())),
            Err(CoreError::AeadAuthFailed)
        ));

        // Tampered mask fails authentication
        let mut bad_mask = RamSealedSecret::seal(secret, aad).unwrap();
        bad_mask.mask[0] ^= 0x01;
        assert!(matches!(
            bad_mask.open_with(|_| Ok(())),
            Err(CoreError::AeadAuthFailed)
        ));

        // Closure error propagates cleanly
        let good = RamSealedSecret::seal(secret, aad).unwrap();
        let err = good.open_with(|_| Err::<(), CoreError>(CoreError::InvalidInput("boom".into())));
        assert!(matches!(err, Err(CoreError::InvalidInput(_))));
    }

    #[test]
    fn ram_seal_zeroizes_fields_on_manual_clear_and_drop() {
        let mut sealed = RamSealedSecret::seal(b"secret-payload-for-zeroize", b"aad-zero").unwrap();
        assert!(sealed.masked_key.iter().any(|&b| b != 0) || sealed.mask.iter().any(|&b| b != 0));
        assert!(!sealed.ciphertext.is_empty());

        // Exercise the same zeroize sequence used in Drop
        sealed.masked_key.zeroize();
        sealed.mask.zeroize();
        sealed.nonce.zeroize();
        sealed.aad.zeroize();
        sealed.ciphertext.zeroize();

        assert!(sealed.masked_key.iter().all(|&b| b == 0));
        assert!(sealed.mask.iter().all(|&b| b == 0));
        assert!(sealed.nonce.iter().all(|&b| b == 0));
        assert!(sealed.aad.is_empty());
        assert!(sealed.ciphertext.is_empty());
    }
}
