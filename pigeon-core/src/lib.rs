//! Pure-Rust cryptography and protocol core for Pigeon (`pigeon-core`).
//!
//! Designed with zero Tauri, UI, async runtime, or C/OpenSSL dependencies so the
//! same crate can power desktop, mobile (Android/iOS/HarmonyOS), CLI/FFI, and
//! `wasm32` builds with byte-for-byte wire compatibility against the TypeScript
//! reference implementation.

#![forbid(unsafe_code)]

pub mod bundle;
pub mod canonical_json;
pub mod crc32;
pub mod envelope;
pub mod file_v1;
pub mod kdf;
pub mod local_crypto;
pub mod pgp;
pub mod pq;
pub mod pq_session;
pub mod ram_seal;
pub mod seal;

use thiserror::Error;

/// Unified error type returned by all fallible operations in `pigeon-core`.
///
/// No function in this crate panics on malformed or untrusted input.
#[derive(Debug, Error)]
pub enum CoreError {
    /// OS or platform CSPRNG failed to supply entropy.
    #[error("random number generator failure: {0}")]
    Rng(String),

    /// Input key, seed, nonce, ciphertext, or signature has an unexpected length.
    #[error("invalid {label} length: expected {expected}, got {actual}")]
    InvalidLength {
        label: &'static str,
        expected: usize,
        actual: usize,
    },

    /// Cryptographic key material is malformed or failed mathematical validation.
    #[error("invalid cryptographic key: {0}")]
    InvalidKey(String),

    /// Cryptographic primitive operation failed (signing, encapsulation, KDF, etc.).
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    /// Authenticated encryption / decryption tag verification failed.
    #[error("AEAD authentication failed")]
    AeadAuthFailed,

    /// Base64 decoding failed or input was non-canonical.
    #[error("invalid base64 encoding: {0}")]
    InvalidBase64(String),

    /// Input parameter violated a safety or protocol bound.
    #[error("invalid argument: {0}")]
    InvalidInput(String),

    /// Local at-rest encryption key (DEK) is missing, wrong size, or zeroized.
    #[error("local crypto unavailable: {0}")]
    LocalCryptoUnavailable(String),

    /// Local encrypted string, PGA2/PGA1 attachment frame, or file container failed integrity checks.
    #[error("integrity verification failed: {0}")]
    Integrity(String),

    /// Envelope or network block budget was exceeded.
    #[error("envelope limit exceeded: {0}")]
    EnvelopeLimitExceeded(String),

    /// PQ keyring JSON, wrapper parameters, Base64, or keypair self-test failed (distinct from wrong passphrase).
    #[error("keyring corrupted: {0}")]
    KeyringCorrupted(String),

    /// PQ keyring AEAD authentication failed due to missing or incorrect passphrase.
    #[error("keyring passphrase mismatch: {0}")]
    KeyringPassphraseMismatch(String),

    /// Underlying I/O error when streaming from a reader.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
