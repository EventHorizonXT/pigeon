//! Rust-resident post-quantum keyring (`PqKeyring`) and local at-rest DEK (`localDek`)
//! session isolation store (`PqSessionStore`).
//!
//! Designed with zero Tauri/Tokio/UI/C dependencies (`#![forbid(unsafe_code)]`, Rust 1.85 MSRV,
//! `wasm32`-compatible) and enforces every Phase 3 session-isolation invariant:
//! - Zero PQ secret keys (`edSk`, `mldsaSk`, `kem.sk`, `kem.xSk`) or `localDek` bytes ever leave
//!   Rust memory across IPC; callers receive only non-secret [`PqPublicMeta`] and opaque handles
//!   (`__PIGEON_PQ_HANDLE__:<id>`).
//! - Synchronized monotonic `(renderer_id, lock_gen, min_valid_gen)` fencing with `PgpSessionStore`,
//!   exact single-step `pq_session_rev`, monotonic `stage_seq`, `commit_token` surgical revocation,
//!   client-known `request_id` stage cancellation, and synchronous `PendingPqIssuanceReservation` /
//!   `StagePqReservation` slots.
//! - Active-session and staged-handle crypto operations clone an `Arc` snapshot, run outside the
//!   internal mutex, and re-verify live session state BEFORE returning any plaintext, signature,
//!   ciphertext, or encrypted backup.
//! - Every stored `PqKeyring`, `local_dek`, pending protected JSON, and passphrase scratch buffer
//!   is explicitly zeroized on drop, lock, reload, discard, or reset.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::bundle::{
    build_bundle, create_keyring, derive_local_dek_from_keyring, earliest_retiring_expiry_ms,
    has_expired_retiring_epochs, is_keyring_encrypted, issue_cert, issue_revocation,
    keyring_fingerprint, keyring_identity_anchor, keyring_sign_keys, protect_keyring,
    prune_expired_retiring_epochs, rotate_keyring, stored_retiring_epoch_count, unprotect_keyring,
    BundleSource, BundleV2, Cert, CertRole, IssueCertOptions, PqKeyring, Revocation, SignContext,
};
use crate::local_crypto::{
    decrypt_local_attachment_chunk_detailed, decrypt_local_string, encrypt_local_attachment_chunk,
    encrypt_local_string, DecryptChunkOptions, LocalAttachmentFormat,
};
use crate::pgp::{decode_strict_b64_bounded, encode_b64};
use crate::pq::random_array;
use crate::ram_seal::RamSealedSecret;
use crate::seal::{
    open_seal_v2, seal_v2, OpenSealOptions, SealContext, SealRecipientInput, SealV2, SealV2Options,
};
use crate::CoreError;

/// Opaque prefix for Rust-resident pending protected PQ keyring handles (never contains raw secrets).
pub const PENDING_PQ_HANDLE_PREFIX: &str = "__PIGEON_PQ_HANDLE__:";
/// Non-secret sentinel representing the identity PQ keyring persisted in local native SQLite.
pub const STORED_PQ_SENTINEL: &str = "__PIGEON_PQ_STORED__";
/// Maximum concurrent uncommitted staged PQ handles (including in-flight unprotects).
pub const MAX_STAGED_PQ_KEYS: usize = 32;
/// Maximum concurrent pending protected PQ keyring handles.
pub const MAX_PENDING_PQ_KEYS: usize = 64;
/// Maximum UTF-8 byte length of a single locally encrypted/decrypted string (16 MiB).
pub const MAX_LOCAL_STRING_BYTES: usize = 16 * 1024 * 1024;
/// Maximum items in a single batch local string encrypt/decrypt call.
pub const MAX_LOCAL_BATCH_ITEMS: usize = 4096;
/// Maximum aggregate UTF-8 byte length across a single batch local string call (32 MiB).
pub const MAX_LOCAL_BATCH_TOTAL_BYTES: usize = 32 * 1024 * 1024;
/// Maximum UTF-8 plaintext byte length accepted by `seal_v2_with_active` (24 MiB).
pub const MAX_SEAL_PLAINTEXT_BYTES: usize = 24 * 1024 * 1024;
/// Maximum recipient count accepted by `seal_v2_with_active`.
pub const MAX_SEAL_RECIPIENTS: usize = 256;
/// Maximum single local attachment chunk payload/frame byte length (4 MiB).
pub const MAX_LOCAL_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Minimum Unicode scalar count for backup passphrase when exporting a protected PQ keyring.
pub const MIN_BACKUP_PASSPHRASE_CHARS: usize = 6;

/// Rust-owned `PqKeyring` wrapper that zeroizes all secret and key fields on drop and redacts `Debug`.
pub struct OwnedPqKeyring {
    inner: PqKeyring,
}

impl OwnedPqKeyring {
    /// Wrap a validated [`PqKeyring`] so it is guaranteed to zeroize on drop.
    pub fn new(inner: PqKeyring) -> Self {
        Self { inner }
    }

    /// Borrow the underlying [`PqKeyring`] strictly inside Rust.
    pub fn as_keyring(&self) -> &PqKeyring {
        &self.inner
    }
}

impl Drop for OwnedPqKeyring {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for OwnedPqKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedPqKeyring")
            .field("pq_fpr", &keyring_fingerprint(&self.inner))
            .field("gen", &self.inner.gen.unwrap_or(1))
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

/// Non-secret public PQ identity metadata safe to expose to the UI/WebView.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PqPublicMeta {
    pub pq_fpr: String,
    pub pq_anchor: String,
    pub gen: u32,
    pub ed_pk: String,
    pub mldsa_pk: String,
    pub kem_pk: String,
    pub x_pk: String,
    pub created_at: i64,
    pub kem_created_at: i64,
    pub earliest_retiring_expiry_ms: i64,
    pub retiring_count: u32,
}

impl PqPublicMeta {
    /// Extract non-secret public metadata from a [`PqKeyring`].
    pub fn from_keyring(kr: &PqKeyring) -> Self {
        Self {
            pq_fpr: keyring_fingerprint(kr),
            pq_anchor: keyring_identity_anchor(kr),
            gen: kr.gen.unwrap_or(1),
            ed_pk: kr.ed_pk.clone(),
            mldsa_pk: kr.mldsa_pk.clone(),
            kem_pk: kr.kem.pk.clone(),
            x_pk: kr.kem.x_pk.clone(),
            created_at: kr.created_at,
            kem_created_at: kr.kem.created_at,
            earliest_retiring_expiry_ms: earliest_retiring_expiry_ms(kr),
            retiring_count: stored_retiring_epoch_count(kr),
        }
    }
}

/// Strictly tagged PQ keyring unlock/reprotect outcome preventing conflation between wrong
/// passphrase and corrupted records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PqUnlockOutcome<T> {
    Ok { value: T },
    PassphraseMismatch { reason: String },
    Corrupted { reason: String },
}

/// Result of creating or re-protecting a PQ keyring inside Rust (opaque handle + public metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PqCreateResult {
    pub pending_pq_handle: String,
    pub meta: PqPublicMeta,
}

/// Result of staging an unprotected PQ keyring inside [`PqSessionStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PqStageResult {
    pub handle_id: String,
    pub meta: PqPublicMeta,
    pub lock_gen: u64,
    pub stage_seq: u64,
    pub was_legacy_plaintext: bool,
}

/// Result of committing a staged PQ keyring handle into the active Rust session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PqCommitResult {
    pub meta: PqPublicMeta,
    pub pq_session_rev: u64,
}

/// Result of atomically staging a KEM epoch rotation (both pending DB handle and staged live handle).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PqRotateStageResult {
    pub pending_pq_handle: String,
    pub handle_id: String,
    pub meta: PqPublicMeta,
    pub lock_gen: u64,
    pub stage_seq: u64,
}

/// Non-secret live session status snapshot of [`PqSessionStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PqSessionStatus {
    pub unlocked: bool,
    pub meta: Option<PqPublicMeta>,
    pub min_valid_gen: u64,
    pub pq_session_rev: u64,
    pub staged_count: usize,
    pub pending_key_count: usize,
}

/// Batch item for [`PqSessionStore::local_encrypt_strings_batch`].
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalEncryptBatchItem {
    pub plain: String,
    pub aad_scope: String,
}

impl fmt::Debug for LocalEncryptBatchItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalEncryptBatchItem")
            .field("plain_len", &self.plain.len())
            .field("plain", &"[REDACTED]")
            .field("aad_scope", &self.aad_scope)
            .finish()
    }
}

/// Batch item for [`PqSessionStore::local_decrypt_strings_batch`].
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalDecryptBatchItem {
    pub stored: String,
    pub aad_scope: String,
    #[serde(default = "default_true")]
    pub allow_legacy_plaintext: bool,
}

fn default_true() -> bool {
    true
}

/// Result of decrypting a single local attachment chunk frame (redacted `Debug`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalDecryptChunkWireResult {
    pub plain_b64: String,
    pub format: String,
    pub is_final: bool,
    pub total_chunks: u32,
}

impl fmt::Debug for LocalDecryptChunkWireResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalDecryptChunkWireResult")
            .field("plain_b64_len", &self.plain_b64.len())
            .field("plain_b64", &"[REDACTED]")
            .field("format", &self.format)
            .field("is_final", &self.is_final)
            .field("total_chunks", &self.total_chunks)
            .finish()
    }
}

/// Owned recipient descriptor for IPC/FFI `seal_v2` calls.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealRecipientWireInput {
    pub fpr: String,
    pub bundle: BundleV2,
}

/// Owned options for IPC/FFI `open_seal_v2` calls.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenSealWireOptions {
    pub now_ms: i64,
    #[serde(default)]
    pub expected_from: Option<String>,
    #[serde(default)]
    pub expected_room_id: Option<String>,
    #[serde(default)]
    pub expected_msg_id: Option<String>,
    #[serde(default)]
    pub current_sender_bundle_gen: Option<u32>,
    #[serde(default)]
    pub require_recipients: bool,
}

/// Wire-serializable result of `open_seal_v2` with redacted `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealOpenWireResult {
    pub text: String,
    pub ts: i64,
    pub sig_ok: bool,
    pub via_retiring_key: bool,
    pub bundle_updated: bool,
    pub sb_authentic: bool,
    pub context_ok: bool,
    pub ctx: Option<SealContext>,
}

impl fmt::Debug for SealOpenWireResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealOpenWireResult")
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

/// Options for signing an organization certificate via [`PqSessionStore::sign_cert_with_active`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignCertRequest {
    pub issuer_fpr: String,
    pub org: String,
    pub subject: String,
    pub subject_pq: String,
    pub role: CertRole,
    #[serde(default)]
    pub days: Option<u32>,
    pub now_ms: i64,
}

/// Options for building a BundleV2 via [`PqSessionStore::build_bundle_with_session`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildBundleRequest {
    pub pgp_public: String,
    #[serde(default)]
    pub pgp_fpr: Option<String>,
    #[serde(default)]
    pub pgp_sig: Option<String>,
    #[serde(default)]
    pub gen: Option<u32>,
    #[serde(default)]
    pub certs: Vec<Cert>,
    #[serde(default)]
    pub revocations: Vec<Revocation>,
}

#[derive(Serialize, Deserialize)]
struct SealedPqPayload {
    keyring: PqKeyring,
    local_dek: [u8; 32],
}

impl Drop for SealedPqPayload {
    fn drop(&mut self) {
        self.keyring.zeroize();
        self.local_dek.zeroize();
    }
}

fn pq_ram_seal_aad(scope: &str, renderer_id: &str, lock_gen: u64, pq_fpr: &str) -> Vec<u8> {
    format!("pigeon/ram-seal/pq/{scope}/v1:{renderer_id}:{lock_gen}:{pq_fpr}").into_bytes()
}

fn seal_pq_material(
    keyring: OwnedPqKeyring,
    local_dek: Zeroizing<[u8; 32]>,
    renderer_id: &str,
    lock_gen: u64,
    pq_fpr: &str,
) -> Result<Arc<RamSealedSecret>, CoreError> {
    let payload = SealedPqPayload {
        keyring: keyring.as_keyring().clone(),
        local_dek: *local_dek,
    };
    drop(keyring);
    drop(local_dek);
    let raw = Zeroizing::new(
        serde_json::to_vec(&payload)
            .map_err(|e| CoreError::Crypto(format!("serialize RAM-sealed PQ payload: {e}")))?,
    );
    drop(payload);
    let aad = pq_ram_seal_aad("session", renderer_id, lock_gen, pq_fpr);
    let sealed = RamSealedSecret::seal(raw.as_slice(), &aad)?;
    drop(raw);
    Ok(Arc::new(sealed))
}

fn open_pq_material<T, F>(sealed: &RamSealedSecret, f: F) -> Result<T, CoreError>
where
    F: FnOnce(&PqKeyring, &[u8; 32]) -> Result<T, CoreError>,
{
    sealed.open_with(|plain| {
        let payload: SealedPqPayload = serde_json::from_slice(plain)
            .map_err(|e| CoreError::Crypto(format!("deserialize RAM-sealed PQ payload: {e}")))?;
        f(&payload.keyring, &payload.local_dek)
    })
}

struct ActivePqEntry {
    sealed: Arc<RamSealedSecret>,
    meta: PqPublicMeta,
    renderer_id: String,
    lock_gen: u64,
    stage_seq: u64,
    session_rev: u64,
    commit_token: String,
}

struct StagedPqEntry {
    sealed: Arc<RamSealedSecret>,
    meta: PqPublicMeta,
    renderer_id: String,
    lock_gen: u64,
    stage_seq: u64,
    request_id: String,
}

struct PendingPqEntry {
    sealed_json: Arc<RamSealedSecret>,
    renderer_id: String,
    lock_gen: u64,
}

impl PendingPqEntry {
    fn seal(
        stored_json: Zeroizing<String>,
        renderer_id: &str,
        lock_gen: u64,
    ) -> Result<Self, CoreError> {
        let aad = pq_ram_seal_aad("pending", renderer_id, lock_gen, "json");
        let sealed = RamSealedSecret::seal(stored_json.as_bytes(), &aad)?;
        drop(stored_json);
        Ok(Self {
            sealed_json: Arc::new(sealed),
            renderer_id: renderer_id.to_string(),
            lock_gen,
        })
    }

    fn open_json(&self) -> Result<Zeroizing<String>, CoreError> {
        self.sealed_json.open_with(|plain| {
            let s = std::str::from_utf8(plain)
                .map_err(|_| CoreError::Crypto("unsealed pending PQ JSON UTF-8 error".into()))?;
            Ok(Zeroizing::new(s.to_string()))
        })
    }
}

struct PqSessionInner {
    active_renderer_id: Option<String>,
    min_valid_gen: u64,
    max_seen_gen: u64,
    session_rev: u64,
    next_stage_seq: u64,
    in_flight_stages: usize,
    in_flight_pending: usize,
    in_flight_stage_requests: BTreeSet<(String, String)>,
    cancelled_stage_requests: BTreeSet<(String, String)>,
    active: Option<ActivePqEntry>,
    staged: HashMap<String, StagedPqEntry>,
    pending_keys: HashMap<String, PendingPqEntry>,
}

/// Synchronous pending PQ handle issuance reservation checked both before and after crypto work.
pub struct PendingPqIssuanceReservation {
    store: Arc<PqSessionStore>,
    renderer_id: String,
    lock_gen: u64,
    finished: bool,
}

impl PendingPqIssuanceReservation {
    /// Atomically commit `stored_json` into `pending_keys` ONLY if `(renderer_id, lock_gen)` is still live.
    pub fn commit(mut self, stored_json: Zeroizing<String>) -> Result<String, CoreError> {
        let rand_id: [u8; 16] = *random_array()?;
        let token = format!("{PENDING_PQ_HANDLE_PREFIX}{}", hex::encode(rand_id));
        let pending_entry = PendingPqEntry::seal(stored_json, &self.renderer_id, self.lock_gen)?;
        let mut guard = self.store.lock_inner()?;
        if !self.finished {
            self.finished = true;
            guard.in_flight_pending = guard.in_flight_pending.saturating_sub(1);
        }
        PqSessionStore::ensure_active_renderer(&guard, &self.renderer_id)?;
        if self.lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput(
                "会话锁定代次已过期，已丢弃待提交 PQ 密钥环句柄".into(),
            ));
        }
        if guard.pending_keys.len() >= MAX_PENDING_PQ_KEYS {
            return Err(CoreError::InvalidInput(
                "待提交 PQ 密钥环句柄数量已达上限".into(),
            ));
        }
        guard.max_seen_gen = guard.max_seen_gen.max(self.lock_gen);
        guard.pending_keys.insert(token.clone(), pending_entry);
        Ok(token)
    }
}

impl Drop for PendingPqIssuanceReservation {
    fn drop(&mut self) {
        if !self.finished {
            self.finished = true;
            if let Ok(mut guard) = self.store.inner.lock() {
                guard.in_flight_pending = guard.in_flight_pending.saturating_sub(1);
            }
        }
    }
}

/// Synchronous stage unprotect reservation bound to `(renderer_id, lock_gen, request_id)`.
pub struct StagePqReservation {
    store: Arc<PqSessionStore>,
    renderer_id: String,
    lock_gen: u64,
    request_id: String,
    finished: bool,
}

impl StagePqReservation {
    /// Complete a successful unprotect and insert into `staged` (RAM-sealed) ONLY if still live and not cancelled.
    pub fn finish_ok(
        mut self,
        keyring: OwnedPqKeyring,
        local_dek: Zeroizing<[u8; 32]>,
        was_legacy_plaintext: bool,
    ) -> Result<PqStageResult, CoreError> {
        let rand_id: [u8; 16] = *random_array()?;
        let handle_id = format!("pq_s_{}", hex::encode(rand_id));
        let meta = PqPublicMeta::from_keyring(keyring.as_keyring());
        let sealed = seal_pq_material(
            keyring,
            local_dek,
            &self.renderer_id,
            self.lock_gen,
            &meta.pq_fpr,
        )?;
        let mut guard = self.store.lock_inner()?;
        let req_key = (self.renderer_id.clone(), self.request_id.clone());
        if !self.finished {
            self.finished = true;
            guard.in_flight_stages = guard.in_flight_stages.saturating_sub(1);
            guard.in_flight_stage_requests.remove(&req_key);
        }

        if guard.cancelled_stage_requests.remove(&req_key) {
            return Err(CoreError::InvalidInput(
                "PQ 密钥环解封请求已被取消，暂存句柄已释放".into(),
            ));
        }
        PqSessionStore::ensure_active_renderer(&guard, &self.renderer_id)?;
        if self.lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput(
                "PQ 密钥环解封期间会话已被锁定，暂存句柄已释放".into(),
            ));
        }
        if guard.staged.len() >= MAX_STAGED_PQ_KEYS {
            return Err(CoreError::InvalidInput(
                "待提交 PQ 暂存句柄数量已达上限".into(),
            ));
        }
        guard.max_seen_gen = guard.max_seen_gen.max(self.lock_gen);
        let stage_seq = guard.next_stage_seq;
        guard.next_stage_seq = guard.next_stage_seq.saturating_add(1);
        guard.staged.insert(
            handle_id.clone(),
            StagedPqEntry {
                sealed,
                meta: meta.clone(),
                renderer_id: self.renderer_id.clone(),
                lock_gen: self.lock_gen,
                stage_seq,
                request_id: self.request_id.clone(),
            },
        );
        Ok(PqStageResult {
            handle_id,
            meta,
            lock_gen: self.lock_gen,
            stage_seq,
            was_legacy_plaintext,
        })
    }
}

impl Drop for StagePqReservation {
    fn drop(&mut self) {
        if !self.finished {
            self.finished = true;
            if let Ok(mut guard) = self.store.inner.lock() {
                guard.in_flight_stages = guard.in_flight_stages.saturating_sub(1);
                let key = (self.renderer_id.clone(), self.request_id.clone());
                guard.in_flight_stage_requests.remove(&key);
                guard.cancelled_stage_requests.remove(&key);
            }
        }
    }
}

/// Race-free, monotonic-generation Rust-resident store holding unlocked [`PqKeyring`], derived
/// 32-byte `localDek`, and pending protected PQ keyrings behind opaque handles.
pub struct PqSessionStore {
    inner: Mutex<PqSessionInner>,
}

impl Default for PqSessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PqSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.inner.lock() {
            Ok(guard) => f
                .debug_struct("PqSessionStore")
                .field("unlocked", &guard.active.is_some())
                .field("min_valid_gen", &guard.min_valid_gen)
                .field("pq_session_rev", &guard.session_rev)
                .field("staged_count", &guard.staged.len())
                .field("pending_key_count", &guard.pending_keys.len())
                .finish(),
            Err(_) => f
                .debug_struct("PqSessionStore")
                .field("state", &"<poisoned>")
                .finish(),
        }
    }
}

enum SessionTarget<'a> {
    Active(u64),
    Staged(&'a str),
}

impl PqSessionStore {
    /// Create a new locked, empty [`PqSessionStore`].
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(PqSessionInner {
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

    fn lock_inner(&self) -> Result<std::sync::MutexGuard<'_, PqSessionInner>, CoreError> {
        self.inner
            .lock()
            .map_err(|_| CoreError::LocalCryptoUnavailable("PQ 会话存储锁异常".into()))
    }

    fn ensure_active_renderer(guard: &PqSessionInner, renderer_id: &str) -> Result<(), CoreError> {
        if renderer_id.is_empty() || guard.active_renderer_id.as_deref() != Some(renderer_id) {
            return Err(CoreError::InvalidInput(
                "渲染进程会话标识无效或已过期，请重新初始化会话".into(),
            ));
        }
        Ok(())
    }

    /// Synchronize session initialization with `PgpSessionStore`, retiring prior active/staged/pending PQ material.
    pub fn sync_init_session(&self, renderer_id: &str, floor: u64) -> Result<u64, CoreError> {
        if renderer_id.is_empty() || floor == 0 {
            return Err(CoreError::InvalidInput("无效的会话初始化参数".into()));
        }
        let mut guard = self.lock_inner()?;
        guard.min_valid_gen = guard.min_valid_gen.max(floor);
        guard.max_seen_gen = guard.max_seen_gen.max(guard.min_valid_gen);
        guard.session_rev = guard.session_rev.saturating_add(1);
        guard.active = None;
        guard.staged.clear();
        guard.pending_keys.clear();
        guard.cancelled_stage_requests.clear();
        guard.active_renderer_id = Some(renderer_id.to_string());
        Ok(guard.session_rev)
    }

    /// Synchronize lock with `PgpSessionStore`, immediately zeroizing active/staged/pending PQ material & `localDek`.
    pub fn sync_lock(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        floor: u64,
    ) -> Result<u64, CoreError> {
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        let next_floor = guard.min_valid_gen.max(floor).max(lock_gen);
        guard.min_valid_gen = next_floor;
        guard.max_seen_gen = guard.max_seen_gen.max(next_floor);
        guard.session_rev = guard.session_rev.saturating_add(1);
        guard.active = None;
        guard.staged.clear();
        guard.pending_keys.clear();
        guard.cancelled_stage_requests.clear();
        Ok(guard.session_rev)
    }

    /// Unconditionally lock & zeroize all PQ material and advance floor (used by `wipe_all` / `secure_shred_all`).
    pub fn sync_lock_all_now(&self, floor: u64) -> Result<u64, CoreError> {
        let mut guard = self.lock_inner()?;
        let next_floor = guard
            .min_valid_gen
            .max(guard.max_seen_gen)
            .max(floor);
        guard.min_valid_gen = next_floor;
        guard.max_seen_gen = next_floor;
        guard.session_rev = guard.session_rev.saturating_add(1);
        guard.active = None;
        guard.staged.clear();
        guard.pending_keys.clear();
        guard.cancelled_stage_requests.clear();
        Ok(guard.session_rev)
    }

    /// Read non-secret session status snapshot.
    pub fn session_status(&self) -> Result<PqSessionStatus, CoreError> {
        let guard = self.lock_inner()?;
        Ok(PqSessionStatus {
            unlocked: guard.active.is_some(),
            meta: guard.active.as_ref().map(|a| a.meta.clone()),
            min_valid_gen: guard.min_valid_gen,
            pq_session_rev: guard.session_rev,
            staged_count: guard.staged.len(),
            pending_key_count: guard.pending_keys.len(),
        })
    }

    /// Verify that `renderer_id` is active and `lock_gen >= min_valid_gen`.
    pub fn verify_renderer_and_gen(
        &self,
        renderer_id: &str,
        lock_gen: u64,
    ) -> Result<(), CoreError> {
        let guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput("会话锁定代次已过期，操作已拒绝".into()));
        }
        Ok(())
    }

    /// Synchronously reserve a pending PQ handle slot before running keygen/reprotect/rotation.
    pub fn begin_pending_issuance(
        self: &Arc<Self>,
        renderer_id: &str,
        lock_gen: u64,
    ) -> Result<PendingPqIssuanceReservation, CoreError> {
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput(
                "会话锁定代次已过期，已中止 PQ 密钥句柄签发".into(),
            ));
        }
        if guard.pending_keys.len().saturating_add(guard.in_flight_pending) >= MAX_PENDING_PQ_KEYS {
            return Err(CoreError::InvalidInput(
                "待提交 PQ 密钥环句柄数量已达上限".into(),
            ));
        }
        guard.max_seen_gen = guard.max_seen_gen.max(lock_gen);
        guard.in_flight_pending = guard.in_flight_pending.saturating_add(1);
        Ok(PendingPqIssuanceReservation {
            store: Arc::clone(self),
            renderer_id: renderer_id.to_string(),
            lock_gen,
            finished: false,
        })
    }

    /// Resolve a pending PQ handle belonging to `(renderer_id, lock_gen)`.
    pub fn get_pending_pq(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        token: &str,
    ) -> Result<Zeroizing<String>, CoreError> {
        let guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput("会话已锁定，待提交 PQ 句柄已失效".into()));
        }
        let entry = guard
            .pending_keys
            .get(token)
            .ok_or_else(|| CoreError::InvalidInput("待提交 PQ 句柄不存在或已释放".into()))?;
        if entry.renderer_id != renderer_id || entry.lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput("待提交 PQ 句柄不属于当前有效会话".into()));
        }
        entry.open_json()
    }

    /// Resolve a pending PQ handle for the currently active renderer (used by DB write commands).
    pub fn resolve_pending_pq_for_active_renderer(
        &self,
        token: &str,
        expected_renderer_id: Option<&str>,
        expected_lock_gen: Option<u64>,
    ) -> Result<Zeroizing<String>, CoreError> {
        let guard = self.lock_inner()?;
        let active_rid = guard
            .active_renderer_id
            .as_deref()
            .ok_or_else(|| CoreError::InvalidInput("尚未初始化原生会话，无法解析 PQ 句柄".into()))?;
        if let Some(exp_rid) = expected_renderer_id {
            if exp_rid.is_empty() || exp_rid != active_rid {
                return Err(CoreError::InvalidInput(
                    "渲染进程会话标识无效或已过期，拒绝解析待提交 PQ 句柄".into(),
                ));
            }
        }
        if let Some(exp_gen) = expected_lock_gen {
            if exp_gen < guard.min_valid_gen {
                return Err(CoreError::InvalidInput(
                    "会话锁定代次已过期，拒绝解析待提交 PQ 句柄".into(),
                ));
            }
        }
        let entry = guard
            .pending_keys
            .get(token)
            .ok_or_else(|| CoreError::InvalidInput("待提交 PQ 句柄不存在或已释放".into()))?;
        if entry.renderer_id != active_rid || entry.lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput("待提交 PQ 句柄不属于当前活动会话".into()));
        }
        entry.open_json()
    }

    /// Idempotently discard and zeroize a pending PQ handle.
    pub fn discard_pending_pq(&self, renderer_id: &str, token: &str) -> Result<(), CoreError> {
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if guard
            .pending_keys
            .get(token)
            .is_some_and(|e| e.renderer_id == renderer_id)
        {
            guard.pending_keys.remove(token);
        }
        Ok(())
    }

    /// Synchronously reserve a staged PQ unprotect slot bound to `(renderer_id, lock_gen, request_id)`.
    pub fn begin_stage_unprotect(
        self: &Arc<Self>,
        renderer_id: &str,
        lock_gen: u64,
        request_id: &str,
    ) -> Result<StagePqReservation, CoreError> {
        if request_id.is_empty() || request_id.len() > 128 {
            return Err(CoreError::InvalidInput("PQ 解封请求标识无效".into()));
        }
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput("会话已锁定，拒绝暂存 PQ 解封".into()));
        }
        if guard.staged.len().saturating_add(guard.in_flight_stages) >= MAX_STAGED_PQ_KEYS {
            return Err(CoreError::InvalidInput(
                "待提交 PQ 暂存句柄数量已达上限".into(),
            ));
        }
        let req_key = (renderer_id.to_string(), request_id.to_string());
        if guard.in_flight_stage_requests.contains(&req_key)
            || guard
                .staged
                .values()
                .any(|e| e.renderer_id == renderer_id && e.request_id == request_id)
        {
            return Err(CoreError::InvalidInput("重复的 PQ 暂存解封请求标识".into()));
        }
        guard.cancelled_stage_requests.remove(&req_key);
        guard.max_seen_gen = guard.max_seen_gen.max(lock_gen);
        guard.in_flight_stages = guard.in_flight_stages.saturating_add(1);
        guard.in_flight_stage_requests.insert(req_key);
        Ok(StagePqReservation {
            store: Arc::clone(self),
            renderer_id: renderer_id.to_string(),
            lock_gen,
            request_id: request_id.to_string(),
            finished: false,
        })
    }

    /// Cancel an in-flight or completed staged PQ unprotect request by client `request_id` without
    /// touching other concurrent staged handles.
    pub fn cancel_stage_request(
        &self,
        renderer_id: &str,
        request_id: &str,
        lock_gen: u64,
    ) -> Result<usize, CoreError> {
        if request_id.is_empty() || request_id.len() > 128 {
            return Err(CoreError::InvalidInput("PQ 取消请求标识无效".into()));
        }
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        let before = guard.staged.len();
        guard.staged.retain(|_, entry| {
            !(entry.renderer_id == renderer_id
                && entry.request_id == request_id
                && entry.lock_gen == lock_gen)
        });
        let removed = before.saturating_sub(guard.staged.len());
        let req_key = (renderer_id.to_string(), request_id.to_string());
        if guard.in_flight_stage_requests.contains(&req_key) {
            guard.cancelled_stage_requests.insert(req_key);
        }
        Ok(removed)
    }

    /// Idempotently discard a staged PQ handle by `handle_id`.
    pub fn discard_staged(&self, renderer_id: &str, handle_id: &str) -> Result<(), CoreError> {
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if guard
            .staged
            .get(handle_id)
            .is_some_and(|e| e.renderer_id == renderer_id)
        {
            guard.staged.remove(handle_id);
        }
        Ok(())
    }

    /// Commit a staged PQ handle into the active Rust session, enforcing exact `expected_pq_session_rev`
    /// and monotonic `stage_seq`.
    pub fn commit_staged(
        &self,
        renderer_id: &str,
        handle_id: &str,
        lock_gen: u64,
        expected_pq_session_rev: u64,
        commit_token: &str,
    ) -> Result<PqCommitResult, CoreError> {
        if commit_token.is_empty() || commit_token.len() > 128 {
            return Err(CoreError::InvalidInput("PQ 提交令牌无效".into()));
        }
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::InvalidInput(
                "会话锁定代次已过期，拒绝提交 PQ 密钥环".into(),
            ));
        }
        if expected_pq_session_rev != guard.session_rev {
            return Err(CoreError::InvalidInput(
                "PQ 会话修订号已变化，拒绝提交过期的暂存句柄".into(),
            ));
        }
        let Some(entry) = guard.staged.remove(handle_id) else {
            return Err(CoreError::InvalidInput(
                "待提交的 PQ 暂存句柄不存在或已释放".into(),
            ));
        };
        if entry.renderer_id != renderer_id || entry.lock_gen != lock_gen {
            return Err(CoreError::InvalidInput(
                "PQ 暂存句柄与当前会话代次不匹配".into(),
            ));
        }
        if let Some(ref cur) = guard.active {
            if entry.stage_seq <= cur.stage_seq {
                return Err(CoreError::InvalidInput(
                    "拒绝用更旧顺序号的 PQ 暂存句柄覆盖更新的活动会话".into(),
                ));
            }
        }
        let next_rev = guard.session_rev.saturating_add(1);
        guard.session_rev = next_rev;
        let meta = entry.meta.clone();
        guard.active = Some(ActivePqEntry {
            sealed: entry.sealed,
            meta: entry.meta,
            renderer_id: entry.renderer_id,
            lock_gen: entry.lock_gen,
            stage_seq: entry.stage_seq,
            session_rev: next_rev,
            commit_token: commit_token.to_string(),
        });
        Ok(PqCommitResult {
            meta,
            pq_session_rev: next_rev,
        })
    }

    /// Surgically revoke a staged handle or an active session matching `commit_token` without
    /// disturbing any newer active session.
    pub fn revoke_commit_or_staged(
        &self,
        renderer_id: &str,
        handle_id: Option<&str>,
        commit_token: &str,
        lock_gen: u64,
    ) -> Result<u64, CoreError> {
        if commit_token.is_empty() || commit_token.len() > 128 {
            return Err(CoreError::InvalidInput("PQ 撤销令牌无效".into()));
        }
        let mut guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if let Some(hid) = handle_id {
            if guard
                .staged
                .get(hid)
                .is_some_and(|e| e.renderer_id == renderer_id && e.lock_gen == lock_gen)
            {
                guard.staged.remove(hid);
            }
        }
        if guard.active.as_ref().is_some_and(|a| {
            a.renderer_id == renderer_id
                && a.lock_gen == lock_gen
                && a.commit_token == commit_token
        }) {
            guard.active = None;
            guard.session_rev = guard.session_rev.saturating_add(1);
        }
        Ok(guard.session_rev)
    }

    fn resolve_target<'a>(
        pq_session_rev: Option<u64>,
        handle_id: Option<&'a str>,
    ) -> Result<SessionTarget<'a>, CoreError> {
        match (pq_session_rev, handle_id) {
            (Some(rev), None) => Ok(SessionTarget::Active(rev)),
            (None, Some(hid)) if !hid.is_empty() => Ok(SessionTarget::Staged(hid)),
            _ => Err(CoreError::InvalidInput(
                "必须且仅能指定 pqSessionRev 或 handleId 之一".into(),
            )),
        }
    }

    fn snapshot_sealed(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        target: &SessionTarget<'_>,
    ) -> Result<Arc<RamSealedSecret>, CoreError> {
        let guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::LocalCryptoUnavailable(
                "会话已锁定，代次已过期".into(),
            ));
        }
        match *target {
            SessionTarget::Active(rev) => {
                let active = guard.active.as_ref().ok_or_else(|| {
                    CoreError::LocalCryptoUnavailable("PQ 密钥环与本地数据密钥未解锁".into())
                })?;
                if active.renderer_id != renderer_id
                    || active.lock_gen != lock_gen
                    || active.session_rev != rev
                {
                    return Err(CoreError::LocalCryptoUnavailable(
                        "PQ 活动会话代次或修订号不匹配，操作已拒绝".into(),
                    ));
                }
                Ok(Arc::clone(&active.sealed))
            }
            SessionTarget::Staged(hid) => {
                let staged = guard.staged.get(hid).ok_or_else(|| {
                    CoreError::LocalCryptoUnavailable("PQ 暂存句柄不存在或已释放".into())
                })?;
                if staged.renderer_id != renderer_id || staged.lock_gen != lock_gen {
                    return Err(CoreError::LocalCryptoUnavailable(
                        "PQ 暂存句柄不属于当前有效会话".into(),
                    ));
                }
                Ok(Arc::clone(&staged.sealed))
            }
        }
    }

    fn verify_target_still_valid(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        target: &SessionTarget<'_>,
    ) -> Result<(), CoreError> {
        let guard = self.lock_inner()?;
        Self::ensure_active_renderer(&guard, renderer_id)?;
        if lock_gen < guard.min_valid_gen {
            return Err(CoreError::LocalCryptoUnavailable(
                "操作期间会话已锁定，结果已丢弃".into(),
            ));
        }
        match *target {
            SessionTarget::Active(rev) => {
                let active = guard.active.as_ref().ok_or_else(|| {
                    CoreError::LocalCryptoUnavailable("操作期间 PQ 会话已锁定，结果已丢弃".into())
                })?;
                if active.renderer_id != renderer_id
                    || active.lock_gen != lock_gen
                    || active.session_rev != rev
                {
                    return Err(CoreError::LocalCryptoUnavailable(
                        "操作期间 PQ 会话已变更，结果已丢弃".into(),
                    ));
                }
                Ok(())
            }
            SessionTarget::Staged(hid) => {
                let staged = guard.staged.get(hid).ok_or_else(|| {
                    CoreError::LocalCryptoUnavailable(
                        "操作期间 PQ 暂存句柄已释放，结果已丢弃".into(),
                    )
                })?;
                if staged.renderer_id != renderer_id || staged.lock_gen != lock_gen {
                    return Err(CoreError::LocalCryptoUnavailable(
                        "操作期间 PQ 暂存句柄已失效，结果已丢弃".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    /// Build and dual-sign a [`BundleV2`] using either the active RAM-sealed session or a staged handle.
    pub fn build_bundle_with_session(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: Option<u64>,
        handle_id: Option<&str>,
        req: &BuildBundleRequest,
    ) -> Result<BundleV2, CoreError> {
        let target = Self::resolve_target(pq_session_rev, handle_id)?;
        let sealed = self.snapshot_sealed(renderer_id, lock_gen, &target)?;
        let bundle = open_pq_material(&sealed, |kr, _dek| {
            build_bundle(&BundleSource {
                pgp_public: &req.pgp_public,
                pgp_fpr: req.pgp_fpr.as_deref(),
                pgp_sig: req.pgp_sig.as_deref(),
                gen: req.gen,
                keyring: kr,
                certs: req.certs.clone(),
                revocations: req.revocations.clone(),
            })
        })?;
        drop(sealed);
        self.verify_target_still_valid(renderer_id, lock_gen, &target)?;
        Ok(bundle)
    }

    /// Dual-sign an organization certificate using the active RAM-sealed PQ keyring.
    pub fn sign_cert_with_active(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: u64,
        req: &SignCertRequest,
    ) -> Result<Cert, CoreError> {
        let target = SessionTarget::Active(pq_session_rev);
        let sealed = self.snapshot_sealed(renderer_id, lock_gen, &target)?;
        let cert = open_pq_material(&sealed, |kr, _dek| {
            let keys = keyring_sign_keys(kr)?;
            issue_cert(
                &SignContext {
                    keys: &keys,
                    issuer_fpr: &req.issuer_fpr,
                },
                &IssueCertOptions {
                    org: &req.org,
                    subject: &req.subject,
                    subject_pq: &req.subject_pq,
                    role: req.role,
                    days: req.days,
                },
                req.now_ms,
            )
        })?;
        drop(sealed);
        self.verify_target_still_valid(renderer_id, lock_gen, &target)?;
        Ok(cert)
    }

    /// Dual-sign a key revocation statement using the active RAM-sealed PQ keyring.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_revocation_with_active(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: u64,
        issuer_fpr: &str,
        subject: &str,
        reason: &str,
        now_ms: i64,
    ) -> Result<Revocation, CoreError> {
        let target = SessionTarget::Active(pq_session_rev);
        let sealed = self.snapshot_sealed(renderer_id, lock_gen, &target)?;
        let rev = open_pq_material(&sealed, |kr, _dek| {
            let keys = keyring_sign_keys(kr)?;
            issue_revocation(
                &SignContext {
                    keys: &keys,
                    issuer_fpr,
                },
                subject,
                reason,
                now_ms,
            )
        })?;
        drop(sealed);
        self.verify_target_still_valid(renderer_id, lock_gen, &target)?;
        Ok(rev)
    }

    /// Seal UTF-8 plaintext into a multi-recipient [`SealV2`] using the active RAM-sealed PQ keyring.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_v2_with_active(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: u64,
        text: &str,
        sender_fpr: &str,
        recipients: &[SealRecipientWireInput],
        bundle: Option<&BundleV2>,
        ctx: Option<&SealContext>,
        now_ms: i64,
    ) -> Result<SealV2, CoreError> {
        self.seal_v2_with_active_padded(
            renderer_id,
            lock_gen,
            pq_session_rev,
            text,
            sender_fpr,
            recipients,
            bundle,
            ctx,
            now_ms,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn seal_v2_with_active_padded(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: u64,
        text: &str,
        sender_fpr: &str,
        recipients: &[SealRecipientWireInput],
        bundle: Option<&BundleV2>,
        ctx: Option<&SealContext>,
        now_ms: i64,
        pad_bucket: bool,
    ) -> Result<SealV2, CoreError> {
        if text.len() > MAX_SEAL_PLAINTEXT_BYTES {
            return Err(CoreError::InvalidInput("PigeonSeal 明文超过长度上限".into()));
        }
        if recipients.is_empty() || recipients.len() > MAX_SEAL_RECIPIENTS {
            return Err(CoreError::InvalidInput(
                "PigeonSeal 收件人数量为空或超过上限".into(),
            ));
        }
        let target = SessionTarget::Active(pq_session_rev);
        let sealed = self.snapshot_sealed(renderer_id, lock_gen, &target)?;
        let rec_refs: Vec<SealRecipientInput<'_>> = recipients
            .iter()
            .map(|r| SealRecipientInput {
                fpr: &r.fpr,
                bundle: &r.bundle,
            })
            .collect();
        let seal = open_pq_material(&sealed, |kr, _dek| {
            seal_v2(
                text,
                sender_fpr,
                kr,
                &rec_refs,
                &SealV2Options {
                    bundle,
                    ctx,
                    pad_bucket,
                },
                now_ms,
            )
        })?;
        drop(sealed);
        self.verify_target_still_valid(renderer_id, lock_gen, &target)?;
        Ok(seal)
    }

    /// Open a [`SealV2`] envelope using the active RAM-sealed PQ keyring (trying current & active retiring epochs).
    #[allow(clippy::too_many_arguments)]
    pub fn open_seal_v2_with_active(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: u64,
        seal: &SealV2,
        my_fpr: &str,
        sender_ed_pk: &str,
        sender_mldsa_pk: &str,
        opts: &OpenSealWireOptions,
    ) -> Result<SealOpenWireResult, CoreError> {
        let target = SessionTarget::Active(pq_session_rev);
        let sealed = self.snapshot_sealed(renderer_id, lock_gen, &target)?;
        let opened = open_pq_material(&sealed, |kr, _dek| {
            open_seal_v2(
                seal,
                my_fpr,
                kr,
                sender_ed_pk,
                sender_mldsa_pk,
                &OpenSealOptions {
                    now_ms: opts.now_ms,
                    expected_from: opts.expected_from.as_deref(),
                    expected_room_id: opts.expected_room_id.as_deref(),
                    expected_msg_id: opts.expected_msg_id.as_deref(),
                    current_sender_bundle_gen: opts.current_sender_bundle_gen,
                    require_recipients: opts.require_recipients,
                },
            )
        })?;
        drop(sealed);
        self.verify_target_still_valid(renderer_id, lock_gen, &target)?;
        Ok(SealOpenWireResult {
            text: opened.text,
            ts: opened.ts,
            sig_ok: opened.sig_ok,
            via_retiring_key: opened.via_retiring_key,
            bundle_updated: opened.bundle_updated,
            sb_authentic: opened.sb_authentic,
            context_ok: opened.context_ok,
            ctx: opened.ctx,
        })
    }

    /// Atomically stage a KEM epoch rotation from the active session, producing BOTH a pending
    /// protected DB handle (`__PIGEON_PQ_HANDLE__:<id>`) and a freshly RAM-sealed staged live handle (`pq_s_<id>`).
    ///
    /// Does NOT mutate `active` until the caller persists to SQLite and calls `commit_staged`.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_rotate_kem_with_active(
        self: &Arc<Self>,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: u64,
        request_id: &str,
        passphrase: &str,
        grace_days: u32,
        now_ms: i64,
    ) -> Result<PqRotateStageResult, CoreError> {
        let target = SessionTarget::Active(pq_session_rev);
        let sealed = self.snapshot_sealed(renderer_id, lock_gen, &target)?;
        let pending_resv = self.begin_pending_issuance(renderer_id, lock_gen)?;
        let stage_resv = self.begin_stage_unprotect(renderer_id, lock_gen, request_id)?;

        let (rotated, local_dek, protected) = open_pq_material(&sealed, |kr, dek| {
            let rotated = OwnedPqKeyring::new(rotate_keyring(kr, grace_days, now_ms)?);
            let protected = Zeroizing::new(protect_keyring(rotated.as_keyring(), passphrase)?);
            Ok((rotated, Zeroizing::new(*dek), protected))
        })?;
        drop(sealed);

        // Re-verify the active session has not changed/locked before committing reservations
        self.verify_target_still_valid(renderer_id, lock_gen, &target)?;
        let pending_pq_handle = pending_resv.commit(protected)?;
        let staged = match stage_resv.finish_ok(rotated, local_dek, false) {
            Ok(s) => s,
            Err(err) => {
                let _ = self.discard_pending_pq(renderer_id, &pending_pq_handle);
                return Err(err);
            }
        };
        Ok(PqRotateStageResult {
            pending_pq_handle,
            handle_id: staged.handle_id,
            meta: staged.meta,
            lock_gen: staged.lock_gen,
            stage_seq: staged.stage_seq,
        })
    }

    /// Atomically stage pruning of expired retiring KEM epochs (`until < now_ms`) without
    /// incrementing `gen`. Returns `Ok(None)` when no retiring epochs are expired.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_prune_retiring_kem_with_active(
        self: &Arc<Self>,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: u64,
        request_id: &str,
        passphrase: &str,
        now_ms: i64,
    ) -> Result<Option<PqRotateStageResult>, CoreError> {
        let target = SessionTarget::Active(pq_session_rev);
        let sealed = self.snapshot_sealed(renderer_id, lock_gen, &target)?;

        // Fast-check before reserving stage/pending slots or executing slow Argon2id.
        let needs_prune =
            open_pq_material(&sealed, |kr, _dek| Ok(has_expired_retiring_epochs(kr, now_ms)))?;
        if !needs_prune {
            drop(sealed);
            self.verify_target_still_valid(renderer_id, lock_gen, &target)?;
            return Ok(None);
        }

        // Reserve slots BEFORE slow Argon2id so cancel_stage_request and slot limits work cleanly.
        let pending_resv = self.begin_pending_issuance(renderer_id, lock_gen)?;
        let stage_resv = self.begin_stage_unprotect(renderer_id, lock_gen, request_id)?;

        let maybe_pruned = open_pq_material(&sealed, |kr, dek| {
            let Some(pruned_kr) = prune_expired_retiring_epochs(kr, now_ms) else {
                return Ok(None);
            };
            let pruned = OwnedPqKeyring::new(pruned_kr);
            let protected = Zeroizing::new(protect_keyring(pruned.as_keyring(), passphrase)?);
            Ok(Some((pruned, Zeroizing::new(*dek), protected)))
        })?;
        drop(sealed);

        let Some((pruned, local_dek, protected)) = maybe_pruned else {
            self.verify_target_still_valid(renderer_id, lock_gen, &target)?;
            return Ok(None);
        };

        self.verify_target_still_valid(renderer_id, lock_gen, &target)?;
        let pending_pq_handle = pending_resv.commit(protected)?;
        let staged = match stage_resv.finish_ok(pruned, local_dek, false) {
            Ok(s) => s,
            Err(err) => {
                let _ = self.discard_pending_pq(renderer_id, &pending_pq_handle);
                return Err(err);
            }
        };
        Ok(Some(PqRotateStageResult {
            pending_pq_handle,
            handle_id: staged.handle_id,
            meta: staged.meta,
            lock_gen: staged.lock_gen,
            stage_seq: staged.stage_seq,
        }))
    }

    /// Export ONLY a verified encrypted PQ keyring (v2 Argon2id + XChaCha20-Poly1305) from the active session.
    /// Rejects locked sessions and backup passphrases shorter than 6 Unicode scalar values.
    /// Automatically scrubs expired retiring KEM epochs (`now_ms`) before encrypting for export.
    pub fn export_protected_keyring_with_active(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: u64,
        backup_passphrase: &str,
    ) -> Result<String, CoreError> {
        self.export_protected_keyring_with_active_at(
            renderer_id,
            lock_gen,
            pq_session_rev,
            backup_passphrase,
            None,
        )
    }

    /// Variant of [`Self::export_protected_keyring_with_active`] that scrubs expired retiring KEM
    /// epochs at `now_ms` before encrypting the backup.
    pub fn export_protected_keyring_with_active_at(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: u64,
        backup_passphrase: &str,
        now_ms: Option<i64>,
    ) -> Result<String, CoreError> {
        if backup_passphrase.chars().count() < MIN_BACKUP_PASSPHRASE_CHARS {
            return Err(CoreError::InvalidInput(
                "请为完整身份备份设置至少 6 位加密口令".into(),
            ));
        }
        let target = SessionTarget::Active(pq_session_rev);
        let sealed = self.snapshot_sealed(renderer_id, lock_gen, &target)?;
        let protected = open_pq_material(&sealed, |kr, _dek| {
            if let Some(ts) = now_ms {
                if let Some(pruned) = prune_expired_retiring_epochs(kr, ts) {
                    let owned = OwnedPqKeyring::new(pruned);
                    return protect_keyring(owned.as_keyring(), backup_passphrase);
                }
            }
            protect_keyring(kr, backup_passphrase)
        })?;
        drop(sealed);
        if !is_keyring_encrypted(&protected) {
            return Err(CoreError::Crypto("导出受保护 PQ 密钥环未加密，已中止".into()));
        }
        self.verify_target_still_valid(renderer_id, lock_gen, &target)?;
        Ok(protected)
    }

    /// Encrypt a UTF-8 string using the RAM-sealed `localDek` of the active session or staged handle.
    pub fn local_encrypt_string(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: Option<u64>,
        handle_id: Option<&str>,
        plain: &str,
        aad_scope: &str,
    ) -> Result<String, CoreError> {
        if plain.len() > MAX_LOCAL_STRING_BYTES {
            return Err(CoreError::InvalidInput("待加密本地文本超过长度上限".into()));
        }
        let target = Self::resolve_target(pq_session_rev, handle_id)?;
        let sealed = self.snapshot_sealed(renderer_id, lock_gen, &target)?;
        let enc = open_pq_material(&sealed, |_kr, dek| {
            encrypt_local_string(dek.as_slice(), plain, aad_scope)
        })?;
        drop(sealed);
        self.verify_target_still_valid(renderer_id, lock_gen, &target)?;
        Ok(enc)
    }

    /// Decrypt a locally persisted string using the RAM-sealed `localDek`.
    #[allow(clippy::too_many_arguments)]
    pub fn local_decrypt_string(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: Option<u64>,
        handle_id: Option<&str>,
        stored: &str,
        aad_scope: &str,
        allow_legacy_plaintext: bool,
    ) -> Result<String, CoreError> {
        if stored.len() > MAX_LOCAL_STRING_BYTES.saturating_mul(2) {
            return Err(CoreError::InvalidInput("待解密本地密文超过长度上限".into()));
        }
        let target = Self::resolve_target(pq_session_rev, handle_id)?;
        let sealed = self.snapshot_sealed(renderer_id, lock_gen, &target)?;
        let plain = open_pq_material(&sealed, |_kr, dek| {
            decrypt_local_string(Some(dek.as_slice()), stored, aad_scope, allow_legacy_plaintext)
        })?;
        drop(sealed);
        self.verify_target_still_valid(renderer_id, lock_gen, &target)?;
        Ok(plain)
    }

    /// Encrypt a batch of UTF-8 strings under a single IPC round-trip.
    pub fn local_encrypt_strings_batch(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: Option<u64>,
        handle_id: Option<&str>,
        items: &[LocalEncryptBatchItem],
    ) -> Result<Vec<String>, CoreError> {
        if items.len() > MAX_LOCAL_BATCH_ITEMS {
            return Err(CoreError::InvalidInput("批量加密条目数量超过上限".into()));
        }
        let total_bytes: usize = items
            .iter()
            .try_fold(0usize, |acc, it| acc.checked_add(it.plain.len()))
            .ok_or_else(|| CoreError::InvalidInput("批量加密总长度溢出".into()))?;
        if total_bytes > MAX_LOCAL_BATCH_TOTAL_BYTES {
            return Err(CoreError::InvalidInput("批量加密总字节数超过上限".into()));
        }
        let target = Self::resolve_target(pq_session_rev, handle_id)?;
        let sealed = self.snapshot_sealed(renderer_id, lock_gen, &target)?;
        let out = open_pq_material(&sealed, |_kr, dek| {
            let mut out = Vec::with_capacity(items.len());
            for it in items {
                out.push(encrypt_local_string(
                    dek.as_slice(),
                    &it.plain,
                    &it.aad_scope,
                )?);
            }
            Ok(out)
        })?;
        drop(sealed);
        self.verify_target_still_valid(renderer_id, lock_gen, &target)?;
        Ok(out)
    }

    /// Decrypt a batch of locally persisted strings under a single IPC round-trip.
    pub fn local_decrypt_strings_batch(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: Option<u64>,
        handle_id: Option<&str>,
        items: &[LocalDecryptBatchItem],
    ) -> Result<Vec<String>, CoreError> {
        if items.len() > MAX_LOCAL_BATCH_ITEMS {
            return Err(CoreError::InvalidInput("批量解密条目数量超过上限".into()));
        }
        let total_bytes: usize = items
            .iter()
            .try_fold(0usize, |acc, it| acc.checked_add(it.stored.len()))
            .ok_or_else(|| CoreError::InvalidInput("批量解密总长度溢出".into()))?;
        if total_bytes > MAX_LOCAL_BATCH_TOTAL_BYTES.saturating_mul(2) {
            return Err(CoreError::InvalidInput("批量解密总字节数超过上限".into()));
        }
        let target = Self::resolve_target(pq_session_rev, handle_id)?;
        let sealed = self.snapshot_sealed(renderer_id, lock_gen, &target)?;
        let out = open_pq_material(&sealed, |_kr, dek| {
            let mut out = Vec::with_capacity(items.len());
            for it in items {
                out.push(decrypt_local_string(
                    Some(dek.as_slice()),
                    &it.stored,
                    &it.aad_scope,
                    it.allow_legacy_plaintext,
                )?);
            }
            Ok(out)
        })?;
        drop(sealed);
        self.verify_target_still_valid(renderer_id, lock_gen, &target)?;
        Ok(out)
    }

    /// Encrypt a single attachment chunk into a `PGA2` authenticated frame using RAM-sealed `localDek`.
    #[allow(clippy::too_many_arguments)]
    pub fn local_encrypt_attachment_chunk(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: Option<u64>,
        handle_id: Option<&str>,
        storage_id: &str,
        chunk_idx: u32,
        plain_b64: &str,
        total_chunks: u32,
    ) -> Result<String, CoreError> {
        let target = Self::resolve_target(pq_session_rev, handle_id)?;
        let sealed = self.snapshot_sealed(renderer_id, lock_gen, &target)?;
        let plain_bytes = if plain_b64.is_empty() {
            Zeroizing::new(Vec::new())
        } else {
            Zeroizing::new(decode_strict_b64_bounded(
                plain_b64,
                "attachment plain chunk",
                MAX_LOCAL_CHUNK_BYTES,
            )?)
        };
        let frame = open_pq_material(&sealed, |_kr, dek| {
            encrypt_local_attachment_chunk(
                dek.as_slice(),
                storage_id,
                chunk_idx,
                plain_bytes.as_slice(),
                total_chunks,
            )
        })?;
        drop(sealed);
        self.verify_target_still_valid(renderer_id, lock_gen, &target)?;
        Ok(encode_b64(&frame))
    }

    /// Decrypt and authenticate a single `PGA2`/`PGA1` (or legacy plain) attachment chunk frame
    /// using RAM-sealed `localDek`.
    #[allow(clippy::too_many_arguments)]
    pub fn local_decrypt_attachment_chunk(
        &self,
        renderer_id: &str,
        lock_gen: u64,
        pq_session_rev: Option<u64>,
        handle_id: Option<&str>,
        storage_id: &str,
        chunk_idx: u32,
        stored_b64: &str,
        require_encrypted: bool,
        expected_total_chunks: Option<u32>,
    ) -> Result<LocalDecryptChunkWireResult, CoreError> {
        let target = Self::resolve_target(pq_session_rev, handle_id)?;
        let sealed = self.snapshot_sealed(renderer_id, lock_gen, &target)?;
        let stored_bytes = if stored_b64.is_empty() {
            Vec::new()
        } else {
            decode_strict_b64_bounded(
                stored_b64,
                "attachment stored chunk",
                MAX_LOCAL_CHUNK_BYTES,
            )?
        };
        let mut detail = open_pq_material(&sealed, |_kr, dek| {
            decrypt_local_attachment_chunk_detailed(
                Some(dek.as_slice()),
                storage_id,
                chunk_idx,
                &stored_bytes,
                DecryptChunkOptions {
                    require_encrypted,
                    expected_total_chunks,
                },
            )
        })?;
        drop(sealed);
        let verify_res = self.verify_target_still_valid(renderer_id, lock_gen, &target);
        if let Err(err) = verify_res {
            detail.plain.zeroize();
            return Err(err);
        }
        let plain_b64 = encode_b64(&detail.plain);
        detail.plain.zeroize();
        let format = match detail.format {
            LocalAttachmentFormat::Pga2 => "pga2",
            LocalAttachmentFormat::Pga1 => "pga1",
            LocalAttachmentFormat::Plain => "plain",
        }
        .to_string();
        Ok(LocalDecryptChunkWireResult {
            plain_b64,
            format,
            is_final: detail.is_final,
            total_chunks: detail.total_chunks,
        })
    }
}

/// Pure helper: create a fresh PQ keyring, protect it under `passphrase`, and return
/// `(protected_json, public_meta)` while zeroizing the temporary keyring.
pub fn create_protected_keyring_in_rust(
    passphrase: &str,
    now_ms: i64,
) -> Result<(Zeroizing<String>, PqPublicMeta), CoreError> {
    let kr = OwnedPqKeyring::new(create_keyring(now_ms)?);
    let meta = PqPublicMeta::from_keyring(kr.as_keyring());
    let protected = Zeroizing::new(protect_keyring(kr.as_keyring(), passphrase)?);
    Ok((protected, meta))
}

/// Unprotected PQ keyring session payload `(keyring, local_dek, was_legacy_plaintext)`.
pub type UnprotectedPqMaterial = (OwnedPqKeyring, Zeroizing<[u8; 32]>, bool);

/// Pure helper: unprotect a stored PQ keyring JSON string into [`UnprotectedPqMaterial`]
/// with strict `PqUnlockOutcome` separation between wrong passphrase, corruption, and runtime error.
pub fn unprotect_keyring_for_session(
    stored: &str,
    passphrase: &str,
) -> Result<PqUnlockOutcome<UnprotectedPqMaterial>, CoreError> {
    let was_legacy_plaintext = !is_keyring_encrypted(stored);
    match unprotect_keyring(stored, passphrase) {
        Ok(keyring) => {
            let owned = OwnedPqKeyring::new(keyring);
            let dek = derive_local_dek_from_keyring(owned.as_keyring())?;
            Ok(PqUnlockOutcome::Ok {
                value: (owned, dek, was_legacy_plaintext),
            })
        }
        Err(CoreError::KeyringPassphraseMismatch(reason)) => {
            Ok(PqUnlockOutcome::PassphraseMismatch { reason })
        }
        Err(CoreError::KeyringCorrupted(reason)) => Ok(PqUnlockOutcome::Corrupted { reason }),
        Err(other) => Err(other),
    }
}

/// Pure helper: verify passphrase against a stored PQ keyring JSON string without leaking secrets.
pub fn verify_keyring_passphrase_local(
    stored: &str,
    passphrase: &str,
) -> Result<PqUnlockOutcome<()>, CoreError> {
    match unprotect_keyring_for_session(stored, passphrase)? {
        PqUnlockOutcome::Ok { value: _ } => Ok(PqUnlockOutcome::Ok { value: () }),
        PqUnlockOutcome::PassphraseMismatch { reason } => {
            Ok(PqUnlockOutcome::PassphraseMismatch { reason })
        }
        PqUnlockOutcome::Corrupted { reason } => Ok(PqUnlockOutcome::Corrupted { reason }),
    }
}

/// Pure helper: unprotect a stored PQ keyring with `old_pass`, re-protect under `new_pass`, and
/// return `(protected_json, public_meta)` while zeroizing the unlocked keyring.
pub fn reprotect_keyring_in_rust(
    stored: &str,
    old_pass: &str,
    new_pass: &str,
) -> Result<PqUnlockOutcome<(Zeroizing<String>, PqPublicMeta)>, CoreError> {
    match unprotect_keyring_for_session(stored, old_pass)? {
        PqUnlockOutcome::Ok {
            value: (owned, _, _),
        } => {
            let meta = PqPublicMeta::from_keyring(owned.as_keyring());
            let protected = protect_keyring(owned.as_keyring(), new_pass)?;
            Ok(PqUnlockOutcome::Ok {
                value: (Zeroizing::new(protected), meta),
            })
        }
        PqUnlockOutcome::PassphraseMismatch { reason } => {
            Ok(PqUnlockOutcome::PassphraseMismatch { reason })
        }
        PqUnlockOutcome::Corrupted { reason } => Ok(PqUnlockOutcome::Corrupted { reason }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{verify_bundle_self_sig, verify_cert};

    #[test]
    fn pq_session_store_full_lifecycle_isolation_and_races() {
        let store = Arc::new(PqSessionStore::new());
        let rid = "pgp_r_0123456789abcdef0123456789abcdef";
        let rev0 = store.sync_init_session(rid, 1).unwrap();
        assert_eq!(rev0, 1);

        // 1) Pending issuance reservation + commit + resolve
        let (prot_a, meta_a) = create_protected_keyring_in_rust("Pass#Alice1", 1_700_000_000_000).unwrap();
        let resv = store.begin_pending_issuance(rid, 1).unwrap();
        let handle_a = resv.commit(prot_a).unwrap();
        assert!(handle_a.starts_with(PENDING_PQ_HANDLE_PREFIX));
        assert_eq!(store.session_status().unwrap().pending_key_count, 1);

        // Wrong passphrase -> PassphraseMismatch; tampered -> Corrupted
        let stored_a = store.get_pending_pq(rid, 1, &handle_a).unwrap();
        assert!(matches!(
            verify_keyring_passphrase_local(&stored_a, "wrong").unwrap(),
            PqUnlockOutcome::PassphraseMismatch { .. }
        ));
        assert!(matches!(
            verify_keyring_passphrase_local("not-json", "Pass#Alice1").unwrap(),
            PqUnlockOutcome::Corrupted { .. }
        ));

        // 2) Stage unprotect, test localCrypto + bundle build with staged handle, then commit
        let stage_resv = store.begin_stage_unprotect(rid, 1, "req-1").unwrap();
        let PqUnlockOutcome::Ok {
            value: (owned_a, dek_a, was_plain),
        } = unprotect_keyring_for_session(&stored_a, "Pass#Alice1").unwrap()
        else {
            panic!("expected Ok");
        };
        assert!(!was_plain);
        let staged_a = stage_resv.finish_ok(owned_a, dek_a, was_plain).unwrap();
        assert_eq!(staged_a.meta, meta_a);

        // Staged handle can encrypt/decrypt local strings & PGA2 chunks and build BundleV2 before commit
        let enc_s = store
            .local_encrypt_string(rid, 1, None, Some(&staged_a.handle_id), "secret-msg", "msg")
            .unwrap();
        assert_eq!(
            store
                .local_decrypt_string(rid, 1, None, Some(&staged_a.handle_id), &enc_s, "msg", false)
                .unwrap(),
            "secret-msg"
        );
        let chunk_b64 = store
            .local_encrypt_attachment_chunk(
                rid,
                1,
                None,
                Some(&staged_a.handle_id),
                "att-1",
                0,
                &encode_b64(b"hello-att"),
                1,
            )
            .unwrap();
        let dec_chunk = store
            .local_decrypt_attachment_chunk(
                rid,
                1,
                None,
                Some(&staged_a.handle_id),
                "att-1",
                0,
                &chunk_b64,
                true,
                Some(1),
            )
            .unwrap();
        assert_eq!(decode_strict_b64_bounded(&dec_chunk.plain_b64, "plain", 1024).unwrap(), b"hello-att");
        assert!(dec_chunk.is_final);
        assert_eq!(dec_chunk.format, "pga2");

        // Commit staged handle -> exact rev0 + 1
        let committed = store
            .commit_staged(rid, &staged_a.handle_id, 1, rev0, "tok-a")
            .unwrap();
        assert_eq!(committed.pq_session_rev, rev0 + 1);
        let rev1 = committed.pq_session_rev;

        // 3) Active session: build bundle, issue cert/revocation, seal_v2 / open_seal_v2, batch localCrypto
        let bundle_a = store
            .build_bundle_with_session(
                rid,
                1,
                Some(rev1),
                None,
                &BuildBundleRequest {
                    pgp_public: "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nTEST\n-----END PGP PUBLIC KEY BLOCK-----".into(),
                    pgp_fpr: Some("aa".repeat(20)),
                    pgp_sig: None,
                    gen: Some(1),
                    certs: vec![],
                    revocations: vec![],
                },
            )
            .unwrap();
        assert!(verify_bundle_self_sig(&bundle_a));

        let cert = store
            .sign_cert_with_active(
                rid,
                1,
                rev1,
                &SignCertRequest {
                    issuer_fpr: "aa".repeat(20),
                    org: "Acme".into(),
                    subject: "aa".repeat(20),
                    subject_pq: meta_a.pq_anchor.clone(),
                    role: CertRole::Root,
                    days: Some(365),
                    now_ms: 1_700_000_000_000,
                },
            )
            .unwrap();
        assert!(verify_cert(
            &cert,
            &decode_strict_b64_bounded(&meta_a.ed_pk, "ed", 64).unwrap(),
            &decode_strict_b64_bounded(&meta_a.mldsa_pk, "dsa", 4096).unwrap(),
            1_700_000_000_000,
        ));

        let seal = store
            .seal_v2_with_active(
                rid,
                1,
                rev1,
                "post-quantum hello",
                &"aa".repeat(20),
                &[SealRecipientWireInput {
                    fpr: "aa".repeat(20),
                    bundle: bundle_a.clone(),
                }],
                Some(&bundle_a),
                None,
                1_700_000_000_100,
            )
            .unwrap();
        let opened = store
            .open_seal_v2_with_active(
                rid,
                1,
                rev1,
                &seal,
                &"aa".repeat(20),
                &meta_a.ed_pk,
                &meta_a.mldsa_pk,
                &OpenSealWireOptions {
                    now_ms: 1_700_000_000_200,
                    ..OpenSealWireOptions::default()
                },
            )
            .unwrap();
        assert_eq!(opened.text, "post-quantum hello");
        assert!(opened.sig_ok);
        assert!(opened.sb_authentic);
        assert!(opened.context_ok);

        // Batch local encrypt / decrypt
        let batch_enc = store
            .local_encrypt_strings_batch(
                rid,
                1,
                Some(rev1),
                None,
                &[
                    LocalEncryptBatchItem { plain: "m1".into(), aad_scope: "msg".into() },
                    LocalEncryptBatchItem { plain: "m2".into(), aad_scope: "msg".into() },
                ],
            )
            .unwrap();
        let batch_dec = store
            .local_decrypt_strings_batch(
                rid,
                1,
                Some(rev1),
                None,
                &[
                    LocalDecryptBatchItem { stored: batch_enc[0].clone(), aad_scope: "msg".into(), allow_legacy_plaintext: false },
                    LocalDecryptBatchItem { stored: batch_enc[1].clone(), aad_scope: "msg".into(), allow_legacy_plaintext: false },
                ],
            )
            .unwrap();
        assert_eq!(batch_dec, vec!["m1".to_string(), "m2".to_string()]);

        // 4) Atomic KEM rotation stages BOTH pending handle AND staged handle without mutating active until commit
        let rot = store
            .stage_rotate_kem_with_active(rid, 1, rev1, "req-rot-1", "Pass#Alice1", 14, 1_700_000_001_000)
            .unwrap();
        assert_eq!(rot.meta.gen, 2);
        assert_eq!(rot.meta.pq_anchor, meta_a.pq_anchor);
        assert_ne!(rot.meta.pq_fpr, meta_a.pq_fpr);
        assert_eq!(store.session_status().unwrap().meta.unwrap().gen, 1);
        let rot_commit = store
            .commit_staged(rid, &rot.handle_id, 1, rev1, "tok-rot")
            .unwrap();
        let rev2 = rot_commit.pq_session_rev;
        assert_eq!(rev2, rev1 + 1);
        assert_eq!(store.session_status().unwrap().meta.unwrap().gen, 2);
        // Old seal encrypted to epoch 1 still opens via retiring epoch!
        let opened_ret = store
            .open_seal_v2_with_active(
                rid,
                1,
                rev2,
                &seal,
                &"aa".repeat(20),
                &meta_a.ed_pk,
                &meta_a.mldsa_pk,
                &OpenSealWireOptions {
                    now_ms: 1_700_000_002_000,
                    ..OpenSealWireOptions::default()
                },
            )
            .unwrap();
        assert_eq!(opened_ret.text, "post-quantum hello");
        assert!(opened_ret.via_retiring_key);

        // 5) Export protected keyring rejects short passphrase, returns encrypted JSON on >= 6 chars
        assert!(store
            .export_protected_keyring_with_active(rid, 1, rev2, "12345")
            .is_err());
        let exported = store
            .export_protected_keyring_with_active(rid, 1, rev2, "Backup#2026")
            .unwrap();
        assert!(is_keyring_encrypted(&exported));
        assert!(!exported.contains("edSk"));

        // 6) Cancel in-flight stage request drops staged key cleanly; surgical revoke leaves newer active intact
        let c_resv = store.begin_stage_unprotect(rid, 1, "req-cancel").unwrap();
        assert_eq!(store.cancel_stage_request(rid, "req-cancel", 1).unwrap(), 0);
        let PqUnlockOutcome::Ok {
            value: (owned_c, dek_c, _),
        } = unprotect_keyring_for_session(&exported, "Backup#2026").unwrap()
        else {
            panic!("expected ok");
        };
        assert!(c_resv.finish_ok(owned_c, dek_c, false).is_err());
        assert_eq!(store.session_status().unwrap().staged_count, 0);

        // Surgical revoke of stale tok-a leaves tok-rot untouched
        let rev_after_stale = store.revoke_commit_or_staged(rid, None, "tok-a", 1).unwrap();
        assert_eq!(rev_after_stale, rev2);
        assert!(store.session_status().unwrap().unlocked);

        // Lock clears active, staged, pending and advances floor
        let rev_locked = store.sync_lock(rid, 2, 2).unwrap();
        assert!(rev_locked > rev2);
        let st = store.session_status().unwrap();
        assert!(!st.unlocked);
        assert_eq!(st.staged_count, 0);
        assert_eq!(st.pending_key_count, 0);
        assert!(store.local_encrypt_string(rid, 1, Some(rev2), None, "x", "msg").is_err());
    }

    #[test]
    fn pq_session_store_ram_sealed_custody_hides_keyring_and_dek() {
        let store = Arc::new(PqSessionStore::new());
        let rid = "pgp_r_fedcba9876543210fedcba9876543210";
        let rev0 = store.sync_init_session(rid, 1).unwrap();

        let kr = create_keyring(1_700_000_000_000).unwrap();
        let ed_sk_bytes = kr.ed_sk.clone();
        let dek = derive_local_dek_from_keyring(&kr).unwrap();
        let dek_copy = *dek;

        let stage_resv = store.begin_stage_unprotect(rid, 1, "req-ram-1").unwrap();
        let staged = stage_resv
            .finish_ok(OwnedPqKeyring::new(kr), dek, false)
            .unwrap();
        let committed = store
            .commit_staged(rid, &staged.handle_id, 1, rev0, "tok-ram")
            .unwrap();

        // Active entry ciphertext must NOT contain raw edSk Base64 or raw DEK bytes
        {
            let guard = store.inner.lock().unwrap();
            let active = guard.active.as_ref().unwrap();
            let ct = active.sealed.ciphertext_bytes();
            assert!(!ct.windows(16).any(|w| w == &ed_sk_bytes.as_bytes()[..16]));
            assert!(!ct.windows(16).any(|w| w == &dek_copy[..16]));
            assert!(!ct.windows(6).any(|w| w == b"\"edSk\""));
        }

        // Session status reads only unsealed metadata without error
        let status = store.session_status().unwrap();
        assert!(status.unlocked);
        assert_eq!(status.meta.unwrap().gen, 1);

        // Lock wipes active entry immediately
        store.sync_lock_all_now(2).unwrap();
        let guard = store.inner.lock().unwrap();
        assert!(guard.active.is_none());
        assert!(guard.staged.is_empty());
        assert!(guard.pending_keys.is_empty());
        drop(guard);
        assert!(store
            .local_encrypt_string(rid, 1, Some(committed.pq_session_rev), None, "hi", "msg")
            .is_err());
    }
}
