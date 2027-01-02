mod db;
#[cfg(test)]
mod ipc_wire_contract;
mod mem_hardening;
mod profiles;
mod updater;
mod vault_keystore;

use vault_keystore::{KeystoreBackendKind, VaultKeystoreManager};

use db::{
    AttachmentChunkResult, AttachmentInfo, AttachmentVerifiedMeta, FailedUnlockResult,
    IdentityGateStatus, IdentityGuardResult, PartialMessage, PersistedFileTransfer,
    ReplacementContactInput, SettingEntry, SettingsGuardResult,
};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tauri::Manager;
use tauri_plugin_fs::{FilePath, FsExt, OpenOptions as FsOpenOptions};
use zeroize::{Zeroize, Zeroizing};

struct ActiveVaultInner {
    root_dir: PathBuf,
    active_profile_id: String,
    active_dir: PathBuf,
    root_backup_excluded: bool,
    backup_excluded: bool,
    keystore: VaultKeystoreManager,
    keystore_backend: KeystoreBackendKind,
    conn: rusqlite::Connection,
}

struct ActiveVault(Mutex<ActiveVaultInner>);

impl ActiveVault {
    fn open_root(root_dir: PathBuf) -> Result<Self, String> {
        #[cfg(not(test))]
        let keystore = VaultKeystoreManager::os_default();
        #[cfg(test)]
        let keystore = VaultKeystoreManager::file_fallback_only();
        Self::open_root_with_keystore(root_dir, keystore)
    }

    fn open_root_with_keystore(
        root_dir: PathBuf,
        keystore: VaultKeystoreManager,
    ) -> Result<Self, String> {
        profiles::reject_symlink(&root_dir, "应用数据根目录")?;
        std::fs::create_dir_all(&root_dir).map_err(|e| format!("创建应用数据目录失败: {e}"))?;
        mem_hardening::harden_dir_permissions(&root_dir)?;
        let _ = mem_hardening::apply_ios_file_protection_complete(&root_dir);
        let root_excl = mem_hardening::exclude_path_from_backup(&root_dir);
        let reg = profiles::load_or_init_registry(&root_dir)?;
        let (active_dir, dir_excl) =
            profiles::ensure_profile_dir(&root_dir, &reg.active_profile_id)?;
        let db_path = active_dir.join("pigeon.db");
        let conn = db::open(&db_path)?;
        let _ = mem_hardening::harden_file_permissions(&db_path);
        mem_hardening::apply_ios_file_protection_to_profile_files(&active_dir);
        let keystore_backend =
            keystore.probe_or_migrate_backend_kind(&active_dir, &reg.active_profile_id);
        let backup_excluded = if cfg!(target_os = "android") {
            true
        } else if reg.active_profile_id == profiles::DEFAULT_PROFILE_ID {
            root_excl
        } else {
            dir_excl
        };
        Ok(Self(Mutex::new(ActiveVaultInner {
            root_dir,
            active_profile_id: reg.active_profile_id,
            active_dir,
            root_backup_excluded: root_excl,
            backup_excluded,
            keystore,
            keystore_backend,
            conn,
        })))
    }
}

#[derive(Default)]
struct HardeningState(mem_hardening::MemoryHardeningStatus);

const NATIVE_SEALED_KEY_PREFIX: &str = "__PIGEON_NATIVE_SEALED_V1__:";
const NATIVE_PGP_SEAL_AAD: &[u8] = b"pigeon/native-pgp-seal/v1";
const LEGACY_NATIVE_PGP_SEAL_AAD: &[u8] = b"pigeon/native-vault-seal/v1";
const NATIVE_PQ_SEAL_AAD: &[u8] = b"pigeon/native-pq-seal/v1";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct NativeSessionInitResult {
    renderer_id: String,
    floor: u64,
    session_rev: u64,
    pq_session_rev: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct NativeLockResult {
    floor: u64,
    session_rev: u64,
    pq_session_rev: u64,
}

#[cfg(test)]
fn vault_seal_key_path(app_dir: &Path) -> PathBuf {
    vault_keystore::legacy_seal_key_path(app_dir)
}

#[cfg(test)]
fn load_vault_seal_key(app_dir: &Path) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
    VaultKeystoreManager::file_fallback_only()
        .load_existing_seal_key(app_dir, profiles::DEFAULT_PROFILE_ID)
        .map(|opt| opt.map(|(k, _)| k))
}

/// Seal stored native private key armor with the per-profile OS keystore-backed 32-byte key
/// (XChaCha20-Poly1305; applies to both passphrase-protected and unprotected native keys so on-disk
/// DB tampering fails AEAD authentication cleanly as corruption, while `unseal_stored_private_key`
/// retains full backward compatibility reading legacy v26.12.17 raw/protected armor).
fn seal_private_key_for_storage(
    app_dir: &Path,
    profile_id: &str,
    keystore: &VaultKeystoreManager,
    has_existing_sealed_records: bool,
    raw_armor: &str,
) -> Result<(String, Option<KeystoreBackendKind>), String> {
    if raw_armor.starts_with(NATIVE_SEALED_KEY_PREFIX) {
        return Ok((raw_armor.to_string(), None));
    }
    let (seal_key, backend_kind) =
        keystore.load_or_create_seal_key_guarded(app_dir, profile_id, has_existing_sealed_records)?;
    let nonce = pigeon_core::pq::random_array::<24>().map_err(|e| e.to_string())?;
    let ct = pigeon_core::pq::aead_encrypt(
        seal_key.as_slice(),
        nonce.as_slice(),
        raw_armor.as_bytes(),
        Some(NATIVE_PGP_SEAL_AAD),
    )
    .map_err(|e| format!("本地封装私钥失败: {e}"))?;
    let mut payload = Zeroizing::new(Vec::with_capacity(24 + ct.len()));
    payload.extend_from_slice(nonce.as_slice());
    payload.extend_from_slice(&ct);
    Ok((
        format!(
            "{NATIVE_SEALED_KEY_PREFIX}{}",
            pigeon_core::pgp::encode_b64(&payload)
        ),
        Some(backend_kind),
    ))
}

/// Distinguishes authenticated ciphertext/record corruption (when the profile seal key is present
/// and valid 32 bytes, but the stored `__PIGEON_NATIVE_SEALED_V1__:` record fails decoding or AEAD
/// verification) from missing/corrupt seal key, DB/IO faults, or session authorization failures (`R3-P2-01`).
#[derive(Debug)]
enum StoredKeyError {
    AuthenticatedCorruption(String),
    Fatal(String),
}

impl StoredKeyError {
    fn into_fatal_string(self) -> String {
        match self {
            Self::AuthenticatedCorruption(msg) | Self::Fatal(msg) => msg,
        }
    }
}

fn unseal_stored_private_key(
    app_dir: &Path,
    profile_id: &str,
    keystore: &VaultKeystoreManager,
    stored: &str,
) -> Result<(Zeroizing<String>, Option<KeystoreBackendKind>), StoredKeyError> {
    let Some(b64_part) = stored.strip_prefix(NATIVE_SEALED_KEY_PREFIX) else {
        // Backward-compatible read of v26.12.17 raw/passphrase-protected PGP armor
        return Ok((Zeroizing::new(stored.to_string()), None));
    };
    // Validate the seal key FIRST so missing/short/unreadable seal keys remain Fatal IPC errors,
    // cleanly separated from authenticated corruption of the sealed DB record (`R3-P2-01`).
    let (seal_key, backend_kind) = keystore
        .load_existing_seal_key(app_dir, profile_id)
        .map_err(StoredKeyError::Fatal)?
        .ok_or_else(|| {
            StoredKeyError::Fatal("缺少本地封装密钥，无法解封本地私钥".to_string())
        })?;
    let payload = Zeroizing::new(
        pigeon_core::pgp::decode_strict_b64_bounded(
            b64_part,
            "sealed private key",
            pigeon_core::pgp::MAX_PGP_ARMOR_BYTES + 24 + 16,
        )
        .map_err(|e| StoredKeyError::AuthenticatedCorruption(format!("解码本地封装私钥失败: {e}")))?,
    );
    if payload.len() < 24 + 16 {
        return Err(StoredKeyError::AuthenticatedCorruption(
            "本地封装私钥数据截断或损坏".into(),
        ));
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&payload[..24]);
    let mut plain = Zeroizing::new(
        pigeon_core::pq::aead_decrypt(
            seal_key.as_slice(),
            &nonce,
            &payload[24..],
            Some(NATIVE_PGP_SEAL_AAD),
        )
        .or_else(|_| {
            // Bounded migration read for existing Phase 3 PGP rows sealed under legacy AAD.
            // NEVER falls back to NATIVE_PQ_SEAL_AAD so PGP/PQ columns stay cryptographically isolated.
            pigeon_core::pq::aead_decrypt(
                seal_key.as_slice(),
                &nonce,
                &payload[24..],
                Some(LEGACY_NATIVE_PGP_SEAL_AAD),
            )
        })
        .map_err(|_| {
            StoredKeyError::AuthenticatedCorruption("本地封装私钥认证失败或已损坏".to_string())
        })?,
    );
    let text = match String::from_utf8(std::mem::take(&mut *plain)) {
        Ok(s) => Zeroizing::new(s),
        Err(err) => {
            let mut bad = err.into_bytes();
            bad.zeroize();
            return Err(StoredKeyError::AuthenticatedCorruption(
                "本地封装私钥 UTF-8 解码失败".to_string(),
            ));
        }
    };
    Ok((text, Some(backend_kind)))
}

/// Seal stored native PQ keyring JSON with the per-profile OS keystore-backed 32-byte key under
/// a distinct AAD (`pigeon/native-pq-seal/v1`) so on-disk tampering fails AEAD cleanly and
/// cross-column swapping with sealed PGP armor is cryptographically impossible.
fn seal_pq_keys_for_storage(
    app_dir: &Path,
    profile_id: &str,
    keystore: &VaultKeystoreManager,
    has_existing_sealed_records: bool,
    raw_pq_json: &str,
) -> Result<(String, Option<KeystoreBackendKind>), String> {
    if raw_pq_json.starts_with(NATIVE_SEALED_KEY_PREFIX) {
        return Ok((raw_pq_json.to_string(), None));
    }
    if raw_pq_json.len() > pigeon_core::bundle::MAX_KEYRING_STORED_BYTES {
        return Err("PQ 密钥环数据超过本地封装长度上限".into());
    }
    let (seal_key, backend_kind) =
        keystore.load_or_create_seal_key_guarded(app_dir, profile_id, has_existing_sealed_records)?;
    let nonce = pigeon_core::pq::random_array::<24>().map_err(|e| e.to_string())?;
    let ct = pigeon_core::pq::aead_encrypt(
        seal_key.as_slice(),
        nonce.as_slice(),
        raw_pq_json.as_bytes(),
        Some(NATIVE_PQ_SEAL_AAD),
    )
    .map_err(|e| format!("本地封装 PQ 密钥环失败: {e}"))?;
    let mut payload = Zeroizing::new(Vec::with_capacity(24 + ct.len()));
    payload.extend_from_slice(nonce.as_slice());
    payload.extend_from_slice(&ct);
    Ok((
        format!(
            "{NATIVE_SEALED_KEY_PREFIX}{}",
            pigeon_core::pgp::encode_b64(&payload)
        ),
        Some(backend_kind),
    ))
}

fn unseal_stored_pq_keys(
    app_dir: &Path,
    profile_id: &str,
    keystore: &VaultKeystoreManager,
    stored: &str,
) -> Result<(Zeroizing<String>, Option<KeystoreBackendKind>), StoredKeyError> {
    let Some(b64_part) = stored.strip_prefix(NATIVE_SEALED_KEY_PREFIX) else {
        // Backward-compatible read of legacy v26.12.17 unsealed PQ keyring JSON
        return Ok((Zeroizing::new(stored.to_string()), None));
    };
    let (seal_key, backend_kind) = keystore
        .load_existing_seal_key(app_dir, profile_id)
        .map_err(StoredKeyError::Fatal)?
        .ok_or_else(|| {
            StoredKeyError::Fatal("缺少本地封装密钥，无法解封本地 PQ 密钥环".to_string())
        })?;
    let payload = Zeroizing::new(
        pigeon_core::pgp::decode_strict_b64_bounded(
            b64_part,
            "sealed pq keyring",
            pigeon_core::bundle::MAX_KEYRING_STORED_BYTES + 24 + 16,
        )
        .map_err(|e| {
            StoredKeyError::AuthenticatedCorruption(format!("解码本地封装 PQ 密钥环失败: {e}"))
        })?,
    );
    if payload.len() < 24 + 16 {
        return Err(StoredKeyError::AuthenticatedCorruption(
            "本地封装 PQ 密钥环数据截断或损坏".into(),
        ));
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&payload[..24]);
    let mut plain = Zeroizing::new(
        pigeon_core::pq::aead_decrypt(
            seal_key.as_slice(),
            &nonce,
            &payload[24..],
            Some(NATIVE_PQ_SEAL_AAD),
        )
        .map_err(|_| {
            StoredKeyError::AuthenticatedCorruption("本地封装 PQ 密钥环认证失败或已损坏".to_string())
        })?,
    );
    let text = match String::from_utf8(std::mem::take(&mut *plain)) {
        Ok(s) => Zeroizing::new(s),
        Err(err) => {
            let mut bad = err.into_bytes();
            bad.zeroize();
            return Err(StoredKeyError::AuthenticatedCorruption(
                "本地封装 PQ 密钥环 UTF-8 解码失败".to_string(),
            ));
        }
    };
    Ok((text, Some(backend_kind)))
}

fn redact_identity_for_ipc(mut id: db::Identity) -> db::Identity {
    // R2-P2-04 & Phase 4: Explicitly zeroize replaced PGP and PQ secret buffers before returning sentinels over IPC.
    let _old_pgp = Zeroizing::new(std::mem::take(&mut id.private_key));
    id.private_key = pigeon_core::pgp::STORED_KEY_SENTINEL.to_string();
    if let Some(old_pq) = id.pq_keys.take() {
        let is_empty = old_pq.is_empty();
        let _old_pq = Zeroizing::new(old_pq);
        if !is_empty {
            id.pq_keys = Some(pigeon_core::pq_session::STORED_PQ_SENTINEL.to_string());
        } else {
            id.pq_keys = Some(String::new());
        }
    }
    id
}

fn prepare_identity_for_storage(
    vault_inner: &mut ActiveVaultInner,
    sessions: &PgpSessions,
    pq_sessions: &PqSessions,
    mut identity: db::Identity,
    expected_renderer_id: Option<&str>,
    expected_lock_gen: Option<u64>,
) -> Result<db::Identity, String> {
    let has_existing_sealed =
        db::has_sealed_identity_records(&vault_inner.conn, NATIVE_SEALED_KEY_PREFIX)?;
    let mut cached_existing: Option<db::Identity> = None;
    let incoming_pgp = Zeroizing::new(std::mem::take(&mut identity.private_key));
    if incoming_pgp.as_str() == pigeon_core::pgp::STORED_KEY_SENTINEL {
        let existing = db::identity_get(&vault_inner.conn)?
            .ok_or_else(|| "本地不存在已保存的身份私钥，无法保留占位引用".to_string())?;
        identity.private_key = existing.private_key.clone();
        cached_existing = Some(existing);
    } else {
        let resolved_pgp = if incoming_pgp.starts_with(pigeon_core::pgp::PENDING_KEY_HANDLE_PREFIX) {
            sessions
                .0
                .resolve_pending_key_for_active_renderer(
                    &incoming_pgp,
                    expected_renderer_id,
                    expected_lock_gen,
                )
                .map_err(|e| e.to_string())?
        } else {
            incoming_pgp
        };
        let (sealed_pgp, backend_opt) = seal_private_key_for_storage(
            &vault_inner.active_dir,
            &vault_inner.active_profile_id,
            &vault_inner.keystore,
            has_existing_sealed,
            &resolved_pgp,
        )?;
        if let Some(kind) = backend_opt {
            vault_inner.keystore_backend = kind;
        }
        identity.private_key = sealed_pgp;
    }

    let incoming_pq = identity.pq_keys.take().map(Zeroizing::new);
    identity.pq_keys = match incoming_pq {
        None => None,
        Some(pq_val) if pq_val.is_empty() => None,
        Some(pq_val) if pq_val.as_str() == pigeon_core::pq_session::STORED_PQ_SENTINEL => {
            let existing = match cached_existing {
                Some(ex) => ex,
                None => db::identity_get(&vault_inner.conn)?.ok_or_else(|| {
                    "本地不存在已保存的身份，无法保留 PQ 密钥环占位引用".to_string()
                })?,
            };
            let existing_pq = existing
                .pq_keys
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "本地不存在已保存的 PQ 密钥环，无法保留占位引用".to_string())?;
            Some(existing_pq)
        }
        Some(pq_val) if pq_val.starts_with(pigeon_core::pq_session::PENDING_PQ_HANDLE_PREFIX) => {
            let resolved_pq = pq_sessions
                .0
                .resolve_pending_pq_for_active_renderer(
                    &pq_val,
                    expected_renderer_id,
                    expected_lock_gen,
                )
                .map_err(|e| e.to_string())?;
            let (sealed_pq, backend_opt) = seal_pq_keys_for_storage(
                &vault_inner.active_dir,
                &vault_inner.active_profile_id,
                &vault_inner.keystore,
                has_existing_sealed,
                &resolved_pq,
            )?;
            if let Some(kind) = backend_opt {
                vault_inner.keystore_backend = kind;
            }
            Some(sealed_pq)
        }
        Some(pq_val) => {
            let (sealed_pq, backend_opt) = seal_pq_keys_for_storage(
                &vault_inner.active_dir,
                &vault_inner.active_profile_id,
                &vault_inner.keystore,
                has_existing_sealed,
                &pq_val,
            )?;
            if let Some(kind) = backend_opt {
                vault_inner.keystore_backend = kind;
            }
            Some(sealed_pq)
        }
    };

    Ok(identity)
}

fn update_backend_kind_if_active(
    vault: &ActiveVault,
    profile_id: &str,
    backend_opt: Option<KeystoreBackendKind>,
) {
    if let Some(kind) = backend_opt {
        if let Ok(mut guard) = vault.0.lock() {
            if guard.active_profile_id == profile_id {
                guard.keystore_backend = kind;
            }
        }
    }
}

/// Resolve stored PQ sentinel, pending handle, or caller-supplied PQ JSON for explicit unlock/verify/reprotect
/// commands after verifying live `(renderer_id, lock_gen)` BEFORE touching SQLite or OS keystore.
fn resolve_stored_or_pending_pq_for_auth(
    vault: &ActiveVault,
    pq_sessions: &pigeon_core::pq_session::PqSessionStore,
    renderer_id: &str,
    lock_gen: u64,
    pq_ref: &str,
) -> Result<Zeroizing<String>, StoredKeyError> {
    pq_sessions
        .verify_renderer_and_gen(renderer_id, lock_gen)
        .map_err(|e| StoredKeyError::Fatal(e.to_string()))?;
    if pq_ref == pigeon_core::pq_session::STORED_PQ_SENTINEL {
        let (raw_pq, active_dir, profile_id, keystore) = {
            let guard = vault
                .0
                .lock()
                .map_err(|_| StoredKeyError::Fatal("数据库被占用".to_string()))?;
            let stored = db::identity_get(&guard.conn)
                .map_err(StoredKeyError::Fatal)?
                .ok_or_else(|| StoredKeyError::Fatal("本机身份不存在或已被清理".to_string()))?;
            let raw_pq = stored
                .pq_keys
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    StoredKeyError::Fatal("本机身份不存在已存储的 PQ 密钥环".to_string())
                })?;
            (
                raw_pq,
                guard.active_dir.clone(),
                guard.active_profile_id.clone(),
                guard.keystore.clone(),
            )
        };
        let (text, backend_opt) =
            unseal_stored_pq_keys(&active_dir, &profile_id, &keystore, &raw_pq)?;
        update_backend_kind_if_active(vault, &profile_id, backend_opt);
        return Ok(text);
    }
    if pq_ref.starts_with(pigeon_core::pq_session::PENDING_PQ_HANDLE_PREFIX) {
        return pq_sessions
            .get_pending_pq(renderer_id, lock_gen, pq_ref)
            .map_err(|e| StoredKeyError::Fatal(e.to_string()));
    }
    if pq_ref.len() > pigeon_core::bundle::MAX_KEYRING_STORED_BYTES {
        return Err(StoredKeyError::AuthenticatedCorruption(
            "PQ 密钥数据异常过大".into(),
        ));
    }
    Ok(Zeroizing::new(pq_ref.to_string()))
}

fn resolve_now_ms(now_ms: Option<i64>) -> Result<i64, String> {
    if let Some(ts) = now_ms {
        return Ok(ts);
    }
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "系统时钟异常，无法获取当前时间戳".to_string())?;
    i64::try_from(dur.as_millis()).map_err(|_| "系统时间戳溢出".to_string())
}

/// Resolve stored identity sentinel, pending handle, or caller-supplied armor ONLY for explicit
/// unlock/recovery/passphrase-management commands after verifying live `(renderer_id, lock_gen)`
/// BEFORE touching SQLite or OS keystore (`R2-P0-02`).
fn resolve_stored_or_pending_key_for_auth(
    vault: &ActiveVault,
    sessions: &pigeon_core::pgp::PgpSessionStore,
    renderer_id: &str,
    lock_gen: u64,
    key_ref: &str,
) -> Result<Zeroizing<String>, StoredKeyError> {
    sessions
        .verify_renderer_and_gen(renderer_id, lock_gen)
        .map_err(|e| StoredKeyError::Fatal(e.to_string()))?;
    if key_ref == pigeon_core::pgp::STORED_KEY_SENTINEL {
        let (private_key, active_dir, profile_id, keystore) = {
            let guard = vault
                .0
                .lock()
                .map_err(|_| StoredKeyError::Fatal("数据库被占用".to_string()))?;
            let stored = db::identity_get(&guard.conn)
                .map_err(StoredKeyError::Fatal)?
                .ok_or_else(|| StoredKeyError::Fatal("本机身份不存在或已被清理".to_string()))?;
            (
                stored.private_key,
                guard.active_dir.clone(),
                guard.active_profile_id.clone(),
                guard.keystore.clone(),
            )
        };
        let (text, backend_opt) =
            unseal_stored_private_key(&active_dir, &profile_id, &keystore, &private_key)?;
        update_backend_kind_if_active(vault, &profile_id, backend_opt);
        return Ok(text);
    }
    if key_ref.starts_with(pigeon_core::pgp::PENDING_KEY_HANDLE_PREFIX) {
        return sessions
            .get_pending_key(renderer_id, lock_gen, key_ref)
            .map_err(|e| StoredKeyError::Fatal(e.to_string()));
    }
    Ok(Zeroizing::new(key_ref.to_string()))
}

/// Resolve caller-supplied temporary armor or a live pending handle for stateless signing/encryption.
/// Strictly rejects `STORED_KEY_SENTINEL` so stored identity access CANNOT bypass active session
/// authorization (`R2-P0-02`).
fn resolve_ephemeral_or_pending_key_only(
    sessions: &pigeon_core::pgp::PgpSessionStore,
    renderer_id: &str,
    lock_gen: u64,
    key_ref: &str,
) -> Result<(Zeroizing<String>, bool), String> {
    sessions
        .verify_renderer_and_gen(renderer_id, lock_gen)
        .map_err(|e| e.to_string())?;
    if key_ref == pigeon_core::pgp::STORED_KEY_SENTINEL {
        return Err(
            "禁止通过临时私钥接口访问已存储身份私钥，请使用已解锁的活动会话接口".into(),
        );
    }
    if key_ref.starts_with(pigeon_core::pgp::PENDING_KEY_HANDLE_PREFIX) {
        let armor = sessions
            .get_pending_key(renderer_id, lock_gen, key_ref)
            .map_err(|e| e.to_string())?;
        return Ok((armor, true));
    }
    Ok((Zeroizing::new(key_ref.to_string()), false))
}

/// 托管在 Rust 进程内存中的 OpenPGP 解锁私钥会话存储（解密后的私钥永不跨越 IPC 进入 WebView JS）
struct PgpSessions(Arc<pigeon_core::pgp::PgpSessionStore>);

impl PgpSessions {
    fn new() -> Self {
        Self(Arc::new(pigeon_core::pgp::PgpSessionStore::new()))
    }
}

/// 托管在 Rust 进程内存中的 PQ 密钥环与本地静态加密 DEK 会话存储（Phase 4）
struct PqSessions(Arc<pigeon_core::pq_session::PqSessionStore>);

impl PqSessions {
    fn new() -> Self {
        Self(Arc::new(pigeon_core::pq_session::PqSessionStore::new()))
    }
}

/// 串行化 `PgpSessions` 与 `PqSessions` 在初始化、锁定与原子重置时的跨存储代次同步
struct SessionCoordLock(Arc<Mutex<()>>);

impl SessionCoordLock {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(())))
    }
}

struct ActiveExportStream {
    file: Option<std::fs::File>,
    /// Android content:// URI 全程暂存到本地应用私有目录，仅在 finish 校验完整后一次性提交写入，彻底避免中途失败截断原文档（P1-30）
    content_uri_dest: Option<String>,
    temp_path: Option<PathBuf>,
    dest_path: Option<PathBuf>,
    written: u64,
}

struct ExportStreams {
    next_id: AtomicU64,
    handles: Mutex<HashMap<u64, ActiveExportStream>>,
}

impl ExportStreams {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            handles: Mutex::new(HashMap::new()),
        }
    }

    fn abort_all(&self) {
        if let Ok(mut map) = self.handles.lock() {
            for (_, mut entry) in map.drain() {
                let _ = entry.file.take();
                entry.content_uri_dest = None;
                if let Some(temp) = entry.temp_path.take() {
                    let _ = std::fs::remove_file(&temp);
                }
            }
        }
    }
}

fn with_conn<T>(
    vault: &ActiveVault,
    f: impl FnOnce(&rusqlite::Connection) -> Result<T, String>,
) -> Result<T, String> {
    let guard = vault.0.lock().map_err(|_| "数据库被占用".to_string())?;
    f(&guard.conn)
}

fn with_vault<T>(
    vault: &ActiveVault,
    f: impl FnOnce(&rusqlite::Connection, &Path) -> Result<T, String>,
) -> Result<T, String> {
    let guard = vault.0.lock().map_err(|_| "数据库被占用".to_string())?;
    f(&guard.conn, &guard.active_dir)
}

fn with_vault_mut<T>(
    vault: &ActiveVault,
    f: impl FnOnce(&mut ActiveVaultInner) -> Result<T, String>,
) -> Result<T, String> {
    let mut guard = vault.0.lock().map_err(|_| "数据库被占用".to_string())?;
    f(&mut guard)
}

fn active_dir_clone(vault: &ActiveVault) -> Result<PathBuf, String> {
    let guard = vault.0.lock().map_err(|_| "数据库被占用".to_string())?;
    Ok(guard.active_dir.clone())
}

fn check_expected_epoch_in_tx(
    conn: &rusqlite::Connection,
    expected_epoch: Option<&str>,
) -> Result<(), String> {
    if let Some(exp) = expected_epoch {
        if !exp.is_empty() {
            let gate = db::identity_gate_status(conn)?;
            if !gate.exists || gate.workspace_epoch != exp {
                return Err("[WORKSPACE_EPOCH_MISMATCH] 身份状态已在其他会话中发生变更，本次写入已中止".into());
            }
        }
    }
    Ok(())
}

fn open_content_uri_writer<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    raw_uri: &str,
) -> Result<std::fs::File, String> {
    let url = tauri::Url::parse(raw_uri.trim()).map_err(|e| format!("无效的目标 URI: {e}"))?;
    let mut opts = FsOpenOptions::new();
    opts.write(true).create(true).truncate(true);
    app.fs()
        .open(FilePath::Url(url), opts)
        .map_err(|e| format!("无法打开系统文档 URI 进行写入: {e}"))
}

fn copy_staged_file_to_writer<F>(
    staged_path: &Path,
    expected_written: u64,
    open_dst: F,
) -> Result<u64, String>
where
    F: FnOnce() -> Result<std::fs::File, String>,
{
    let meta = std::fs::metadata(staged_path)
        .map_err(|e| format!("校验暂存导出文件失败: {e}"))?;
    if meta.len() != expected_written {
        return Err(format!(
            "磁盘长度校验失败：预期 {expected_written} 字节，实际 {} 字节",
            meta.len()
        ));
    }
    let mut src = std::fs::File::open(staged_path)
        .map_err(|e| format!("打开暂存导出文件失败: {e}"))?;
    let mut dst = open_dst()?;
    let mut buf = Zeroizing::new(vec![0u8; 65_536]);
    let mut copied: u64 = 0;
    loop {
        let n = src
            .read(&mut buf)
            .map_err(|e| format!("读取暂存导出文件失败: {e}"))?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n])
            .map_err(|e| format!("提交写入系统文档 URI 失败: {e}"))?;
        copied = copied.saturating_add(n as u64);
    }
    dst.sync_all()
        .map_err(|e| format!("同步系统文档 URI 失败: {e}"))?;
    if copied != expected_written {
        return Err(format!(
            "提交字节校验失败：预期 {expected_written} 字节，实际 {copied} 字节"
        ));
    }
    Ok(copied)
}

#[tauri::command]
fn identity_gate_status(vault: tauri::State<ActiveVault>) -> Result<IdentityGateStatus, String> {
    with_conn(&vault, db::identity_gate_status)
}

#[tauri::command]
fn identity_get(vault: tauri::State<ActiveVault>) -> Result<Option<db::Identity>, String> {
    with_conn(&vault, |c| Ok(db::identity_get(c)?.map(redact_identity_for_ipc)))
}

#[tauri::command]
fn identity_save(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    identity: db::Identity,
    expected_epoch: Option<String>,
) -> Result<db::Identity, String> {
    with_vault_mut(&vault, |g| {
        let prepared = prepare_identity_for_storage(
            g,
            &pgp_sessions,
            &pq_sessions,
            identity,
            None,
            None,
        )?;
        let saved = db::identity_save(&g.conn, &prepared, expected_epoch.as_deref())?;
        Ok(redact_identity_for_ipc(saved))
    })
}

#[tauri::command]
fn identity_create_if_empty(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    identity: db::Identity,
) -> Result<IdentityGuardResult, String> {
    with_vault_mut(&vault, |g| {
        let prepared = prepare_identity_for_storage(
            g,
            &pgp_sessions,
            &pq_sessions,
            identity,
            None,
            None,
        )?;
        let mut res = db::identity_create_if_empty(&g.conn, &prepared)?;
        res.identity = redact_identity_for_ipc(res.identity);
        Ok(res)
    })
}

#[tauri::command]
fn identity_update_guarded(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    identity: db::Identity,
    expected_epoch: String,
) -> Result<IdentityGuardResult, String> {
    with_vault_mut(&vault, |g| {
        let prepared = prepare_identity_for_storage(
            g,
            &pgp_sessions,
            &pq_sessions,
            identity,
            None,
            None,
        )?;
        let mut res = db::identity_update_guarded(&g.conn, &prepared, &expected_epoch)?;
        res.identity = redact_identity_for_ipc(res.identity);
        Ok(res)
    })
}

#[tauri::command]
fn restore_full_backup_atomic(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    identity: db::Identity,
    settings_entries: Vec<SettingEntry>,
) -> Result<IdentityGuardResult, String> {
    with_vault_mut(&vault, |g| {
        let prepared = prepare_identity_for_storage(
            g,
            &pgp_sessions,
            &pq_sessions,
            identity,
            None,
            None,
        )?;
        let mut res = db::restore_full_backup_atomic(&g.conn, &prepared, &settings_entries)?;
        res.identity = redact_identity_for_ipc(res.identity);
        Ok(res)
    })
}

/// 单事务原子提交完整替换工作区（身份 + 设置 + 全部联系人与初始消息），杜绝中途取消或异常遗留半成品记录（R2-P1-01）
#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn commit_replacement_workspace_atomic(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    identity: db::Identity,
    settings_entries: Vec<SettingEntry>,
    contacts: Vec<ReplacementContactInput>,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<IdentityGuardResult, String> {
    with_vault_mut(&vault, |g| {
        if let (Some(rid), Some(lg)) = (renderer_id.as_deref(), lock_gen) {
            pgp_sessions
                .0
                .verify_renderer_and_gen(rid, lg)
                .map_err(|e| e.to_string())?;
            pq_sessions
                .0
                .verify_renderer_and_gen(rid, lg)
                .map_err(|e| e.to_string())?;
        }
        let prepared = prepare_identity_for_storage(
            g,
            &pgp_sessions,
            &pq_sessions,
            identity,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        let mut res = db::commit_replacement_workspace_atomic(
            &g.conn,
            &prepared,
            &settings_entries,
            &contacts,
            expected_epoch.as_deref(),
        )?;
        res.identity = redact_identity_for_ipc(res.identity);
        Ok(res)
    })
}

#[tauri::command]
fn failed_unlock_increment(
    vault: tauri::State<ActiveVault>,
    limit: i64,
    expected_epoch: Option<String>,
) -> Result<FailedUnlockResult, String> {
    with_conn(&vault, |c| db::failed_unlock_increment(c, limit, expected_epoch.as_deref()))
}

#[tauri::command]
fn failed_unlock_reset(
    vault: tauri::State<ActiveVault>,
    expected_epoch: Option<String>,
) -> Result<SettingsGuardResult, String> {
    with_conn(&vault, |c| db::failed_unlock_reset(c, expected_epoch.as_deref()))
}

fn check_optional_native_session_guard(
    pgp_sessions: &PgpSessions,
    pq_sessions: &PqSessions,
    renderer_id: Option<&str>,
    lock_gen: Option<u64>,
) -> Result<(), String> {
    if let (Some(rid), Some(lg)) = (renderer_id, lock_gen) {
        pgp_sessions
            .0
            .verify_renderer_and_gen(rid, lg)
            .map_err(|e| e.to_string())?;
        pq_sessions
            .0
            .verify_renderer_and_gen(rid, lg)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn check_page_native_session_guard(
    pgp_sessions: &PgpSessions,
    pq_sessions: &PqSessions,
    renderer_id: Option<&str>,
    lock_gen: Option<u64>,
) -> Result<(), String> {
    if renderer_id.is_some() != lock_gen.is_some() {
        return Err("会话守卫参数不完整".into());
    }
    check_optional_native_session_guard(pgp_sessions, pq_sessions, renderer_id, lock_gen)
}

/// R4-5: 破坏性原生写入（如 message_replace）强制要求完整且匹配的 renderer_id + lock_gen 原生会话绑定，严禁缺参放过。
fn check_required_native_session_guard(
    pgp_sessions: &PgpSessions,
    pq_sessions: &PqSessions,
    renderer_id: Option<&str>,
    lock_gen: Option<u64>,
) -> Result<(), String> {
    let (Some(rid), Some(lg)) = (renderer_id, lock_gen) else {
        return Err("缺少完整的原生会话守卫参数（rendererId/lockGen），已拒绝破坏性替换".into());
    };
    if rid.trim().is_empty() {
        return Err("无效的原生会话 rendererId，已拒绝破坏性替换".into());
    }
    pgp_sessions
        .0
        .verify_renderer_and_gen(rid, lg)
        .map_err(|e| e.to_string())?;
    pq_sessions
        .0
        .verify_renderer_and_gen(rid, lg)
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn contacts_list(vault: tauri::State<ActiveVault>) -> Result<Vec<db::Contact>, String> {
    with_conn(&vault, db::contacts_list)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn contact_add(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    contact: db::Contact,
    clock_entry: Option<SettingEntry>,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<db::Contact, String> {
    with_conn(&vault, |c| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::contact_add_guarded(c, &contact, clock_entry.as_ref(), expected_epoch.as_deref())
    })
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn contact_update(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    contact: db::Contact,
    clock_entry: Option<SettingEntry>,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<db::Contact, String> {
    with_conn(&vault, |c| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::contact_update_guarded(c, &contact, clock_entry.as_ref(), expected_epoch.as_deref())
    })
}

#[tauri::command]
fn contact_delete(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    id: i64,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<(), String> {
    with_conn(&vault, |c| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::contact_delete_guarded(c, id, expected_epoch.as_deref())
    })
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn contact_delete_guarded(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    id: i64,
    max_message_created_at: Option<i64>,
    clock_entry: Option<SettingEntry>,
    tombstone_entry: Option<SettingEntry>,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<db::ContactDeleteResult, String> {
    with_conn(&vault, |c| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::contact_delete_conditional(
            c,
            id,
            max_message_created_at,
            clock_entry.as_ref(),
            tombstone_entry.as_ref(),
            expected_epoch.as_deref(),
        )
    })
}

#[tauri::command]
fn messages_list(
    vault: tauri::State<ActiveVault>,
    contact_id: Option<i64>,
) -> Result<Vec<db::Message>, String> {
    with_conn(&vault, |c| db::messages_list(c, contact_id))
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn messages_list_page(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    contact_id: Option<i64>,
    after_id: Option<i64>,
    max_id: Option<i64>,
    limit: Option<u32>,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<db::MessagePageResult, String> {
    with_conn(&vault, |c| {
        check_page_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::messages_list_page(
            c,
            contact_id,
            after_id,
            max_id,
            limit,
            expected_epoch.as_deref(),
        )
    })
}

#[tauri::command]
fn message_add(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    message: db::Message,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<db::Message, String> {
    with_conn(&vault, |c| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::message_add_guarded(c, &message, expected_epoch.as_deref())
    })
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn message_add_if_absent(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    message: db::Message,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
    require_owner_exists: Option<bool>,
) -> Result<db::MessageInsertResult, String> {
    with_conn(&vault, |c| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::message_add_if_absent_guarded_with_opts(
            c,
            &message,
            expected_epoch.as_deref(),
            require_owner_exists.unwrap_or(false),
        )
    })
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn message_set_status(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    id: i64,
    status: String,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<db::MessageStatusUpdateResult, String> {
    with_conn(&vault, |c| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::message_set_status_guarded(c, id, &status, expected_epoch.as_deref())
    })
}

#[tauri::command]
fn message_update_body(
    vault: tauri::State<ActiveVault>,
    id: i64,
    body: String,
    expected_epoch: Option<String>,
) -> Result<(), String> {
    with_conn(&vault, |c| db::message_update_body(c, id, &body, expected_epoch.as_deref()))
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn message_replace(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    old_id: i64,
    expected_msg_id: String,
    expected_sender_fpr: Option<String>,
    allowed_statuses: Vec<String>,
    replacement: db::Message,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
    require_owner_exists: Option<bool>,
) -> Result<db::MessageReplaceResult, String> {
    let _ = require_owner_exists;
    with_conn(&vault, |c| {
        check_required_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::message_replace_guarded(
            c,
            old_id,
            &expected_msg_id,
            expected_sender_fpr.as_deref(),
            &allowed_statuses,
            &replacement,
            expected_epoch.as_deref(),
            true,
        )
    })
}

#[tauri::command]
fn message_delete(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    id: i64,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<(), String> {
    with_conn(&vault, |c| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::message_delete_guarded(c, id, expected_epoch.as_deref())
    })
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn message_delete_conditional(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    id: i64,
    expected_msg_id: String,
    expected_sender_fpr: String,
    allowed_statuses: Vec<String>,
    expected_contact_id: Option<i64>,
    expected_group_id: Option<String>,
    expected_channel: Option<String>,
    expected_endpoint_id: Option<String>,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<db::MessageDeleteResult, String> {
    with_conn(&vault, |c| {
        check_required_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::message_delete_conditional_guarded(
            c,
            id,
            &expected_msg_id,
            &expected_sender_fpr,
            &allowed_statuses,
            expected_contact_id,
            expected_group_id.as_deref(),
            expected_channel.as_deref(),
            expected_endpoint_id.as_deref(),
            expected_epoch.as_deref(),
        )
    })
}

#[tauri::command]
fn groups_list(vault: tauri::State<ActiveVault>) -> Result<Vec<db::Group>, String> {
    with_conn(&vault, db::groups_list)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn group_upsert(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    group: db::Group,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
    rename_only_if_exists: Option<bool>,
    expected_current_name: Option<String>,
) -> Result<db::Group, String> {
    with_conn(&vault, |c| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::group_upsert_guarded_with_opts(
            c,
            &group,
            expected_epoch.as_deref(),
            rename_only_if_exists.unwrap_or(false),
            expected_current_name.as_deref(),
        )
    })
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn group_delete(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    id: String,
    tombstone_entry: Option<SettingEntry>,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
    only_if_empty_created_at: Option<i64>,
    only_if_empty_creator: Option<String>,
    only_if_empty_max_members: Option<u32>,
) -> Result<(), String> {
    with_conn(&vault, |c| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::group_delete_guarded_with_opts(
            c,
            &id,
            expected_epoch.as_deref(),
            tombstone_entry.as_ref(),
            only_if_empty_created_at,
            only_if_empty_creator.as_deref(),
            only_if_empty_max_members,
        )
        .map(|_| ())
    })
}

#[tauri::command]
fn messages_list_by_group(
    vault: tauri::State<ActiveVault>,
    group_id: String,
) -> Result<Vec<db::Message>, String> {
    with_conn(&vault, |c| db::messages_list_by_group(c, &group_id))
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn messages_list_by_group_page(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    group_id: String,
    after_id: Option<i64>,
    max_id: Option<i64>,
    limit: Option<u32>,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<db::MessagePageResult, String> {
    with_conn(&vault, |c| {
        check_page_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::messages_list_by_group_page(
            c,
            &group_id,
            after_id,
            max_id,
            limit,
            expected_epoch.as_deref(),
        )
    })
}

#[tauri::command]
fn message_exists_by_msg_id(
    vault: tauri::State<ActiveVault>,
    msg_id: String,
    sender_fpr: Option<String>,
    group_id: Option<String>,
) -> Result<bool, String> {
    with_conn(&vault, |c| {
        db::message_exists_by_msg_id(c, &msg_id, sender_fpr.as_deref(), group_id.as_deref())
    })
}

#[tauri::command]
fn partial_list(vault: tauri::State<ActiveVault>) -> Result<Vec<PartialMessage>, String> {
    with_conn(&vault, db::partial_list)
}

#[tauri::command]
fn partial_upsert(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    partial: PartialMessage,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<(), String> {
    with_conn(&vault, |c| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::partial_upsert_guarded(c, &partial, expected_epoch.as_deref())
    })
}

#[tauri::command]
fn partial_delete(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    msg_id: String,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<(), String> {
    with_conn(&vault, |c| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::partial_delete_guarded(c, &msg_id, expected_epoch.as_deref())
    })
}

#[tauri::command]
fn file_transfer_list(
    vault: tauri::State<ActiveVault>,
) -> Result<Vec<PersistedFileTransfer>, String> {
    with_conn(&vault, db::file_transfer_list)
}

#[tauri::command]
fn file_transfer_upsert(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    transfer: PersistedFileTransfer,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<(), String> {
    with_conn(&vault, |c| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        db::file_transfer_upsert(c, &transfer, expected_epoch.as_deref())
    })
}

#[tauri::command]
fn file_transfer_delete(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    storage_id: String,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<(), String> {
    with_conn(&vault, |c| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        check_expected_epoch_in_tx(c, expected_epoch.as_deref())?;
        db::file_transfer_delete(c, &storage_id)
    })
}

#[tauri::command]
fn settings_get(vault: tauri::State<ActiveVault>, key: String) -> Result<Option<String>, String> {
    with_conn(&vault, |c| db::settings_get(c, &key))
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn settings_set(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    key: String,
    value: String,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<(), String> {
    with_conn(&vault, |c| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        check_expected_epoch_in_tx(c, expected_epoch.as_deref())?;
        db::settings_set(c, &key, &value)
    })
}

#[tauri::command]
fn settings_batch_set_guarded(
    vault: tauri::State<ActiveVault>,
    entries: Vec<SettingEntry>,
    expected_epoch: String,
    advance_epoch: bool,
) -> Result<SettingsGuardResult, String> {
    with_conn(&vault, |c| {
        db::settings_batch_set_guarded(c, &entries, &expected_epoch, advance_epoch)
    })
}

/// Determine whether a profile holds (or likely holds) its seal key in an OS/hardware keystore
/// BEFORE SQLite wipe or ActiveVault swap, so locked-at-startup/switch states never misclassify
/// an OS-keystore-backed profile as `file_fallback_0600` (`R2-P1-1`).
fn profile_was_os_keystore_backed(
    conn: &rusqlite::Connection,
    dir: &Path,
    cached_backend: KeystoreBackendKind,
) -> bool {
    cached_backend.is_hardware_or_os_keystore()
        || vault_keystore::has_wrapped_blob_on_disk(dir)
        || (db::has_sealed_identity_records(conn, NATIVE_SEALED_KEY_PREFIX).unwrap_or(false)
            && !vault_keystore::has_non_zero_legacy_seal_file(dir))
}

fn execute_atomic_reset_with_pgp_lock(
    vault: &ActiveVault,
    pgp_sessions: &PgpSessions,
    pq_sessions: &PqSessions,
    coord: &SessionCoordLock,
    expected_epoch: Option<&str>,
) -> Result<NativeLockResult, String> {
    // Global lock hierarchy: always acquire SessionCoordLock BEFORE ActiveVault to prevent deadlocks.
    let _coord_guard = coord
        .0
        .lock()
        .map_err(|_| "原生会话协同锁异常，已中止清理".to_string())?;
    with_vault_mut(vault, |g| {
        // 1. Validate expected_epoch BEFORE touching Rust PGP/PQ sessions (stale epoch aborts cleanly)
        db::check_shred_expected_epoch(&g.conn, expected_epoch)?;
        // 2. Atomically revoke all active, staged, and pending PGP & PQ sessions BEFORE any SQL/file mutation (A03 & Phase 4)
        let locked = pgp_sessions
            .0
            .lock_all_now()
            .map_err(|e| format!("无法锁定并撤销原生 PGP 会话，已中止清理: {e}"))?;
        let pq_session_rev = pq_sessions
            .0
            .sync_lock_all_now(locked.floor)
            .map_err(|e| format!("无法锁定并撤销原生 PQ 会话，已中止清理: {e}"))?;
        // 3. Execute SQL, attachment, staging, and local seal file cleanup.
        //    P2-3: Distinguish pre-commit SQL rollback (do NOT erase keystore slot!) from
        //    post-commit Stage 1b/2 partial errors (MUST still erase OS keystore slot and merge errors).
        let was_os_backed =
            profile_was_os_keystore_backed(&g.conn, &g.active_dir, g.keystore_backend);
        let mut post_errs: Vec<String> = Vec::new();
        match db::secure_shred_all_detailed(&g.conn, &g.active_dir, None) {
            Ok(()) => {}
            Err(db::ShredError::PreCommitRollback(e)) => {
                return Err(format!(
                    "PARTIAL_CLEANUP_AFTER_PGP_LOCK(floor={},rev={},pq_rev={}): {e}",
                    locked.floor, locked.session_rev, pq_session_rev
                ));
            }
            Err(db::ShredError::PostCommitPartial(e)) => {
                post_errs.push(e);
            }
        }
        // 4. Erase the active profile's OS keystore slot strictly AFTER DB shred commits
        if let Err(ke) = g
            .keystore
            .delete_seal_key(&g.active_dir, &g.active_profile_id, was_os_backed)
        {
            post_errs.push(ke);
        }
        g.keystore_backend = g
            .keystore
            .probe_or_migrate_backend_kind(&g.active_dir, &g.active_profile_id);
        if !post_errs.is_empty() {
            return Err(format!(
                "PARTIAL_CLEANUP_AFTER_PGP_LOCK(floor={},rev={},pq_rev={}): {}",
                locked.floor,
                locked.session_rev,
                pq_session_rev,
                post_errs.join("；")
            ));
        }
        Ok(NativeLockResult {
            floor: locked.floor,
            session_rev: locked.session_rev,
            pq_session_rev,
        })
    })
}

#[tauri::command]
fn wipe_all(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    coord: tauri::State<SessionCoordLock>,
    expected_epoch: Option<String>,
) -> Result<NativeLockResult, String> {
    execute_atomic_reset_with_pgp_lock(
        &vault,
        &pgp_sessions,
        &pq_sessions,
        &coord,
        expected_epoch.as_deref(),
    )
}

#[tauri::command]
fn secure_shred_all(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    coord: tauri::State<SessionCoordLock>,
    expected_epoch: Option<String>,
) -> Result<NativeLockResult, String> {
    execute_atomic_reset_with_pgp_lock(
        &vault,
        &pgp_sessions,
        &pq_sessions,
        &coord,
        expected_epoch.as_deref(),
    )
}

/// Directly export the stored identity private key from native SQLite to a user-chosen absolute
/// file path or Android `content://` URI without ever sending usable private key armor into
/// WebView JS (`A02`, `R2-P0-01`).
///
/// Requires a live authorized unlocked session `(renderer_id, lock_gen, session_rev)` whose
/// fingerprint matches SQLite both before reading/unsealing and immediately before atomic commit;
/// rejects relative paths, app-managed directories, symlinks, and enforces `0o600` on Unix.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn export_identity_private_key_to_path<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    renderer_id: String,
    lock_gen: u64,
    session_rev: u64,
    dest_path: String,
) -> Result<(), String> {
    // 1. Live unlocked session authorization BEFORE reading SQLite or unsealing
    let active_fp = pgp_sessions
        .0
        .verify_active_session_fingerprint(&renderer_id, lock_gen, session_rev)
        .map_err(|e| e.to_string())?;
    if dest_path.trim().is_empty() {
        return Err("导出私钥目标路径为空".into());
    }
    let (stored, active_dir, profile_id, keystore) = {
        let guard = vault.0.lock().map_err(|_| "数据库被占用".to_string())?;
        let s = db::identity_get(&guard.conn)?
            .ok_or_else(|| "本机不存在可导出的身份私钥".to_string())?;
        (
            s,
            guard.active_dir.clone(),
            guard.active_profile_id.clone(),
            guard.keystore.clone(),
        )
    };
    if pigeon_core::bundle::normalize_fpr(&stored.fingerprint) != active_fp {
        return Err("活动解锁会话指纹与本机存储身份不一致，已中止私钥导出".into());
    }
    let (armor, backend_opt) =
        unseal_stored_private_key(&active_dir, &profile_id, &keystore, &stored.private_key)
            .map_err(StoredKeyError::into_fatal_string)?;
    update_backend_kind_if_active(&vault, &profile_id, backend_opt);
    if armor.is_empty() {
        return Err("导出私钥内容为空".into());
    }
    if db::is_content_uri(&dest_path) {
        tauri::Url::parse(dest_path.trim()).map_err(|e| format!("无效的目标 URI: {e}"))?;
        let staging_dir = active_dir.join(".export_staging");
        std::fs::create_dir_all(&staging_dir)
            .map_err(|e| format!("无法创建私钥导出暂存目录: {e}"))?;
        let temp = db::make_atomic_temp_path(&staging_dir.join("key_export.asc"))?;
        let bytes = armor.as_bytes();
        let stage_res = (|| -> Result<(), String> {
            let mut opts = std::fs::OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts
                .open(&temp)
                .map_err(|e| format!("创建私钥导出暂存文件失败: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("设置私钥暂存文件权限失败: {e}"))?;
            }
            f.write_all(bytes)
                .map_err(|e| format!("写入私钥导出暂存文件失败: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("同步私钥导出暂存文件失败: {e}"))?;
            Ok(())
        })();
        if let Err(err) = stage_res {
            let _ = std::fs::remove_file(&temp);
            return Err(err);
        }
        let copy_res = copy_staged_file_to_writer(&temp, bytes.len() as u64, || {
            // Re-verify live unlocked session immediately BEFORE opening/truncating content:// URI
            let fp2 = pgp_sessions
                .0
                .verify_active_session_fingerprint(&renderer_id, lock_gen, session_rev)
                .map_err(|e| e.to_string())?;
            if fp2 != active_fp {
                return Err("导出期间活动身份已变更，已中止私钥导出".into());
            }
            open_content_uri_writer(&app, &dest_path)
        });
        let _ = std::fs::remove_file(&temp);
        copy_res?;
        return Ok(());
    }
    db::write_private_text_file_atomic(&dest_path, &active_dir, &armor, || {
        let fp2 = pgp_sessions
            .0
            .verify_active_session_fingerprint(&renderer_id, lock_gen, session_rev)
            .map_err(|e| e.to_string())?;
        if fp2 != active_fp {
            return Err("导出期间活动身份已变更，已中止私钥导出".into());
        }
        Ok(())
    })
}

#[tauri::command]
fn write_text_file(app: tauri::AppHandle, path: String, contents: String) -> Result<(), String> {
    if db::is_content_uri(&path) {
        let mut f = open_content_uri_writer(&app, &path)?;
        let bytes = contents.as_bytes();
        f.write_all(bytes)
            .map_err(|e| format!("写入文档 URI 失败: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("同步文档 URI 失败: {e}"))?;
        return Ok(());
    }
    db::write_text_file(&path, &contents)
}

#[tauri::command]
fn export_stream_open(
    vault: tauri::State<ActiveVault>,
    streams: tauri::State<ExportStreams>,
    dest_path: String,
) -> Result<u64, String> {
    let active_dir = active_dir_clone(&vault)?;
    let entry = if db::is_content_uri(&dest_path) {
        // 先校验 URI 语法，随后全程写入应用私有暂存文件，仅在 finish 完整性校验通过后才打开截断 content:// 目标（P1-30）
        tauri::Url::parse(dest_path.trim()).map_err(|e| format!("无效的目标 URI: {e}"))?;
        let staging_dir = active_dir.join(".export_staging");
        std::fs::create_dir_all(&staging_dir)
            .map_err(|e| format!("无法创建导出暂存目录: {e}"))?;
        let temp = db::make_atomic_temp_path(&staging_dir.join("content_export.bin"))?;
        let file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp)
            .map_err(|e| format!("无法创建导出暂存文件: {e}"))?;
        ActiveExportStream {
            file: Some(file),
            content_uri_dest: Some(dest_path),
            temp_path: Some(temp),
            dest_path: None,
            written: 0,
        }
    } else {
        let resolved = db::normalize_fs_path(&dest_path);
        if resolved.is_empty() {
            return Err("导出文件路径为空".into());
        }
        let dest = PathBuf::from(&resolved);
        let temp = db::make_atomic_temp_path(&dest)?;
        let file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp)
            .map_err(|e| format!("无法创建临时导出文件 ({resolved}): {e}"))?;
        ActiveExportStream {
            file: Some(file),
            content_uri_dest: None,
            temp_path: Some(temp),
            dest_path: Some(dest),
            written: 0,
        }
    };
    let id = streams.next_id.fetch_add(1, Ordering::Relaxed);
    let mut map = streams.handles.lock().map_err(|_| "导出流句柄锁异常".to_string())?;
    map.insert(id, entry);
    Ok(id)
}

#[tauri::command]
fn export_stream_write(
    streams: tauri::State<ExportStreams>,
    handle_id: u64,
    data_b64: String,
) -> Result<u64, String> {
    let bytes = db::b64_decode(&data_b64)?;
    let mut map = streams.handles.lock().map_err(|_| "导出流句柄锁异常".to_string())?;
    let entry = map
        .get_mut(&handle_id)
        .ok_or_else(|| "导出流句柄不存在或已关闭".to_string())?;
    let file = entry
        .file
        .as_mut()
        .ok_or_else(|| "导出流已结束".to_string())?;
    file.write_all(&bytes)
        .map_err(|e| format!("流式写入导出文件失败: {e}"))?;
    entry.written = entry.written.saturating_add(bytes.len() as u64);
    Ok(entry.written)
}

#[tauri::command]
fn export_stream_finish(
    app: tauri::AppHandle,
    streams: tauri::State<ExportStreams>,
    handle_id: u64,
    expected_bytes: Option<u64>,
) -> Result<u64, String> {
    let mut entry = {
        let mut map = streams.handles.lock().map_err(|_| "导出流句柄锁异常".to_string())?;
        map.remove(&handle_id)
            .ok_or_else(|| "导出流句柄不存在或已关闭".to_string())?
    };
    let res = (|| -> Result<u64, String> {
        if let Some(exp) = expected_bytes {
            if entry.written != exp {
                return Err(format!(
                    "导出字节校验失败：预期 {exp} 字节，实际 {} 字节",
                    entry.written
                ));
            }
        }
        if let Some(file) = entry.file.take() {
            file.sync_all()
                .map_err(|e| format!("同步导出文件到磁盘失败: {e}"))?;
        }
        if let (Some(temp), Some(dest)) = (&entry.temp_path, &entry.dest_path) {
            let meta = std::fs::metadata(temp)
                .map_err(|e| format!("校验临时导出文件失败: {e}"))?;
            if meta.len() != entry.written {
                return Err(format!(
                    "磁盘长度校验失败：预期 {} 字节，实际 {} 字节",
                    entry.written,
                    meta.len()
                ));
            }
            db::commit_atomic_temp(temp, dest)?;
        } else if let (Some(temp), Some(uri)) = (&entry.temp_path, &entry.content_uri_dest) {
            copy_staged_file_to_writer(temp, entry.written, || open_content_uri_writer(&app, uri))?;
            let _ = std::fs::remove_file(temp);
        }
        Ok(entry.written)
    })();
    if res.is_err() {
        let _ = entry.file.take();
        if let Some(temp) = &entry.temp_path {
            let _ = std::fs::remove_file(temp);
        }
    }
    res
}

#[tauri::command]
fn export_stream_abort(streams: tauri::State<ExportStreams>, handle_id: u64) -> Result<(), String> {
    let removed = {
        let mut map = streams.handles.lock().map_err(|_| "导出流句柄锁异常".to_string())?;
        map.remove(&handle_id)
    };
    if let Some(mut entry) = removed {
        let _ = entry.file.take();
        entry.content_uri_dest = None;
        if let Some(temp) = entry.temp_path {
            let _ = std::fs::remove_file(temp);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn attachment_put_chunk(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    file_id: String,
    index: u32,
    data_b64: String,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<(), String> {
    // NEW-P0-02 & P1-07: 在同一 Vault 互斥锁临界区内完成会话代次与工作区代次校验及分片落盘
    with_vault(&vault, |c, app_dir| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        check_expected_epoch_in_tx(c, expected_epoch.as_deref())?;
        db::attachment_put_chunk(app_dir, &file_id, index, &data_b64)
    })
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn attachment_assemble(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    file_id: String,
    total_chunks: u32,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<u64, String> {
    with_vault(&vault, |c, app_dir| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        check_expected_epoch_in_tx(c, expected_epoch.as_deref())?;
        db::attachment_assemble(app_dir, &file_id, total_chunks)
    })
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn attachment_mark_verified(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    file_id: String,
    meta: Option<AttachmentVerifiedMeta>,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<(), String> {
    with_vault(&vault, |c, app_dir| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        check_expected_epoch_in_tx(c, expected_epoch.as_deref())?;
        db::attachment_mark_verified(app_dir, &file_id, meta.as_ref())
    })
}

#[tauri::command]
fn attachment_cleanup_unverified(
    vault: tauri::State<ActiveVault>,
    keep_storage_ids: Vec<String>,
    expected_epoch: Option<String>,
) -> Result<u64, String> {
    with_vault(&vault, |c, app_dir| {
        check_expected_epoch_in_tx(c, expected_epoch.as_deref())?;
        db::attachment_cleanup_unverified(app_dir, &keep_storage_ids)
    })
}

#[tauri::command]
fn attachment_info(vault: tauri::State<ActiveVault>, file_id: String) -> Result<AttachmentInfo, String> {
    with_vault(&vault, |_c, app_dir| db::attachment_info(app_dir, &file_id))
}

#[tauri::command]
fn attachment_read_chunk(
    vault: tauri::State<ActiveVault>,
    file_id: String,
    offset: u64,
    length: u64,
) -> Result<AttachmentChunkResult, String> {
    with_vault(&vault, |_c, app_dir| {
        db::attachment_read_chunk(app_dir, &file_id, offset, length)
    })
}

#[tauri::command]
fn attachment_save_to_path(
    app: tauri::AppHandle,
    vault: tauri::State<ActiveVault>,
    file_id: String,
    dest_path: String,
) -> Result<u64, String> {
    let active_dir = active_dir_clone(&vault)?;
    if db::is_content_uri(&dest_path) {
        // 先校验源文件可读再打开并截断文档 URI，避免源缺失破坏目标文档（P1-30）
        let info = db::attachment_info(&active_dir, &file_id)?;
        if !info.exists || !info.verified {
            return Err("本地附件文件不存在或尚未校验完成".into());
        }
        let mut src =
            std::fs::File::open(active_dir.join("attachments").join(format!("{file_id}.bin")))
                .map_err(|_| "本地附件文件不存在".to_string())?;
        let mut dst = open_content_uri_writer(&app, &dest_path)?;
        let mut buf = vec![0u8; 65_536];
        let mut written: u64 = 0;
        loop {
            let n = src.read(&mut buf).map_err(|e| format!("读取附件流失败: {e}"))?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).map_err(|e| format!("写入文档 URI 失败: {e}"))?;
            written += n as u64;
        }
        dst.sync_all().map_err(|e| format!("同步文档 URI 失败: {e}"))?;
        if written != info.size {
            return Err(format!("导出校验失败：预期 {} 字节，实际 {written} 字节", info.size));
        }
        return Ok(written);
    }
    db::attachment_save_to_path(&active_dir, &file_id, &dest_path)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn attachment_delete(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    file_id: String,
    expected_epoch: Option<String>,
    renderer_id: Option<String>,
    lock_gen: Option<u64>,
) -> Result<(), String> {
    with_vault(&vault, |c, app_dir| {
        check_optional_native_session_guard(
            &pgp_sessions,
            &pq_sessions,
            renderer_id.as_deref(),
            lock_gen,
        )?;
        check_expected_epoch_in_tx(c, expected_epoch.as_deref())?;
        db::attachment_delete(app_dir, &file_id)
    })
}

// ---------- pigeon-core 原生加速命令（纯 Rust 密码核心，后台线程池执行；仅覆盖 Rust 侧口令缓冲零化，IPC JSON 与 JS 字符串不在零化边界内） ----------

#[tauri::command]
async fn core_create_wipe_verifier(
    passphrase: String,
    iters: Option<u32>,
) -> Result<String, String> {
    let pass = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || match iters {
        Some(cost) => pigeon_core::kdf::create_wipe_verifier(&pass, cost).map_err(|e| e.to_string()),
        None => pigeon_core::kdf::create_wipe_verifier_default(&pass).map_err(|e| e.to_string()),
    })
    .await
    .map_err(|e| format!("KDF 计算任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_verify_wipe_passphrase(
    passphrase: String,
    stored_raw: Option<String>,
) -> Result<pigeon_core::kdf::PassphraseVerifyOutcome, String> {
    let pass = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        pigeon_core::kdf::verify_wipe_passphrase_detailed(&pass, stored_raw.as_deref())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("KDF 校验任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_create_primary_passphrase_verifier(
    passphrase: String,
    iters: Option<u32>,
) -> Result<String, String> {
    let pass = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || match iters {
        Some(cost) => pigeon_core::kdf::create_primary_passphrase_verifier(&pass, cost)
            .map_err(|e| e.to_string()),
        None => pigeon_core::kdf::create_primary_passphrase_verifier_default(&pass)
            .map_err(|e| e.to_string()),
    })
    .await
    .map_err(|e| format!("KDF 计算任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_verify_primary_passphrase(
    passphrase: String,
    stored_raw: Option<String>,
) -> Result<pigeon_core::kdf::PassphraseVerifyOutcome, String> {
    let pass = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        pigeon_core::kdf::verify_primary_passphrase_detailed(&pass, stored_raw.as_deref())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("KDF 校验任务异常中止: {e}"))?
}

// ---------- pigeon-core Phase 3: 纯 Rust OpenPGP 与 Rust 驻留私钥会话隔离命令 ----------

#[tauri::command]
async fn core_pgp_init_session(
    sessions: tauri::State<'_, PgpSessions>,
    pq_sessions: tauri::State<'_, PqSessions>,
    coord: tauri::State<'_, SessionCoordLock>,
) -> Result<NativeSessionInitResult, String> {
    let store = Arc::clone(&sessions.0);
    let pq_store = Arc::clone(&pq_sessions.0);
    let coord_lock = Arc::clone(&coord.0);
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = coord_lock
            .lock()
            .map_err(|_| "原生会话协同锁异常".to_string())?;
        let init = store.init_session().map_err(|e| e.to_string())?;
        let pq_session_rev = pq_store
            .sync_init_session(&init.renderer_id, init.floor)
            .map_err(|e| e.to_string())?;
        Ok(NativeSessionInitResult {
            renderer_id: init.renderer_id,
            floor: init.floor,
            session_rev: init.session_rev,
            pq_session_rev,
        })
    })
    .await
    .map_err(|e| format!("PGP 会话初始化任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_generate_identity(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    lock_gen: u64,
    name: String,
    email: String,
    passphrase: Option<String>,
    curve: pigeon_core::pgp::CurveId,
) -> Result<pigeon_core::pgp::GeneratedKey, String> {
    let store = Arc::clone(&sessions.0);
    // R2-P1-04: Reserve pending key slot synchronously at entry BEFORE spawning keygen work
    let reservation = store
        .begin_pending_issuance(&renderer_id, lock_gen)
        .map_err(|e| e.to_string())?;
    let pass = passphrase.map(Zeroizing::new);
    tauri::async_runtime::spawn_blocking(move || {
        let gen = pigeon_core::pgp::generate_identity(
            &name,
            &email,
            pass.as_ref().map(|p| p.as_str()),
            curve,
        )
        .map_err(|e| e.to_string())?;
        // A02 & R2-P1-04: Re-checks live renderer & lock_gen before inserting opaque handle
        let handle_token = reservation
            .commit(Zeroizing::new(gen.private_key))
            .map_err(|e| e.to_string())?;
        Ok(pigeon_core::pgp::GeneratedKey {
            public_key: gen.public_key,
            private_key: handle_token,
            fingerprint: gen.fingerprint,
        })
    })
    .await
    .map_err(|e| format!("PGP 密钥生成任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_inspect_public_key(
    armored: String,
) -> Result<pigeon_core::pgp::KeyInfo, String> {
    tauri::async_runtime::spawn_blocking(move || {
        pigeon_core::pgp::inspect_public_key(&armored).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PGP 公钥解析任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_binary_public_key_to_armored(data_b64: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let bytes = pigeon_core::pgp::decode_strict_b64_bounded(
            &data_b64,
            "binary public key",
            pigeon_core::pgp::MAX_PGP_BINARY_KEY_BYTES,
        )
        .map_err(|e| e.to_string())?;
        pigeon_core::pgp::binary_public_key_to_armored(&bytes).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PGP 二进制公钥转换任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_binary_private_key_to_armored(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    lock_gen: u64,
    data_b64: String,
) -> Result<String, String> {
    let store = Arc::clone(&sessions.0);
    let reservation = store
        .begin_pending_issuance(&renderer_id, lock_gen)
        .map_err(|e| e.to_string())?;
    let raw_b64 = Zeroizing::new(data_b64);
    tauri::async_runtime::spawn_blocking(move || {
        let bytes = Zeroizing::new(
            pigeon_core::pgp::decode_strict_b64_bounded(
                &raw_b64,
                "binary private key",
                pigeon_core::pgp::MAX_PGP_BINARY_KEY_BYTES,
            )
            .map_err(|e| e.to_string())?,
        );
        let armor = Zeroizing::new(
            pigeon_core::pgp::binary_private_key_to_armored(&bytes).map_err(|e| e.to_string())?,
        );
        // A02 & R2-P1-04: Re-checks live renderer & lock_gen before inserting opaque handle
        reservation.commit(armor).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PGP 二进制私钥转换任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_import_identity(
    sessions: tauri::State<'_, PgpSessions>,
    vault: tauri::State<'_, ActiveVault>,
    renderer_id: String,
    lock_gen: u64,
    armored_private_key: String,
    passphrase: String,
) -> Result<pigeon_core::pgp::PgpUnlockOutcome<pigeon_core::pgp::ImportedIdentity>, String> {
    let store = Arc::clone(&sessions.0);
    let reservation = store
        .begin_pending_issuance(&renderer_id, lock_gen)
        .map_err(|e| e.to_string())?;
    let resolved = match resolve_stored_or_pending_key_for_auth(
        &vault,
        &store,
        &renderer_id,
        lock_gen,
        &armored_private_key,
    ) {
        Ok(r) => r,
        Err(StoredKeyError::AuthenticatedCorruption(reason)) => {
            return Ok(pigeon_core::pgp::PgpUnlockOutcome::Corrupted { reason });
        }
        Err(StoredKeyError::Fatal(msg)) => return Err(msg),
    };
    let pass = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        match pigeon_core::pgp::import_identity(&resolved, &pass) {
            pigeon_core::pgp::PgpUnlockOutcome::Ok { mut value } => {
                let armor = Zeroizing::new(std::mem::take(&mut value.private_key));
                let handle_token = reservation.commit(armor).map_err(|e| e.to_string())?;
                value.private_key = handle_token;
                Ok(pigeon_core::pgp::PgpUnlockOutcome::Ok { value })
            }
            other => {
                drop(reservation);
                store
                    .verify_renderer_and_gen(&renderer_id, lock_gen)
                    .map_err(|e| e.to_string())?;
                Ok(other)
            }
        }
    })
    .await
    .map_err(|e| format!("PGP 私钥导入任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_verify_passphrase(
    sessions: tauri::State<'_, PgpSessions>,
    vault: tauri::State<'_, ActiveVault>,
    renderer_id: String,
    lock_gen: u64,
    armored_private_key: String,
    passphrase: String,
) -> Result<pigeon_core::pgp::PgpUnlockOutcome<()>, String> {
    let store = Arc::clone(&sessions.0);
    let resolved = match resolve_stored_or_pending_key_for_auth(
        &vault,
        &store,
        &renderer_id,
        lock_gen,
        &armored_private_key,
    ) {
        Ok(r) => r,
        Err(StoredKeyError::AuthenticatedCorruption(reason)) => {
            return Ok(pigeon_core::pgp::PgpUnlockOutcome::Corrupted { reason });
        }
        Err(StoredKeyError::Fatal(msg)) => return Err(msg),
    };
    let pass = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        let out = pigeon_core::pgp::verify_passphrase_local(&resolved, &pass);
        store
            .verify_renderer_and_gen(&renderer_id, lock_gen)
            .map_err(|e| e.to_string())?;
        Ok(out)
    })
    .await
    .map_err(|e| format!("PGP 口令验证任务异常中止: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn core_pgp_change_passphrase(
    sessions: tauri::State<'_, PgpSessions>,
    vault: tauri::State<'_, ActiveVault>,
    renderer_id: String,
    lock_gen: u64,
    armored_private_key: String,
    old_pass: String,
    new_pass: String,
) -> Result<pigeon_core::pgp::PgpUnlockOutcome<String>, String> {
    let store = Arc::clone(&sessions.0);
    let reservation = store
        .begin_pending_issuance(&renderer_id, lock_gen)
        .map_err(|e| e.to_string())?;
    let resolved = match resolve_stored_or_pending_key_for_auth(
        &vault,
        &store,
        &renderer_id,
        lock_gen,
        &armored_private_key,
    ) {
        Ok(r) => r,
        Err(StoredKeyError::AuthenticatedCorruption(reason)) => {
            return Ok(pigeon_core::pgp::PgpUnlockOutcome::Corrupted { reason });
        }
        Err(StoredKeyError::Fatal(msg)) => return Err(msg),
    };
    let old_p = Zeroizing::new(old_pass);
    let new_p = Zeroizing::new(new_pass);
    tauri::async_runtime::spawn_blocking(move || {
        match pigeon_core::pgp::change_passphrase(&resolved, &old_p, &new_p) {
            pigeon_core::pgp::PgpUnlockOutcome::Ok { value } => {
                // A02 & R2-P1-04: Return opaque handle token and enforce live renderer/gen before insert
                let token = reservation
                    .commit(Zeroizing::new(value))
                    .map_err(|e| e.to_string())?;
                Ok(pigeon_core::pgp::PgpUnlockOutcome::Ok { value: token })
            }
            other => {
                drop(reservation);
                store
                    .verify_renderer_and_gen(&renderer_id, lock_gen)
                    .map_err(|e| e.to_string())?;
                Ok(other)
            }
        }
    })
    .await
    .map_err(|e| format!("PGP 修改口令任务异常中止: {e}"))?
}

/// Strictly re-encrypt a private key under a non-empty backup passphrase for full encrypted backup
/// export (`A02`, `R2-P0-02`, `R2-P1-05`). Requires a live unlocked active session verified both
/// before reading/unsealing and again before returning encrypted backup armor.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn core_pgp_export_protected_private_key(
    sessions: tauri::State<'_, PgpSessions>,
    vault: tauri::State<'_, ActiveVault>,
    renderer_id: String,
    lock_gen: u64,
    session_rev: u64,
    armored_private_key: String,
    old_pass: String,
    backup_pass: String,
) -> Result<pigeon_core::pgp::PgpUnlockOutcome<String>, String> {
    let store = Arc::clone(&sessions.0);
    let active_fp = store
        .verify_active_session_fingerprint(&renderer_id, lock_gen, session_rev)
        .map_err(|e| e.to_string())?;
    let resolved = if armored_private_key == pigeon_core::pgp::STORED_KEY_SENTINEL {
        let (stored, active_dir, profile_id, keystore) = {
            let guard = vault.0.lock().map_err(|_| "数据库被占用".to_string())?;
            let s = db::identity_get(&guard.conn)?
                .ok_or_else(|| "本机身份不存在或已被清理".to_string())?;
            (
                s,
                guard.active_dir.clone(),
                guard.active_profile_id.clone(),
                guard.keystore.clone(),
            )
        };
        if pigeon_core::bundle::normalize_fpr(&stored.fingerprint) != active_fp {
            return Err("活动解锁会话指纹与本机存储身份不一致，拒绝导出受保护备份私钥".into());
        }
        match unseal_stored_private_key(&active_dir, &profile_id, &keystore, &stored.private_key) {
            Ok((r, backend_opt)) => {
                update_backend_kind_if_active(&vault, &profile_id, backend_opt);
                r
            }
            Err(StoredKeyError::AuthenticatedCorruption(reason)) => {
                return Ok(pigeon_core::pgp::PgpUnlockOutcome::Corrupted { reason });
            }
            Err(StoredKeyError::Fatal(msg)) => return Err(msg),
        }
    } else if armored_private_key.starts_with(pigeon_core::pgp::PENDING_KEY_HANDLE_PREFIX) {
        store
            .get_pending_key(&renderer_id, lock_gen, &armored_private_key)
            .map_err(|e| e.to_string())?
    } else {
        Zeroizing::new(armored_private_key)
    };
    let old_p = Zeroizing::new(old_pass);
    let backup_p = Zeroizing::new(backup_pass);
    tauri::async_runtime::spawn_blocking(move || {
        let out = pigeon_core::pgp::export_protected_private_key(&resolved, &old_p, &backup_p);
        let fp2 = store
            .verify_active_session_fingerprint(&renderer_id, lock_gen, session_rev)
            .map_err(|e| e.to_string())?;
        if fp2 != active_fp {
            return Err("备份私钥导出期间活动会话已变更，结果已丢弃".into());
        }
        Ok(out)
    })
    .await
    .map_err(|e| format!("PGP 受保护备份私钥导出任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_discard_pending_key(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    key_handle: String,
) -> Result<(), String> {
    let store = Arc::clone(&sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .discard_pending_key(&renderer_id, &key_handle)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PGP 待提交私钥句柄清理任务异常中止: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn core_pgp_stage_decrypt(
    sessions: tauri::State<'_, PgpSessions>,
    vault: tauri::State<'_, ActiveVault>,
    renderer_id: String,
    armored_private_key: String,
    passphrase: String,
    lock_gen: u64,
    request_id: String,
) -> Result<pigeon_core::pgp::PgpUnlockOutcome<pigeon_core::pgp::StagedKeyInfo>, String> {
    let store = Arc::clone(&sessions.0);
    // R2-P0-02 & R2-P1-02: Reserve stage slot with client-known request_id BEFORE reading DB
    let reservation = store
        .begin_stage_decrypt(&renderer_id, lock_gen, &request_id)
        .map_err(|e| e.to_string())?;
    let resolved = match resolve_stored_or_pending_key_for_auth(
        &vault,
        &store,
        &renderer_id,
        lock_gen,
        &armored_private_key,
    ) {
        Ok(r) => r,
        Err(StoredKeyError::AuthenticatedCorruption(reason)) => {
            return Ok(pigeon_core::pgp::PgpUnlockOutcome::Corrupted { reason });
        }
        Err(StoredKeyError::Fatal(msg)) => return Err(msg),
    };
    let pass = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .complete_stage_decrypt(reservation, &resolved, &pass)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PGP 私钥暂存解密任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_cancel_stage_request(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    request_id: String,
    lock_gen: u64,
) -> Result<usize, String> {
    let store = Arc::clone(&sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .cancel_stage_request(&renderer_id, &request_id, lock_gen)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PGP 取消暂存解密请求任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_commit_staged(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    handle_id: String,
    lock_gen: u64,
    expected_session_rev: u64,
    commit_token: String,
) -> Result<pigeon_core::pgp::CommitResult, String> {
    let store = Arc::clone(&sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .commit_staged(
                &renderer_id,
                &handle_id,
                lock_gen,
                expected_session_rev,
                &commit_token,
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PGP 会话提交任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_revoke_commit_or_staged(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    handle_id: Option<String>,
    commit_token: String,
    lock_gen: u64,
) -> Result<u64, String> {
    let store = Arc::clone(&sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .revoke_commit_or_staged(&renderer_id, handle_id.as_deref(), &commit_token, lock_gen)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PGP 定向撤销提交任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_discard_staged(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    handle_id: String,
) -> Result<(), String> {
    let store = Arc::clone(&sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .discard_staged(&renderer_id, &handle_id)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PGP 暂存句柄清理任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_discard_staged_for_gen(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    lock_gen: u64,
) -> Result<usize, String> {
    let store = Arc::clone(&sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .discard_staged_for_gen(&renderer_id, lock_gen)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PGP 按代次清理暂存句柄任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_lock(
    sessions: tauri::State<'_, PgpSessions>,
    pq_sessions: tauri::State<'_, PqSessions>,
    coord: tauri::State<'_, SessionCoordLock>,
    renderer_id: String,
    min_valid_gen: u64,
) -> Result<NativeLockResult, String> {
    let store = Arc::clone(&sessions.0);
    let pq_store = Arc::clone(&pq_sessions.0);
    let coord_lock = Arc::clone(&coord.0);
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = coord_lock
            .lock()
            .map_err(|_| "原生会话协同锁异常".to_string())?;
        let locked = store
            .lock(&renderer_id, min_valid_gen)
            .map_err(|e| e.to_string())?;
        let pq_session_rev = pq_store
            .sync_lock(&renderer_id, min_valid_gen, locked.floor)
            .map_err(|e| e.to_string())?;
        Ok(NativeLockResult {
            floor: locked.floor,
            session_rev: locked.session_rev,
            pq_session_rev,
        })
    })
    .await
    .map_err(|e| format!("PGP 会话锁定任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_encrypt_for(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    lock_gen: u64,
    session_rev: u64,
    plaintext: String,
    recipient_pub_armor: String,
) -> Result<String, String> {
    let store = Arc::clone(&sessions.0);
    let plain = Zeroizing::new(plaintext);
    tauri::async_runtime::spawn_blocking(move || {
        let ct = store
            .encrypt_for_active(
                &renderer_id,
                lock_gen,
                session_rev,
                &plain,
                &recipient_pub_armor,
            )
            .map_err(|e| e.to_string())?;
        Ok(pigeon_core::pgp::encode_b64(&ct))
    })
    .await
    .map_err(|e| format!("PGP 加密任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_encrypt_for_many(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    lock_gen: u64,
    session_rev: u64,
    plaintext: String,
    recipient_pub_armors: Vec<String>,
) -> Result<String, String> {
    let store = Arc::clone(&sessions.0);
    let plain = Zeroizing::new(plaintext);
    tauri::async_runtime::spawn_blocking(move || {
        let refs: Vec<&str> = recipient_pub_armors.iter().map(String::as_str).collect();
        let ct = store
            .encrypt_for_many_active(&renderer_id, lock_gen, session_rev, &plain, &refs)
            .map_err(|e| e.to_string())?;
        Ok(pigeon_core::pgp::encode_b64(&ct))
    })
    .await
    .map_err(|e| format!("PGP 多收件人加密任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_encrypt_with_staged(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    handle_id: String,
    lock_gen: u64,
    plaintext: String,
    recipient_pub_armor: String,
) -> Result<String, String> {
    let store = Arc::clone(&sessions.0);
    let plain = Zeroizing::new(plaintext);
    tauri::async_runtime::spawn_blocking(move || {
        let ct = store
            .encrypt_with_staged(
                &renderer_id,
                &handle_id,
                lock_gen,
                &plain,
                &recipient_pub_armor,
            )
            .map_err(|e| e.to_string())?;
        Ok(pigeon_core::pgp::encode_b64(&ct))
    })
    .await
    .map_err(|e| format!("PGP 暂存私钥加密任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_encrypt_with_armored(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    lock_gen: u64,
    plaintext: String,
    recipient_pub_armor: String,
    sender_private_key_armored: String,
    passphrase: String,
) -> Result<String, String> {
    let store = Arc::clone(&sessions.0);
    let (resolved, is_pending_handle) = resolve_ephemeral_or_pending_key_only(
        &store,
        &renderer_id,
        lock_gen,
        &sender_private_key_armored,
    )?;
    let plain = Zeroizing::new(plaintext);
    let pass = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        let ct =
            pigeon_core::pgp::encrypt_with_armored(&plain, &recipient_pub_armor, &resolved, &pass)
                .map_err(|e| e.to_string())?;
        if is_pending_handle {
            store
                .verify_pending_key_still_valid(&renderer_id, lock_gen, &sender_private_key_armored)
                .map_err(|e| e.to_string())?;
        } else {
            store
                .verify_renderer_and_gen(&renderer_id, lock_gen)
                .map_err(|e| e.to_string())?;
        }
        Ok(pigeon_core::pgp::encode_b64(&ct))
    })
    .await
    .map_err(|e| format!("PGP 临时私钥加密任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_decrypt_from(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    lock_gen: u64,
    session_rev: u64,
    binary_b64: String,
    verification_pub_armor: Option<String>,
) -> Result<pigeon_core::pgp::DecryptResult, String> {
    let store = Arc::clone(&sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        let binary = pigeon_core::pgp::decode_strict_b64_bounded(
            &binary_b64,
            "pgp ciphertext",
            pigeon_core::pgp::MAX_PGP_MESSAGE_BYTES,
        )
        .map_err(|e| e.to_string())?;
        store
            .decrypt_from_active(
                &renderer_id,
                lock_gen,
                session_rev,
                &binary,
                verification_pub_armor.as_deref(),
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PGP 解密任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_peek_signer_key_id(binary_b64: String) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let binary = pigeon_core::pgp::decode_strict_b64_bounded(
            &binary_b64,
            "pgp message",
            pigeon_core::pgp::MAX_PGP_MESSAGE_BYTES,
        )
        .map_err(|e| e.to_string())?;
        Ok(pigeon_core::pgp::peek_signer_key_id(&binary))
    })
    .await
    .map_err(|e| format!("PGP 签名者探测任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_sign_detached(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    lock_gen: u64,
    session_rev: u64,
    data_b64: String,
) -> Result<String, String> {
    let store = Arc::clone(&sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        let data = pigeon_core::pgp::decode_strict_b64_bounded(
            &data_b64,
            "sign payload",
            pigeon_core::pgp::MAX_PGP_MESSAGE_BYTES,
        )
        .map_err(|e| e.to_string())?;
        store
            .sign_detached_active(&renderer_id, lock_gen, session_rev, &data)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PGP 分离签名任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_sign_detached_with_staged(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    handle_id: String,
    lock_gen: u64,
    data_b64: String,
) -> Result<String, String> {
    let store = Arc::clone(&sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        let data = pigeon_core::pgp::decode_strict_b64_bounded(
            &data_b64,
            "sign payload",
            pigeon_core::pgp::MAX_PGP_MESSAGE_BYTES,
        )
        .map_err(|e| e.to_string())?;
        store
            .sign_detached_with_staged(&renderer_id, &handle_id, lock_gen, &data)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PGP 暂存分离签名任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_sign_detached_with_armored(
    sessions: tauri::State<'_, PgpSessions>,
    renderer_id: String,
    lock_gen: u64,
    data_b64: String,
    armored_private_key: String,
    passphrase: String,
) -> Result<String, String> {
    let store = Arc::clone(&sessions.0);
    let (resolved, is_pending_handle) = resolve_ephemeral_or_pending_key_only(
        &store,
        &renderer_id,
        lock_gen,
        &armored_private_key,
    )?;
    let pass = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        let data = pigeon_core::pgp::decode_strict_b64_bounded(
            &data_b64,
            "sign payload",
            pigeon_core::pgp::MAX_PGP_MESSAGE_BYTES,
        )
        .map_err(|e| e.to_string())?;
        let sig = pigeon_core::pgp::sign_detached_with_private_key_b64(&data, &resolved, &pass)
            .map_err(|e| e.to_string())?;
        if is_pending_handle {
            store
                .verify_pending_key_still_valid(&renderer_id, lock_gen, &armored_private_key)
                .map_err(|e| e.to_string())?;
        } else {
            store
                .verify_renderer_and_gen(&renderer_id, lock_gen)
                .map_err(|e| e.to_string())?;
        }
        Ok(sig)
    })
    .await
    .map_err(|e| format!("PGP 临时分离签名任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_verify_detached(
    data_b64: String,
    sig_b64: String,
    armored_public_key: String,
) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let data = pigeon_core::pgp::decode_strict_b64_bounded(
            &data_b64,
            "verify payload",
            pigeon_core::pgp::MAX_PGP_MESSAGE_BYTES,
        )
        .map_err(|e| e.to_string())?;
        Ok(pigeon_core::pgp::verify_detached_b64(
            &data,
            &sig_b64,
            &armored_public_key,
        ))
    })
    .await
    .map_err(|e| format!("PGP 分离验签任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pgp_safety_number_v1(fpr_a: String, fpr_b: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        Ok(pigeon_core::pgp::safety_number_v1(&fpr_a, &fpr_b))
    })
    .await
    .map_err(|e| format!("PGP 安全码计算任务异常中止: {e}"))?
}

// ---------- pigeon-core Phase 4: Rust 驻留 PQ 密钥环 / PigeonSeal v2 / LocalCrypto 会话隔离命令 ----------

#[tauri::command]
async fn core_pq_create_keyring(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    lock_gen: u64,
    passphrase: String,
    now_ms: Option<i64>,
) -> Result<pigeon_core::pq_session::PqCreateResult, String> {
    let store = Arc::clone(&pq_sessions.0);
    let reservation = store
        .begin_pending_issuance(&renderer_id, lock_gen)
        .map_err(|e| e.to_string())?;
    let pass = Zeroizing::new(passphrase);
    let ts = resolve_now_ms(now_ms)?;
    tauri::async_runtime::spawn_blocking(move || {
        let (protected, meta) =
            pigeon_core::pq_session::create_protected_keyring_in_rust(&pass, ts)
                .map_err(|e| e.to_string())?;
        let pending_pq_handle = reservation.commit(protected).map_err(|e| e.to_string())?;
        Ok(pigeon_core::pq_session::PqCreateResult {
            pending_pq_handle,
            meta,
        })
    })
    .await
    .map_err(|e| format!("PQ 密钥环创建任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pq_discard_pending(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    handle: String,
) -> Result<(), String> {
    let store = Arc::clone(&pq_sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .discard_pending_pq(&renderer_id, &handle)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PQ 待提交句柄清理任务异常中止: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn core_pq_stage_unprotect(
    pq_sessions: tauri::State<'_, PqSessions>,
    vault: tauri::State<'_, ActiveVault>,
    renderer_id: String,
    lock_gen: u64,
    request_id: String,
    pq_ref: String,
    passphrase: String,
) -> Result<pigeon_core::pq_session::PqUnlockOutcome<pigeon_core::pq_session::PqStageResult>, String>
{
    let store = Arc::clone(&pq_sessions.0);
    let reservation = store
        .begin_stage_unprotect(&renderer_id, lock_gen, &request_id)
        .map_err(|e| e.to_string())?;
    let resolved = match resolve_stored_or_pending_pq_for_auth(
        &vault,
        &store,
        &renderer_id,
        lock_gen,
        &pq_ref,
    ) {
        Ok(r) => r,
        Err(StoredKeyError::AuthenticatedCorruption(reason)) => {
            drop(reservation);
            store
                .verify_renderer_and_gen(&renderer_id, lock_gen)
                .map_err(|e| e.to_string())?;
            return Ok(pigeon_core::pq_session::PqUnlockOutcome::Corrupted { reason });
        }
        Err(StoredKeyError::Fatal(msg)) => return Err(msg),
    };
    let pass = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        match pigeon_core::pq_session::unprotect_keyring_for_session(&resolved, &pass)
            .map_err(|e| e.to_string())?
        {
            pigeon_core::pq_session::PqUnlockOutcome::Ok {
                value: (owned, dek, was_legacy_plaintext),
            } => {
                let staged = reservation
                    .finish_ok(owned, dek, was_legacy_plaintext)
                    .map_err(|e| e.to_string())?;
                Ok(pigeon_core::pq_session::PqUnlockOutcome::Ok { value: staged })
            }
            pigeon_core::pq_session::PqUnlockOutcome::PassphraseMismatch { reason } => {
                drop(reservation);
                store
                    .verify_renderer_and_gen(&renderer_id, lock_gen)
                    .map_err(|e| e.to_string())?;
                Ok(pigeon_core::pq_session::PqUnlockOutcome::PassphraseMismatch { reason })
            }
            pigeon_core::pq_session::PqUnlockOutcome::Corrupted { reason } => {
                drop(reservation);
                store
                    .verify_renderer_and_gen(&renderer_id, lock_gen)
                    .map_err(|e| e.to_string())?;
                Ok(pigeon_core::pq_session::PqUnlockOutcome::Corrupted { reason })
            }
        }
    })
    .await
    .map_err(|e| format!("PQ 密钥环暂存解封任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pq_cancel_stage_request(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    request_id: String,
    lock_gen: u64,
) -> Result<usize, String> {
    let store = Arc::clone(&pq_sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .cancel_stage_request(&renderer_id, &request_id, lock_gen)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PQ 暂存解封取消任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pq_discard_staged(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    handle_id: String,
) -> Result<(), String> {
    let store = Arc::clone(&pq_sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .discard_staged(&renderer_id, &handle_id)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PQ 暂存句柄清理任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pq_commit_staged(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    handle_id: String,
    lock_gen: u64,
    expected_pq_session_rev: u64,
    commit_token: String,
) -> Result<pigeon_core::pq_session::PqCommitResult, String> {
    let store = Arc::clone(&pq_sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .commit_staged(
                &renderer_id,
                &handle_id,
                lock_gen,
                expected_pq_session_rev,
                &commit_token,
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PQ 会话提交任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pq_revoke_commit_or_staged(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    handle_id: Option<String>,
    commit_token: String,
    lock_gen: u64,
) -> Result<u64, String> {
    let store = Arc::clone(&pq_sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .revoke_commit_or_staged(&renderer_id, handle_id.as_deref(), &commit_token, lock_gen)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PQ 定向撤销提交任务异常中止: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn core_pq_verify_passphrase(
    pq_sessions: tauri::State<'_, PqSessions>,
    vault: tauri::State<'_, ActiveVault>,
    renderer_id: String,
    lock_gen: u64,
    pq_ref: String,
    passphrase: String,
) -> Result<pigeon_core::pq_session::PqUnlockOutcome<()>, String> {
    let store = Arc::clone(&pq_sessions.0);
    let resolved = match resolve_stored_or_pending_pq_for_auth(
        &vault,
        &store,
        &renderer_id,
        lock_gen,
        &pq_ref,
    ) {
        Ok(r) => r,
        Err(StoredKeyError::AuthenticatedCorruption(reason)) => {
            store
                .verify_renderer_and_gen(&renderer_id, lock_gen)
                .map_err(|e| e.to_string())?;
            return Ok(pigeon_core::pq_session::PqUnlockOutcome::Corrupted { reason });
        }
        Err(StoredKeyError::Fatal(msg)) => return Err(msg),
    };
    let pass = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        let out = pigeon_core::pq_session::verify_keyring_passphrase_local(&resolved, &pass)
            .map_err(|e| e.to_string())?;
        store
            .verify_renderer_and_gen(&renderer_id, lock_gen)
            .map_err(|e| e.to_string())?;
        Ok(out)
    })
    .await
    .map_err(|e| format!("PQ 口令校验任务异常中止: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn core_pq_reprotect(
    pq_sessions: tauri::State<'_, PqSessions>,
    vault: tauri::State<'_, ActiveVault>,
    renderer_id: String,
    lock_gen: u64,
    pq_ref: String,
    old_pass: String,
    new_pass: String,
) -> Result<pigeon_core::pq_session::PqUnlockOutcome<pigeon_core::pq_session::PqCreateResult>, String>
{
    let store = Arc::clone(&pq_sessions.0);
    let reservation = store
        .begin_pending_issuance(&renderer_id, lock_gen)
        .map_err(|e| e.to_string())?;
    let resolved = match resolve_stored_or_pending_pq_for_auth(
        &vault,
        &store,
        &renderer_id,
        lock_gen,
        &pq_ref,
    ) {
        Ok(r) => r,
        Err(StoredKeyError::AuthenticatedCorruption(reason)) => {
            drop(reservation);
            store
                .verify_renderer_and_gen(&renderer_id, lock_gen)
                .map_err(|e| e.to_string())?;
            return Ok(pigeon_core::pq_session::PqUnlockOutcome::Corrupted { reason });
        }
        Err(StoredKeyError::Fatal(msg)) => return Err(msg),
    };
    let old_p = Zeroizing::new(old_pass);
    let new_p = Zeroizing::new(new_pass);
    tauri::async_runtime::spawn_blocking(move || {
        match pigeon_core::pq_session::reprotect_keyring_in_rust(&resolved, &old_p, &new_p)
            .map_err(|e| e.to_string())?
        {
            pigeon_core::pq_session::PqUnlockOutcome::Ok {
                value: (protected, meta),
            } => {
                let pending_pq_handle =
                    reservation.commit(protected).map_err(|e| e.to_string())?;
                Ok(pigeon_core::pq_session::PqUnlockOutcome::Ok {
                    value: pigeon_core::pq_session::PqCreateResult {
                        pending_pq_handle,
                        meta,
                    },
                })
            }
            pigeon_core::pq_session::PqUnlockOutcome::PassphraseMismatch { reason } => {
                drop(reservation);
                store
                    .verify_renderer_and_gen(&renderer_id, lock_gen)
                    .map_err(|e| e.to_string())?;
                Ok(pigeon_core::pq_session::PqUnlockOutcome::PassphraseMismatch { reason })
            }
            pigeon_core::pq_session::PqUnlockOutcome::Corrupted { reason } => {
                drop(reservation);
                store
                    .verify_renderer_and_gen(&renderer_id, lock_gen)
                    .map_err(|e| e.to_string())?;
                Ok(pigeon_core::pq_session::PqUnlockOutcome::Corrupted { reason })
            }
        }
    })
    .await
    .map_err(|e| format!("PQ 重加密任务异常中止: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn core_pq_stage_rotate_kem(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    lock_gen: u64,
    pq_session_rev: u64,
    request_id: String,
    passphrase: String,
    grace_days: Option<u32>,
    now_ms: Option<i64>,
) -> Result<pigeon_core::pq_session::PqRotateStageResult, String> {
    let store = Arc::clone(&pq_sessions.0);
    let pass = Zeroizing::new(passphrase);
    let days = grace_days.unwrap_or(14);
    let ts = resolve_now_ms(now_ms)?;
    tauri::async_runtime::spawn_blocking(move || {
        store
            .stage_rotate_kem_with_active(
                &renderer_id,
                lock_gen,
                pq_session_rev,
                &request_id,
                &pass,
                days,
                ts,
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PQ 封装钥轮换暂存任务异常中止: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn core_pq_stage_prune_retiring_kem(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    lock_gen: u64,
    pq_session_rev: u64,
    request_id: String,
    passphrase: String,
    now_ms: Option<i64>,
) -> Result<Option<pigeon_core::pq_session::PqRotateStageResult>, String> {
    let store = Arc::clone(&pq_sessions.0);
    let pass = Zeroizing::new(passphrase);
    let ts = resolve_now_ms(now_ms)?;
    tauri::async_runtime::spawn_blocking(move || {
        store
            .stage_prune_retiring_kem_with_active(
                &renderer_id,
                lock_gen,
                pq_session_rev,
                &request_id,
                &pass,
                ts,
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PQ 过期封装钥清理暂存任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pq_export_protected_keyring(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    lock_gen: u64,
    pq_session_rev: u64,
    backup_passphrase: String,
    now_ms: Option<i64>,
) -> Result<String, String> {
    let store = Arc::clone(&pq_sessions.0);
    let pass = Zeroizing::new(backup_passphrase);
    let ts = resolve_now_ms(now_ms)?;
    tauri::async_runtime::spawn_blocking(move || {
        store
            .export_protected_keyring_with_active_at(
                &renderer_id,
                lock_gen,
                pq_session_rev,
                &pass,
                Some(ts),
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PQ 备份密钥环导出任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pq_build_bundle(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    lock_gen: u64,
    pq_session_rev: Option<u64>,
    handle_id: Option<String>,
    req: pigeon_core::pq_session::BuildBundleRequest,
) -> Result<pigeon_core::bundle::BundleV2, String> {
    let store = Arc::clone(&pq_sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .build_bundle_with_session(
                &renderer_id,
                lock_gen,
                pq_session_rev,
                handle_id.as_deref(),
                &req,
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PQ 密钥束构建任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_pq_sign_cert(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    lock_gen: u64,
    pq_session_rev: u64,
    req: pigeon_core::pq_session::SignCertRequest,
) -> Result<pigeon_core::bundle::Cert, String> {
    let store = Arc::clone(&pq_sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .sign_cert_with_active(&renderer_id, lock_gen, pq_session_rev, &req)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PQ 组织证书签发任务异常中止: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn core_pq_sign_revocation(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    lock_gen: u64,
    pq_session_rev: u64,
    issuer_fpr: String,
    subject: String,
    reason: String,
    now_ms: Option<i64>,
) -> Result<pigeon_core::bundle::Revocation, String> {
    let store = Arc::clone(&pq_sessions.0);
    let ts = resolve_now_ms(now_ms)?;
    tauri::async_runtime::spawn_blocking(move || {
        store
            .sign_revocation_with_active(
                &renderer_id,
                lock_gen,
                pq_session_rev,
                &issuer_fpr,
                &subject,
                &reason,
                ts,
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PQ 吊销声明签发任务异常中止: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn core_pq_seal_v2(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    lock_gen: u64,
    pq_session_rev: u64,
    text: String,
    sender_fpr: String,
    recipients: Vec<pigeon_core::pq_session::SealRecipientWireInput>,
    bundle: Option<pigeon_core::bundle::BundleV2>,
    ctx: Option<pigeon_core::seal::SealContext>,
    now_ms: Option<i64>,
    pad_bucket: Option<bool>,
) -> Result<pigeon_core::seal::SealV2, String> {
    let store = Arc::clone(&pq_sessions.0);
    let plain = Zeroizing::new(text);
    let ts = resolve_now_ms(now_ms)?;
    let pad = pad_bucket.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .seal_v2_with_active_padded(
                &renderer_id,
                lock_gen,
                pq_session_rev,
                &plain,
                &sender_fpr,
                &recipients,
                bundle.as_ref(),
                ctx.as_ref(),
                ts,
                pad,
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PigeonSeal v2 封装任务异常中止: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn core_pq_open_seal_v2(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    lock_gen: u64,
    pq_session_rev: u64,
    seal: pigeon_core::seal::SealV2,
    my_fpr: String,
    sender_ed_pk: String,
    sender_mldsa_pk: String,
    opts: Option<pigeon_core::pq_session::OpenSealWireOptions>,
) -> Result<pigeon_core::pq_session::SealOpenWireResult, String> {
    let store = Arc::clone(&pq_sessions.0);
    let mut wire_opts = opts.unwrap_or_default();
    if wire_opts.now_ms == 0 {
        wire_opts.now_ms = resolve_now_ms(None)?;
    }
    tauri::async_runtime::spawn_blocking(move || {
        store
            .open_seal_v2_with_active(
                &renderer_id,
                lock_gen,
                pq_session_rev,
                &seal,
                &my_fpr,
                &sender_ed_pk,
                &sender_mldsa_pk,
                &wire_opts,
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("PigeonSeal v2 解封任务异常中止: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn core_local_encrypt_string(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    lock_gen: u64,
    pq_session_rev: Option<u64>,
    handle_id: Option<String>,
    plain: String,
    aad_scope: String,
) -> Result<String, String> {
    let store = Arc::clone(&pq_sessions.0);
    let plain_buf = Zeroizing::new(plain);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .local_encrypt_string(
                &renderer_id,
                lock_gen,
                pq_session_rev,
                handle_id.as_deref(),
                &plain_buf,
                &aad_scope,
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("本地静态加密任务异常中止: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn core_local_decrypt_string(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    lock_gen: u64,
    pq_session_rev: Option<u64>,
    handle_id: Option<String>,
    stored: String,
    aad_scope: String,
    allow_legacy_plaintext: Option<bool>,
) -> Result<String, String> {
    let store = Arc::clone(&pq_sessions.0);
    let allow_legacy = allow_legacy_plaintext.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .local_decrypt_string(
                &renderer_id,
                lock_gen,
                pq_session_rev,
                handle_id.as_deref(),
                &stored,
                &aad_scope,
                allow_legacy,
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("本地静态解密任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_local_encrypt_strings_batch(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    lock_gen: u64,
    pq_session_rev: Option<u64>,
    handle_id: Option<String>,
    mut items: Vec<pigeon_core::pq_session::LocalEncryptBatchItem>,
) -> Result<Vec<String>, String> {
    let store = Arc::clone(&pq_sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        let res = store
            .local_encrypt_strings_batch(
                &renderer_id,
                lock_gen,
                pq_session_rev,
                handle_id.as_deref(),
                &items,
            )
            .map_err(|e| e.to_string());
        for it in &mut items {
            it.plain.zeroize();
        }
        res
    })
    .await
    .map_err(|e| format!("本地静态批量加密任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_local_decrypt_strings_batch(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    lock_gen: u64,
    pq_session_rev: Option<u64>,
    handle_id: Option<String>,
    items: Vec<pigeon_core::pq_session::LocalDecryptBatchItem>,
) -> Result<Vec<String>, String> {
    let store = Arc::clone(&pq_sessions.0);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .local_decrypt_strings_batch(
                &renderer_id,
                lock_gen,
                pq_session_rev,
                handle_id.as_deref(),
                &items,
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("本地静态批量解密任务异常中止: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn core_local_encrypt_attachment_chunk(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    lock_gen: u64,
    pq_session_rev: Option<u64>,
    handle_id: Option<String>,
    storage_id: String,
    chunk_idx: u32,
    plain_b64: String,
    total_chunks: u32,
) -> Result<String, String> {
    let store = Arc::clone(&pq_sessions.0);
    let plain_buf = Zeroizing::new(plain_b64);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .local_encrypt_attachment_chunk(
                &renderer_id,
                lock_gen,
                pq_session_rev,
                handle_id.as_deref(),
                &storage_id,
                chunk_idx,
                &plain_buf,
                total_chunks,
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("本地附件分片加密任务异常中止: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn core_local_decrypt_attachment_chunk(
    pq_sessions: tauri::State<'_, PqSessions>,
    renderer_id: String,
    lock_gen: u64,
    pq_session_rev: Option<u64>,
    handle_id: Option<String>,
    storage_id: String,
    chunk_idx: u32,
    stored_b64: String,
    require_encrypted: Option<bool>,
    expected_total_chunks: Option<u32>,
) -> Result<pigeon_core::pq_session::LocalDecryptChunkWireResult, String> {
    let store = Arc::clone(&pq_sessions.0);
    let req_enc = require_encrypted.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        store
            .local_decrypt_attachment_chunk(
                &renderer_id,
                lock_gen,
                pq_session_rev,
                handle_id.as_deref(),
                &storage_id,
                chunk_idx,
                &stored_b64,
                req_enc,
                expected_total_chunks,
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("本地附件分片解密任务异常中止: {e}"))?
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PlatformInfo {
    os: &'static str,
    arch: &'static str,
}

#[tauri::command]
fn core_get_platform_info() -> PlatformInfo {
    PlatformInfo {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
    }
}

fn sanitize_notification_field(raw: &str, max_chars: usize, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .chars()
        .take(max_chars)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

#[tauri::command]
async fn core_update_download_asset<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    download_id: String,
    asset_url: String,
    expected_sha256: Option<String>,
    expected_size: u64,
    preferred_route: String,
) -> Result<updater::UpdateDownloadResult, String> {
    updater::core_update_download_asset_impl(
        app,
        download_id,
        asset_url,
        expected_sha256,
        expected_size,
        preferred_route,
    )
    .await
}

#[tauri::command]
fn core_update_cancel_download(
    downloads: tauri::State<updater::UpdateDownloads>,
    download_id: String,
) -> Result<bool, String> {
    updater::core_update_cancel_download_impl(downloads, download_id)
}

#[tauri::command]
fn core_update_install_file<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    path: String,
    expected_sha256: String,
) -> Result<(), String> {
    updater::core_update_install_file_impl(app, path, expected_sha256)
}

#[tauri::command]
async fn core_send_local_notification<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    title: String,
    body: String,
) -> Result<bool, String> {
    use tauri_plugin_notification::{NotificationExt, PermissionState};
    let safe_title = sanitize_notification_field(&title, 64, "密鸽");
    let safe_body = sanitize_notification_field(&body, 120, "收到一条新的加密消息");
    tauri::async_runtime::spawn_blocking(move || {
        let notifier = app.notification();
        let perm = match notifier.permission_state() {
            Ok(state) => state,
            Err(_) => return false,
        };
        let effective = match perm {
            PermissionState::Granted => PermissionState::Granted,
            PermissionState::Prompt | PermissionState::PromptWithRationale => {
                match notifier.request_permission() {
                    Ok(next) => next,
                    Err(_) => return false,
                }
            }
            PermissionState::Denied => return false,
        };
        if effective != PermissionState::Granted {
            return false;
        }
        notifier.builder().title(safe_title).body(safe_body).show().is_ok()
    })
    .await
    .map_err(|e| format!("本地通知任务异常: {e}"))
}

#[tauri::command]
fn profile_list(
    vault: tauri::State<ActiveVault>,
) -> Result<profiles::ProfileRegistrySnapshot, String> {
    let guard = vault.0.lock().map_err(|_| "数据库被占用".to_string())?;
    let reg = profiles::load_or_init_registry(&guard.root_dir)?;
    Ok(profiles::ProfileRegistrySnapshot {
        active_profile_id: reg.active_profile_id,
        profiles: reg.profiles,
    })
}

#[tauri::command]
fn profile_create(
    vault: tauri::State<ActiveVault>,
    label: Option<String>,
) -> Result<profiles::ProfileSummary, String> {
    let guard = vault.0.lock().map_err(|_| "数据库被占用".to_string())?;
    let (_reg, summary) = profiles::create_profile(&guard.root_dir, label.as_deref())?;
    Ok(summary)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn profile_switch(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    coord: tauri::State<SessionCoordLock>,
    streams: tauri::State<ExportStreams>,
    profile_id: String,
    renderer_id: String,
) -> Result<profiles::ProfileSwitchResult, String> {
    profiles::validate_profile_id(&profile_id)?;
    if renderer_id.len() > 128 {
        return Err("渲染进程会话标识长度无效".into());
    }
    // Global lock hierarchy: always acquire SessionCoordLock BEFORE ActiveVault.
    let _coord_guard = coord
        .0
        .lock()
        .map_err(|_| "原生会话协同锁异常，已中止身份切换".to_string())?;
    let mut guard = vault.0.lock().map_err(|_| "数据库被占用".to_string())?;
    let mut reg = profiles::load_or_init_registry(&guard.root_dir)?;
    if !reg.profiles.iter().any(|p| p.id == profile_id) {
        return Err(format!("目标身份档案不存在: {profile_id}"));
    }

    // 1. Force-lock BOTH PGP & PQ sessions unconditionally (clears all active/staged/pending secrets and advances lock_gen)
    let locked = pgp_sessions
        .0
        .lock_all_now()
        .map_err(|e| format!("无法锁定并清理原生 PGP 会话: {e}"))?;
    let _pq_rev = pq_sessions
        .0
        .sync_lock_all_now(locked.floor)
        .map_err(|e| format!("无法锁定并清理原生 PQ 会话: {e}"))?;

    // 2. Abort & remove all in-flight export streams belonging to the outgoing profile
    streams.abort_all();

    // 3. Open the target profile's isolated directory and SQLite database atomically
    let (target_dir, dir_excl) = profiles::ensure_profile_dir(&guard.root_dir, &profile_id)?;
    let target_db_path = target_dir.join("pigeon.db");
    let new_conn = db::open(&target_db_path)?;
    let _ = mem_hardening::harden_file_permissions(&target_db_path);
    mem_hardening::apply_ios_file_protection_to_profile_files(&target_dir);

    let ts = profiles::now_ms();
    reg.active_profile_id = profile_id.clone();
    if let Some(entry) = reg.profiles.iter_mut().find(|p| p.id == profile_id) {
        entry.last_used_at = ts;
    }
    profiles::save_registry(&guard.root_dir, &reg)?;

    let target_backend = guard
        .keystore
        .probe_or_migrate_backend_kind(&target_dir, &profile_id);
    guard.conn = new_conn;
    guard.active_dir = target_dir;
    guard.backup_excluded = if cfg!(target_os = "android") {
        true
    } else if profile_id == profiles::DEFAULT_PROFILE_ID {
        guard.root_backup_excluded
    } else {
        dir_excl
    };
    guard.keystore_backend = target_backend;
    guard.active_profile_id = profile_id;

    Ok(profiles::ProfileSwitchResult {
        active_profile_id: reg.active_profile_id,
        profiles: reg.profiles,
        lock_gen: locked.floor,
    })
}

#[tauri::command]
fn profile_update_meta(
    vault: tauri::State<ActiveVault>,
    profile_id: String,
    label: Option<String>,
    fingerprint_prefix: Option<String>,
) -> Result<profiles::ProfileSummary, String> {
    let guard = vault.0.lock().map_err(|_| "数据库被占用".to_string())?;
    profiles::update_profile_meta(
        &guard.root_dir,
        &profile_id,
        label.as_deref(),
        fingerprint_prefix.as_deref(),
    )
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn profile_delete(
    vault: tauri::State<ActiveVault>,
    pgp_sessions: tauri::State<PgpSessions>,
    pq_sessions: tauri::State<PqSessions>,
    coord: tauri::State<SessionCoordLock>,
    streams: tauri::State<ExportStreams>,
    profile_id: String,
    renderer_id: String,
) -> Result<profiles::ProfileDeleteResult, String> {
    profiles::validate_profile_id(&profile_id)?;
    if profile_id == profiles::DEFAULT_PROFILE_ID {
        return Err("默认身份档案受保护，不可直接移除；如需清空该身份数据，请在设置中执行清除本机数据".into());
    }
    if renderer_id.len() > 128 {
        return Err("渲染进程会话标识长度无效".into());
    }
    // Global lock hierarchy: always acquire SessionCoordLock BEFORE ActiveVault.
    let _coord_guard = coord
        .0
        .lock()
        .map_err(|_| "原生会话协同锁异常，已中止移除身份".to_string())?;
    let mut guard = vault.0.lock().map_err(|_| "数据库被占用".to_string())?;
    profiles::reject_symlink(&guard.root_dir, "应用数据根目录")?;
    let profiles_root = guard.root_dir.join(profiles::PROFILES_DIR_NAME);
    profiles::reject_symlink(&profiles_root, "多身份根目录")?;

    let mut reg = profiles::load_or_init_registry(&guard.root_dir)?;
    if !reg.profiles.iter().any(|p| p.id == profile_id) {
        return Err(format!("目标身份档案不存在: {profile_id}"));
    }

    let deleting_active = guard.active_profile_id == profile_id;
    let target_dir = profiles::profile_dir(&guard.root_dir, &profile_id)?;
    let target_is_symlink = std::fs::symlink_metadata(&target_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);

    if !deleting_active {
        // Inactive profile removal: never touch active profile sessions or DB!
        // R2-P2-03: Persist updated profiles.json BEFORE removing target_dir so a registry save
        // failure never leaves profiles.json pointing at a deleted directory.
        reg.profiles.retain(|p| p.id != profile_id);
        profiles::save_registry(&guard.root_dir, &reg)?;

        // P1-03 & R2-P2-03: If target_dir is a symlink, NEVER follow it into db::open or
        // secure_shred_all; erase ONLY the keystore slot and unlink ONLY the symlink itself.
        let mut cleanup_errs: Vec<String> = Vec::new();
        if target_is_symlink {
            if let Err(e) = guard
                .keystore
                .delete_keystore_slot_only(&target_dir, &profile_id, false)
            {
                cleanup_errs.push(e);
            }
            if let Err(e) = profiles::unlink_symlink(&target_dir, "档案") {
                cleanup_errs.push(e);
            }
        } else if target_dir.exists() {
            match profiles::reject_sqlite_symlinks(&target_dir) {
                Ok(()) => {
                    let target_db = target_dir.join("pigeon.db");
                    let mut was_os_backed = vault_keystore::has_wrapped_blob_on_disk(&target_dir);
                    if target_db.exists() {
                        match db::open(&target_db) {
                            Ok(conn) => {
                                was_os_backed = profile_was_os_keystore_backed(
                                    &conn,
                                    &target_dir,
                                    KeystoreBackendKind::FileFallback0600,
                                );
                                if let Err(e) = db::secure_shred_all(&conn, &target_dir, None) {
                                    cleanup_errs.push(format!("安全擦除档案失败: {e}"));
                                }
                                drop(conn);
                            }
                            Err(e) => cleanup_errs.push(format!("打开待移除档案数据库失败: {e}")),
                        }
                    } else {
                        for sub in ["attachments", ".export_staging"] {
                            let p = target_dir.join(sub);
                            if let Err(e) = std::fs::remove_dir_all(&p) {
                                if e.kind() != std::io::ErrorKind::NotFound {
                                    cleanup_errs.push(format!("移除 {sub} 失败: {e}"));
                                }
                            }
                        }
                    }
                    if let Err(e) =
                        guard
                            .keystore
                            .delete_seal_key(&target_dir, &profile_id, was_os_backed)
                    {
                        cleanup_errs.push(e);
                    }
                    if let Err(e) = profiles::remove_sqlite_files(&target_dir) {
                        cleanup_errs.push(format!("移除档案数据库文件失败: {e}"));
                    }
                }
                Err(e) => {
                    if let Err(ke) = guard
                        .keystore
                        .delete_keystore_slot_only(&target_dir, &profile_id, false)
                    {
                        cleanup_errs.push(ke);
                    }
                    cleanup_errs.push(e);
                }
            }
            if let Err(e) = std::fs::remove_dir_all(&target_dir) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    cleanup_errs.push(format!("删除档案目录失败: {e}"));
                }
            }
        } else if let Err(e) = guard
            .keystore
            .delete_keystore_slot_only(&target_dir, &profile_id, false)
        {
            cleanup_errs.push(e);
        }
        if !cleanup_errs.is_empty() {
            return Err(format!(
                "身份档案已从索引移除，但清理本地目录残留失败（{}）：{}",
                target_dir.display(),
                cleanup_errs.join("；")
            ));
        }
        let current_floor = pgp_sessions
            .0
            .session_status()
            .map(|s| s.min_valid_gen)
            .unwrap_or(0);
        return Ok(profiles::ProfileDeleteResult {
            active_profile_id: reg.active_profile_id,
            profiles: reg.profiles,
            lock_gen: current_floor,
        });
    }

    // Deleting the currently active (non-default) profile:
    // P1-04 strict atomic ordering:
    // 1) Force-lock BOTH PGP & PQ sessions and abort all export streams first.
    let locked = pgp_sessions
        .0
        .lock_all_now()
        .map_err(|e| format!("无法锁定并清理原生 PGP 会话: {e}"))?;
    let _pq_rev = pq_sessions
        .0
        .sync_lock_all_now(locked.floor)
        .map_err(|e| format!("无法锁定并清理原生 PQ 会话: {e}"))?;
    streams.abort_all();

    let mut remaining: Vec<profiles::ProfileSummary> = reg
        .profiles
        .iter()
        .filter(|p| p.id != profile_id)
        .cloned()
        .collect();
    if remaining.is_empty() {
        return Err("至少需保留默认身份档案，无法移除最后一个身份".into());
    }
    // Prefer switching to "default" when present, otherwise first surviving profile.
    let next_id = remaining
        .iter()
        .find(|p| p.id == profiles::DEFAULT_PROFILE_ID)
        .map(|p| p.id.clone())
        .unwrap_or_else(|| remaining[0].id.clone());

    // 2) Validate and open next_dir / next_db BEFORE mutating guard or touching old_dir!
    let (next_dir, next_dir_excl) = profiles::ensure_profile_dir(&guard.root_dir, &next_id)?;
    let next_db_path = next_dir.join("pigeon.db");
    let new_conn = db::open(&next_db_path)?;
    let _ = mem_hardening::harden_file_permissions(&next_db_path);
    mem_hardening::apply_ios_file_protection_to_profile_files(&next_dir);

    // 3) Atomically persist updated profiles.json BEFORE mutating guard or deleting old_dir!
    let ts = profiles::now_ms();
    if let Some(entry) = remaining.iter_mut().find(|p| p.id == next_id) {
        entry.last_used_at = ts;
    }
    let next_reg = profiles::ProfileRegistryFile {
        v: reg.v,
        active_profile_id: next_id.clone(),
        profiles: remaining,
    };
    profiles::save_registry(&guard.root_dir, &next_reg)?;

    // 4) Swap ActiveVault onto the verified surviving profile (now matching profiles.json on disk)
    let old_dir = guard.active_dir.clone();
    let old_was_os_backed =
        profile_was_os_keystore_backed(&guard.conn, &guard.active_dir, guard.keystore_backend);
    let old_conn = std::mem::replace(&mut guard.conn, new_conn);
    let next_backend = guard
        .keystore
        .probe_or_migrate_backend_kind(&next_dir, &next_id);
    guard.active_dir = next_dir;
    guard.backup_excluded = if cfg!(target_os = "android") {
        true
    } else if next_id == profiles::DEFAULT_PROFILE_ID {
        guard.root_backup_excluded
    } else {
        next_dir_excl
    };
    guard.keystore_backend = next_backend;
    guard.active_profile_id = next_id;

    // 5) Shred and remove old_dir (refusing to follow symlinks) and erase old profile's keystore slot
    let old_is_symlink = std::fs::symlink_metadata(&old_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let mut cleanup_errs: Vec<String> = Vec::new();
    if old_is_symlink {
        drop(old_conn);
        if let Err(e) = guard
            .keystore
            .delete_keystore_slot_only(&old_dir, &profile_id, old_was_os_backed)
        {
            cleanup_errs.push(e);
        }
        if let Err(e) = profiles::unlink_symlink(&old_dir, "旧身份档案") {
            cleanup_errs.push(e);
        }
    } else {
        if let Err(e) = db::secure_shred_all(&old_conn, &old_dir, None) {
            cleanup_errs.push(format!("安全擦除旧档案失败: {e}"));
        }
        drop(old_conn);
        if let Err(e) = guard
            .keystore
            .delete_seal_key(&old_dir, &profile_id, old_was_os_backed)
        {
            cleanup_errs.push(e);
        }
        if let Err(e) = profiles::remove_sqlite_files(&old_dir) {
            cleanup_errs.push(format!("移除旧档案数据库文件失败: {e}"));
        }
        if let Err(e) = std::fs::remove_dir_all(&old_dir) {
            if e.kind() != std::io::ErrorKind::NotFound {
                cleanup_errs.push(format!("删除旧档案目录失败: {e}"));
            }
        }
    }
    if !cleanup_errs.is_empty() {
        return Err(format!(
            "已切换至身份 {}，但清理旧身份目录残留失败（{}）：{}",
            next_reg.active_profile_id,
            old_dir.display(),
            cleanup_errs.join("；")
        ));
    }

    Ok(profiles::ProfileDeleteResult {
        active_profile_id: next_reg.active_profile_id,
        profiles: next_reg.profiles,
        lock_gen: locked.floor,
    })
}

#[tauri::command]
fn security_posture(
    vault: tauri::State<ActiveVault>,
    hardening: tauri::State<HardeningState>,
) -> Result<mem_hardening::SecurityPosture, String> {
    let (backup_excluded, keystore_backend) = vault
        .0
        .lock()
        .map(|mut g| {
            // P1-4: Read-only reconciliation (zero interactive keystore prompts): if a non-zero
            // plaintext `.vault_seal.key` exists on disk without a wrapped blob, never claim a
            // hardware/OS keystore backend in UI posture.
            if !g.keystore.is_file_fallback_only()
                && g.keystore_backend.is_hardware_or_os_keystore()
                && !vault_keystore::has_wrapped_blob_on_disk(&g.active_dir)
                && vault_keystore::has_non_zero_legacy_seal_file(&g.active_dir)
            {
                g.keystore_backend = KeystoreBackendKind::FileFallback0600;
            }
            (g.backup_excluded, g.keystore_backend)
        })
        .unwrap_or((false, KeystoreBackendKind::FileFallback0600));
    Ok(mem_hardening::SecurityPosture::from_status(
        hardening.0,
        backup_excluded,
        keystore_backend.as_str(),
    ))
}

macro_rules! pigeon_invoke_handler {
    ($($extra:path),* $(,)?) => {
        tauri::generate_handler![
            core_get_platform_info,
            core_send_local_notification,
            core_update_download_asset,
            core_update_cancel_download,
            core_update_install_file,
            profile_list,
            profile_create,
            profile_switch,
            profile_update_meta,
            profile_delete,
            security_posture,
            identity_gate_status,
            identity_get,
            identity_save,
            identity_create_if_empty,
            identity_update_guarded,
            restore_full_backup_atomic,
            commit_replacement_workspace_atomic,
            failed_unlock_increment,
            failed_unlock_reset,
            contacts_list,
            contact_add,
            contact_update,
            contact_delete,
            contact_delete_guarded,
            messages_list,
            messages_list_page,
            messages_list_by_group,
            messages_list_by_group_page,
            message_add,
            message_add_if_absent,
            message_replace,
            message_set_status,
            message_update_body,
            message_delete,
            message_delete_conditional,
            message_exists_by_msg_id,
            groups_list,
            group_upsert,
            group_delete,
            partial_list,
            partial_upsert,
            partial_delete,
            file_transfer_list,
            file_transfer_upsert,
            file_transfer_delete,
            settings_get,
            settings_set,
            settings_batch_set_guarded,
            wipe_all,
            secure_shred_all,
            export_stream_open,
            export_stream_write,
            export_stream_abort,
            attachment_put_chunk,
            attachment_assemble,
            attachment_mark_verified,
            attachment_cleanup_unverified,
            attachment_info,
            attachment_read_chunk,
            attachment_delete,
            core_create_wipe_verifier,
            core_verify_wipe_passphrase,
            core_create_primary_passphrase_verifier,
            core_verify_primary_passphrase,
            core_pgp_init_session,
            core_pgp_generate_identity,
            core_pgp_inspect_public_key,
            core_pgp_binary_public_key_to_armored,
            core_pgp_binary_private_key_to_armored,
            core_pgp_import_identity,
            core_pgp_verify_passphrase,
            core_pgp_change_passphrase,
            core_pgp_export_protected_private_key,
            core_pgp_discard_pending_key,
            core_pgp_stage_decrypt,
            core_pgp_cancel_stage_request,
            core_pgp_commit_staged,
            core_pgp_revoke_commit_or_staged,
            core_pgp_discard_staged,
            core_pgp_discard_staged_for_gen,
            core_pgp_lock,
            core_pgp_encrypt_for,
            core_pgp_encrypt_for_many,
            core_pgp_encrypt_with_staged,
            core_pgp_encrypt_with_armored,
            core_pgp_decrypt_from,
            core_pgp_peek_signer_key_id,
            core_pgp_sign_detached,
            core_pgp_sign_detached_with_staged,
            core_pgp_sign_detached_with_armored,
            core_pgp_verify_detached,
            core_pgp_safety_number_v1,
            core_pq_create_keyring,
            core_pq_discard_pending,
            core_pq_stage_unprotect,
            core_pq_cancel_stage_request,
            core_pq_discard_staged,
            core_pq_commit_staged,
            core_pq_revoke_commit_or_staged,
            core_pq_verify_passphrase,
            core_pq_reprotect,
            core_pq_stage_rotate_kem,
            core_pq_stage_prune_retiring_kem,
            core_pq_export_protected_keyring,
            core_pq_build_bundle,
            core_pq_sign_cert,
            core_pq_sign_revocation,
            core_pq_seal_v2,
            core_pq_open_seal_v2,
            core_local_encrypt_string,
            core_local_decrypt_string,
            core_local_encrypt_strings_batch,
            core_local_decrypt_strings_batch,
            core_local_encrypt_attachment_chunk,
            core_local_decrypt_attachment_chunk,
            $($extra,)*
        ]
    };
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let hardening = mem_hardening::apply_process_hardening();
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .setup(move |app| {
            #[cfg(target_os = "android")]
            vault_keystore::init_android_bridge(app);
            let dir = app.path().app_data_dir()?;
            let vault = ActiveVault::open_root(dir)?;
            app.manage(vault);
            app.manage(HardeningState(hardening));
            app.manage(ExportStreams::new());
            app.manage(PgpSessions::new());
            app.manage(PqSessions::new());
            app.manage(SessionCoordLock::new());
            app.manage(updater::UpdateDownloads::new());
            Ok(())
        })
        .invoke_handler(pigeon_invoke_handler!(
            write_text_file,
            export_identity_private_key_to_path,
            export_stream_finish,
            attachment_save_to_path,
        ))
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn staged_content_uri_copy_never_opens_dest_on_mismatch_and_commits_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-staged-export-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let staged = dir.join("staged.tmp");
        let dest = dir.join("existing_saf_doc.bin");
        std::fs::write(&dest, b"ORIGINAL-CONTENT-MUST-SURVIVE").unwrap();
        std::fs::write(&staged, b"NEW-ENCRYPTED-STREAM-PAYLOAD").unwrap();

        // 1) 字节数不匹配时绝不调用目标打开回调，原文档内容完好无损（P1-30）
        let opened = AtomicBool::new(false);
        let err = copy_staged_file_to_writer(&staged, 999, || {
            opened.store(true, Ordering::SeqCst);
            std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&dest)
                .map_err(|e| e.to_string())
        });
        assert!(err.is_err());
        assert!(!opened.load(Ordering::SeqCst), "校验失败前不可打开或截断目标 URI");
        assert_eq!(std::fs::read(&dest).unwrap(), b"ORIGINAL-CONTENT-MUST-SURVIVE");

        // 2) 校验通过后一次性流式提交并落盘完整内容
        let copied = copy_staged_file_to_writer(&staged, 28, || {
            opened.store(true, Ordering::SeqCst);
            std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&dest)
                .map_err(|e| e.to_string())
        })
        .unwrap();
        assert!(opened.load(Ordering::SeqCst));
        assert_eq!(copied, 28);
        assert_eq!(std::fs::read(&dest).unwrap(), b"NEW-ENCRYPTED-STREAM-PAYLOAD");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_page_native_session_guard_rejects_partial_or_stale_bindings() {
        let pgp = PgpSessions::new();
        let pq = PqSessions::new();
        let init1 = pgp.0.init_session().unwrap();
        let r1 = init1.renderer_id;
        let g1 = init1.floor;
        let _ = pq.0.sync_init_session(&r1, g1).unwrap();

        assert!(check_page_native_session_guard(&pgp, &pq, None, None).is_ok());
        assert!(check_page_native_session_guard(&pgp, &pq, Some(&r1), None).is_err());
        assert!(check_page_native_session_guard(&pgp, &pq, None, Some(g1)).is_err());
        assert!(check_page_native_session_guard(&pgp, &pq, Some(&r1), Some(g1)).is_ok());
        assert!(check_page_native_session_guard(&pgp, &pq, Some("other"), Some(g1)).is_err());

        let init2 = pgp.0.init_session().unwrap();
        let r2 = init2.renderer_id;
        let g2 = init2.floor;
        let _ = pq.0.sync_init_session(&r2, g2).unwrap();
        assert!(check_page_native_session_guard(&pgp, &pq, Some(&r1), Some(g1)).is_err());
        assert!(check_page_native_session_guard(&pgp, &pq, Some(&r2), Some(g1)).is_err());
        assert!(check_page_native_session_guard(&pgp, &pq, Some(&r2), Some(g2)).is_ok());
    }

    #[test]
    fn check_required_native_session_guard_rejects_missing_partial_or_stale_bindings() {
        let pgp = PgpSessions::new();
        let pq = PqSessions::new();
        let init1 = pgp.0.init_session().unwrap();
        let r1 = init1.renderer_id;
        let g1 = init1.floor;
        let _ = pq.0.sync_init_session(&r1, g1).unwrap();

        // 破坏性写入绝不允许缺参放过
        assert!(check_required_native_session_guard(&pgp, &pq, None, None).is_err());
        assert!(check_required_native_session_guard(&pgp, &pq, Some(&r1), None).is_err());
        assert!(check_required_native_session_guard(&pgp, &pq, None, Some(g1)).is_err());
        assert!(check_required_native_session_guard(&pgp, &pq, Some("   "), Some(g1)).is_err());
        assert!(check_required_native_session_guard(&pgp, &pq, Some("other"), Some(g1)).is_err());
        assert!(check_required_native_session_guard(&pgp, &pq, Some(&r1), Some(g1)).is_ok());

        // 切会话 / 锁屏推进后旧绑定立即失效
        let init2 = pgp.0.init_session().unwrap();
        let r2 = init2.renderer_id;
        let g2 = init2.floor;
        let _ = pq.0.sync_init_session(&r2, g2).unwrap();
        assert!(check_required_native_session_guard(&pgp, &pq, Some(&r1), Some(g1)).is_err());
        assert!(check_required_native_session_guard(&pgp, &pq, Some(&r2), Some(g1)).is_err());
        assert!(check_required_native_session_guard(&pgp, &pq, Some(&r2), Some(g2)).is_ok());
    }

    #[test]
    fn check_expected_epoch_blocks_stale_attachment_and_journal_writes_after_unlock_rotation() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-epoch-fence-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let conn = db::open(&dir.join("pigeon.db")).unwrap();
        let created = db::identity_create_if_empty(
            &conn,
            &db::Identity {
                name: "EpochGuard".into(),
                email: "".into(),
                public_key: "PUB".into(),
                private_key: "PRIV".into(),
                fingerprint: "f".repeat(40),
                curve: "curve25519".into(),
                has_passphrase: true,
                pq_keys: Some("ENC".into()),
                revoked_at: None,
                created_at: 100,
            },
        )
        .unwrap();
        let rotated = db::failed_unlock_reset(&conn, Some(&created.workspace_epoch)).unwrap();
        assert_ne!(created.workspace_epoch, rotated.workspace_epoch);

        // 旧会话代次必须被原子拒绝，新解锁代次放行（NEW8-P1-01）
        assert!(check_expected_epoch_in_tx(&conn, Some(&created.workspace_epoch)).is_err());
        assert!(check_expected_epoch_in_tx(&conn, Some(&rotated.workspace_epoch)).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn core_kdf_native_commands_roundtrip_and_fail_closed() {
        use pigeon_core::kdf::PassphraseVerifyOutcome;
        tauri::async_runtime::block_on(async {
            let wipe_json = core_create_wipe_verifier("burn-998877".into(), Some(12_000))
                .await
                .unwrap();
            assert!(!wipe_json.contains("burn-998877"));
            assert_eq!(
                core_verify_wipe_passphrase("burn-998877".into(), Some(wipe_json.clone()))
                    .await
                    .unwrap(),
                PassphraseVerifyOutcome::Match
            );
            assert_eq!(
                core_verify_wipe_passphrase("burn-998878".into(), Some(wipe_json.clone()))
                    .await
                    .unwrap(),
                PassphraseVerifyOutcome::Mismatch
            );
            assert_eq!(
                core_verify_primary_passphrase("burn-998877".into(), Some(wipe_json.clone()))
                    .await
                    .unwrap(),
                PassphraseVerifyOutcome::Mismatch
            );

            // Fail-closed validation on short passphrase and out-of-bounds iterations
            assert!(core_create_wipe_verifier("12345".into(), Some(12_000))
                .await
                .is_err());
            assert!(core_create_wipe_verifier("123456".into(), Some(9_999))
                .await
                .is_err());
            assert!(core_create_wipe_verifier("123456".into(), Some(1_000_001))
                .await
                .is_err());

            // Absent, corrupted, and oversized verifiers stay distinct from Mismatch
            assert_eq!(
                core_verify_wipe_passphrase("burn-998877".into(), None)
                    .await
                    .unwrap(),
                PassphraseVerifyOutcome::Absent
            );
            assert!(matches!(
                core_verify_wipe_passphrase("burn-998877".into(), Some("{bad".into()))
                    .await
                    .unwrap(),
                PassphraseVerifyOutcome::Corrupted { .. }
            ));
            assert!(matches!(
                core_verify_wipe_passphrase("burn-998877".into(), Some("a".repeat(4097)))
                    .await
                    .unwrap(),
                PassphraseVerifyOutcome::Corrupted { .. }
            ));

            // Primary verifier domain separation & distinct corrupted outcome
            let primary_json =
                core_create_primary_passphrase_verifier("PrimaryPass#42".into(), Some(12_000))
                    .await
                    .unwrap();
            assert_eq!(
                core_verify_primary_passphrase("PrimaryPass#42".into(), Some(primary_json.clone()))
                    .await
                    .unwrap(),
                PassphraseVerifyOutcome::Match
            );
            assert_eq!(
                core_verify_wipe_passphrase("PrimaryPass#42".into(), Some(primary_json))
                    .await
                    .unwrap(),
                PassphraseVerifyOutcome::Mismatch
            );
            assert!(matches!(
                core_verify_primary_passphrase("PrimaryPass#42".into(), Some("{corrupted".into()))
                    .await
                    .unwrap(),
                PassphraseVerifyOutcome::Corrupted { .. }
            ));
            assert_eq!(
                core_create_primary_passphrase_verifier("".into(), Some(12_000))
                    .await
                    .unwrap(),
                ""
            );
        });
    }

    #[test]
    fn core_keyring_legacy_ipc_removed_and_pq_session_fenced_zero_secrets() {
        use pigeon_core::bundle::{create_keyring, protect_keyring};

        let dir = std::env::temp_dir().join(format!(
            "pigeon-f01-keyring-fence-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = ActiveVault::open_root(dir.clone()).unwrap();

        let app = tauri::test::mock_builder()
            .manage(vault)
            .manage(HardeningState::default())
            .manage(ExportStreams::new())
            .manage(PgpSessions::new())
            .manage(PqSessions::new())
            .manage(SessionCoordLock::new())
            .invoke_handler(pigeon_invoke_handler!())
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();

        let kr = create_keyring(1_734_400_000_000).unwrap();
        let kr_json = serde_json::to_string(&kr).unwrap();
        let enc = protect_keyring(&kr, "NativePass#2026").unwrap();

        // F-01: Legacy raw-keyring IPC commands MUST NOT be registered in production invoke_handler.
        assert!(
            invoke_mock_ipc(
                &webview,
                "core_protect_keyring",
                serde_json::json!({ "keyringJson": kr_json, "passphrase": "NativePass#2026" }),
            )
            .is_err(),
            "core_protect_keyring must be completely removed from Tauri invoke_handler"
        );
        assert!(
            invoke_mock_ipc(
                &webview,
                "core_unprotect_keyring",
                serde_json::json!({ "stored": enc, "passphrase": "NativePass#2026" }),
            )
            .is_err(),
            "core_unprotect_keyring must be completely removed from Tauri invoke_handler"
        );

        let assert_zero_pq_secrets = |val: &serde_json::Value, ctx: &str| {
            let s = val.to_string();
            for forbidden in ["\"edSk\"", "\"mldsaSk\"", "\"xSk\"", "\"localDek\"", "\"sk\""] {
                assert!(
                    !s.contains(forbidden),
                    "F-01 violation: {ctx} leaked forbidden field {forbidden}: {s}"
                );
            }
        };

        // Session fencing: unfenced calls BEFORE init_session MUST fail closed.
        assert!(invoke_mock_ipc(
            &webview,
            "core_pq_create_keyring",
            serde_json::json!({ "rendererId": "uninit", "lockGen": 1, "passphrase": "NativePass#2026" }),
        )
        .is_err());

        // Initialize active renderer session.
        let init: NativeSessionInitResult = serde_json::from_value(
            invoke_mock_ipc(&webview, "core_pgp_init_session", serde_json::json!({})).unwrap(),
        )
        .unwrap();
        let rid = init.renderer_id;
        let lock_gen = init.floor;

        // Wrong renderer / stale lock_gen MUST fail closed on create / stage / reprotect.
        assert!(invoke_mock_ipc(
            &webview,
            "core_pq_create_keyring",
            serde_json::json!({ "rendererId": "wrong-renderer", "lockGen": lock_gen, "passphrase": "NativePass#2026" }),
        )
        .is_err());
        assert!(invoke_mock_ipc(
            &webview,
            "core_pq_stage_unprotect",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": lock_gen - 1,
                "requestId": "req-stale",
                "pqRef": enc,
                "passphrase": "NativePass#2026"
            }),
        )
        .is_err());
        assert!(invoke_mock_ipc(
            &webview,
            "core_pq_reprotect",
            serde_json::json!({
                "rendererId": "wrong-renderer",
                "lockGen": lock_gen,
                "pqRef": enc,
                "oldPass": "NativePass#2026",
                "newPass": "NextPass#2026"
            }),
        )
        .is_err());

        // Valid fenced create returns ONLY opaque pending handle + public metadata.
        let created = invoke_mock_ipc(
            &webview,
            "core_pq_create_keyring",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": lock_gen,
                "passphrase": "NativePass#2026",
                "nowMs": 1_734_400_000_000i64
            }),
        )
        .unwrap();
        assert_zero_pq_secrets(&created, "core_pq_create_keyring");
        let pending_handle = created["pendingPqHandle"].as_str().unwrap().to_string();
        assert!(pending_handle.starts_with(pigeon_core::pq_session::PENDING_PQ_HANDLE_PREFIX));
        assert!(created["meta"]["edPk"].as_str().is_some());

        // Valid fenced stage_unprotect returns ONLY opaque staged handle + public metadata.
        let staged_ok = invoke_mock_ipc(
            &webview,
            "core_pq_stage_unprotect",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": lock_gen,
                "requestId": "req-ok-1",
                "pqRef": pending_handle,
                "passphrase": "NativePass#2026"
            }),
        )
        .unwrap();
        assert_zero_pq_secrets(&staged_ok, "core_pq_stage_unprotect");
        assert_eq!(staged_ok["status"], "ok");
        assert!(staged_ok["value"]["handleId"].as_str().unwrap().starts_with("pq_s_"));

        // Wrong / empty passphrase -> passphrase_mismatch; corrupted inputs -> corrupted (never secret leakage).
        let wrong_pass = invoke_mock_ipc(
            &webview,
            "core_pq_stage_unprotect",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": lock_gen,
                "requestId": "req-bad-pass",
                "pqRef": pending_handle,
                "passphrase": "WrongPass"
            }),
        )
        .unwrap();
        assert_eq!(wrong_pass["status"], "passphrase_mismatch");

        let empty_pass = invoke_mock_ipc(
            &webview,
            "core_pq_stage_unprotect",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": lock_gen,
                "requestId": "req-empty-pass",
                "pqRef": pending_handle,
                "passphrase": ""
            }),
        )
        .unwrap();
        assert_eq!(empty_pass["status"], "passphrase_mismatch");

        let bad_adj = enc.replace("32768", "32767.99999999999");
        let enc_v1 = pigeon_core::bundle::protect_keyring_with_iters(&kr, "NativePass#2026", 310_000).unwrap();
        let bad_adj_v1 = enc_v1.replace("310000", "309999.9999999999");
        let mut bad_b64_val: serde_json::Value = serde_json::from_str(&enc).unwrap();
        let orig_salt = bad_b64_val["salt"].as_str().unwrap().to_string();
        bad_b64_val["salt"] = serde_json::Value::String(orig_salt.trim_end_matches('=').to_string());
        let mut mismatched = kr.clone();
        mismatched.ed_pk = create_keyring(1_734_400_000_001).unwrap().ed_pk;
        let mismatched_json = serde_json::to_string(&mismatched).unwrap();

        for (idx, bad_ref) in [
            "{broken".to_string(),
            bad_adj,
            bad_adj_v1,
            bad_b64_val.to_string(),
            mismatched_json,
        ]
        .into_iter()
        .enumerate()
        {
            let out = invoke_mock_ipc(
                &webview,
                "core_pq_stage_unprotect",
                serde_json::json!({
                    "rendererId": rid,
                    "lockGen": lock_gen,
                    "requestId": format!("req-corrupt-{idx}"),
                    "pqRef": bad_ref,
                    "passphrase": "NativePass#2026"
                }),
            )
            .unwrap();
            assert_zero_pq_secrets(&out, "core_pq_stage_unprotect(corrupt)");
            assert_eq!(out["status"], "corrupted");
        }

        // Valid fenced reprotect returns ONLY opaque pending handle + public metadata.
        let reprotected = invoke_mock_ipc(
            &webview,
            "core_pq_reprotect",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": lock_gen,
                "pqRef": pending_handle,
                "oldPass": "NativePass#2026",
                "newPass": "RotatedPass#2026"
            }),
        )
        .unwrap();
        assert_zero_pq_secrets(&reprotected, "core_pq_reprotect");
        assert_eq!(reprotected["status"], "ok");
        assert!(reprotected["value"]["pendingPqHandle"]
            .as_str()
            .unwrap()
            .starts_with(pigeon_core::pq_session::PENDING_PQ_HANDLE_PREFIX));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn invoke_mock_ipc(
        webview: &tauri::WebviewWindow<tauri::test::MockRuntime>,
        cmd: &str,
        body: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let req = tauri::webview::InvokeRequest {
            cmd: cmd.to_string(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: if cfg!(any(windows, target_os = "android")) {
                "http://tauri.localhost"
            } else {
                "tauri://localhost"
            }
            .parse()
            .unwrap(),
            body: tauri::ipc::InvokeBody::Json(body),
            headers: Default::default(),
            invoke_key: tauri::test::INVOKE_KEY.to_string(),
        };
        match tauri::test::get_ipc_response(webview, req) {
            Ok(body) => match body {
                tauri::ipc::InvokeResponseBody::Json(s) => {
                    serde_json::from_str(&s).map_err(|e| format!("invalid json response: {e}: {s}"))
                }
                tauri::ipc::InvokeResponseBody::Raw(bytes) => {
                    Err(format!("unexpected raw response ({} bytes)", bytes.len()))
                }
            },
            Err(val) => Err(val.to_string()),
        }
    }

    #[test]
    fn core_pgp_mock_runtime_session_isolation_opaque_handles_and_atomic_reset() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-pgp-mock-runtime-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = ActiveVault::open_root(dir.clone()).unwrap();

        let sessions = PgpSessions::new();
        let store_ref = Arc::clone(&sessions.0);

        let app = tauri::test::mock_builder()
            .manage(vault)
            .manage(HardeningState::default())
            .manage(sessions)
            .manage(PqSessions::new())
            .manage(SessionCoordLock::new())
            .invoke_handler(tauri::generate_handler![
                identity_get,
                identity_save,
                identity_create_if_empty,
                identity_update_guarded,
                restore_full_backup_atomic,
                commit_replacement_workspace_atomic,
                wipe_all,
                secure_shred_all,
                export_identity_private_key_to_path,
                core_pgp_init_session,
                core_pgp_generate_identity,
                core_pgp_inspect_public_key,
                core_pgp_binary_public_key_to_armored,
                core_pgp_binary_private_key_to_armored,
                core_pgp_import_identity,
                core_pgp_verify_passphrase,
                core_pgp_change_passphrase,
                core_pgp_export_protected_private_key,
                core_pgp_discard_pending_key,
                core_pgp_stage_decrypt,
                core_pgp_cancel_stage_request,
                core_pgp_commit_staged,
                core_pgp_revoke_commit_or_staged,
                core_pgp_discard_staged,
                core_pgp_discard_staged_for_gen,
                core_pgp_lock,
                core_pgp_encrypt_for,
                core_pgp_encrypt_for_many,
                core_pgp_encrypt_with_staged,
                core_pgp_encrypt_with_armored,
                core_pgp_decrypt_from,
                core_pgp_peek_signer_key_id,
                core_pgp_sign_detached,
                core_pgp_sign_detached_with_staged,
                core_pgp_sign_detached_with_armored,
                core_pgp_verify_detached,
                core_pgp_safety_number_v1,
            ])
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();

        // Separate external export directory outside app_dir (R2-P0-01)
        let ext_export_dir = std::env::temp_dir().join(format!(
            "pigeon-pgp-ext-export-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&ext_export_dir).unwrap();

        // 0) Renderer handshake (A08)
        let init: pigeon_core::pgp::SessionInitResult = serde_json::from_value(
            invoke_mock_ipc(&webview, "core_pgp_init_session", serde_json::json!({})).unwrap(),
        )
        .unwrap();
        let rid = init.renderer_id.clone();
        let mut cur_gen = init.floor;
        let mut cur_rev = init.session_rev;

        // 1) A02 & R2-P1-04: Generate protected Curve25519 + unprotected P256 keys -> ZERO private armor over IPC!
        let alice: pigeon_core::pgp::GeneratedKey = serde_json::from_value(
            invoke_mock_ipc(
                &webview,
                "core_pgp_generate_identity",
                serde_json::json!({
                    "rendererId": rid,
                    "lockGen": cur_gen,
                    "name": "Alice",
                    "email": "alice@example.com",
                    "passphrase": "alice-pass#1",
                    "curve": "curve25519"
                }),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(alice
            .private_key
            .starts_with(pigeon_core::pgp::PENDING_KEY_HANDLE_PREFIX));
        assert!(!alice.private_key.contains("BEGIN PGP PRIVATE KEY"));

        let bob_plain: pigeon_core::pgp::GeneratedKey = serde_json::from_value(
            invoke_mock_ipc(
                &webview,
                "core_pgp_generate_identity",
                serde_json::json!({
                    "rendererId": rid,
                    "lockGen": cur_gen,
                    "name": "Bob",
                    "email": "bob@example.com",
                    "passphrase": null,
                    "curve": "p256"
                }),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(bob_plain
            .private_key
            .starts_with(pigeon_core::pgp::PENDING_KEY_HANDLE_PREFIX));
        assert!(!bob_plain.private_key.contains("BEGIN PGP PRIVATE KEY"));

        // Persist unprotected Bob into SQLite via identity_create_if_empty -> sealed at rest & redacted on IPC!
        let created_bob = invoke_mock_ipc(
            &webview,
            "identity_create_if_empty",
            serde_json::json!({
                "identity": {
                    "name": "Bob",
                    "email": "bob@example.com",
                    "publicKey": bob_plain.public_key,
                    "privateKey": bob_plain.private_key,
                    "fingerprint": bob_plain.fingerprint,
                    "curve": "p256",
                    "hasPassphrase": false,
                    "pqKeys": null,
                    "revokedAt": null,
                    "createdAt": 100
                }
            }),
        )
        .unwrap();
        assert_eq!(
            created_bob["identity"]["privateKey"],
            pigeon_core::pgp::STORED_KEY_SENTINEL
        );
        let bob_epoch = created_bob["workspaceEpoch"].as_str().unwrap().to_string();

        // Inspect raw SQLite row: stored key MUST be sealed at rest (not raw armor!)
        {
            let raw_id = with_conn(&app.state::<ActiveVault>(), db::identity_get)
                .unwrap()
                .unwrap();
            assert!(
                raw_id.private_key.starts_with(NATIVE_SEALED_KEY_PREFIX),
                "A02: stored key must be sealed at rest in SQLite"
            );
            assert!(!raw_id.private_key.contains("BEGIN PGP PRIVATE KEY"));
            assert!(vault_seal_key_path(&dir).exists());
        }

        // identity_get redacts privateKey to STORED_KEY_SENTINEL
        let fetched = invoke_mock_ipc(&webview, "identity_get", serde_json::json!({})).unwrap();
        assert_eq!(fetched["privateKey"], pigeon_core::pgp::STORED_KEY_SENTINEL);

        // R2-P0-01: Locked export MUST be rejected (even for unprotected sealed identity!)
        let ext_export_file = ext_export_dir.join("bob_export.asc");
        assert!(invoke_mock_ipc(
            &webview,
            "export_identity_private_key_to_path",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "sessionRev": cur_rev,
                "destPath": ext_export_file.to_string_lossy()
            }),
        )
        .is_err());
        assert!(!ext_export_file.exists());

        // R2-P0-02: core_pgp_export_protected_private_key MUST reject while locked!
        assert!(invoke_mock_ipc(
            &webview,
            "core_pgp_export_protected_private_key",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "sessionRev": cur_rev,
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "oldPass": "",
                "backupPass": "BackupPass#2026"
            }),
        )
        .is_err());

        // R2-P0-02: Stateless armored sign & encrypt MUST strictly reject STORED_KEY_SENTINEL!
        assert!(invoke_mock_ipc(
            &webview,
            "core_pgp_sign_detached_with_armored",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "dataB64": pigeon_core::pgp::encode_b64(b"hello"),
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "passphrase": ""
            }),
        )
        .is_err());
        assert!(invoke_mock_ipc(
            &webview,
            "core_pgp_encrypt_with_armored",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "plaintext": "hi",
                "recipientPubArmor": bob_plain.public_key,
                "senderPrivateKeyArmored": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "passphrase": ""
            }),
        )
        .is_err());

        // A02: core_pgp_change_passphrase to empty returns opaque handle (NEVER raw armor!)
        let stripped_res = invoke_mock_ipc(
            &webview,
            "core_pgp_change_passphrase",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "armoredPrivateKey": alice.private_key,
                "oldPass": "alice-pass#1",
                "newPass": ""
            }),
        )
        .unwrap();
        assert_eq!(stripped_res["status"], "ok");
        let stripped_handle = stripped_res["value"].as_str().unwrap().to_string();
        assert!(stripped_handle.starts_with(pigeon_core::pgp::PENDING_KEY_HANDLE_PREFIX));
        assert!(!stripped_handle.contains("BEGIN PGP PRIVATE KEY"));

        // 2) Verify PassphraseMismatch vs Corrupted across stage/import/verify/change_passphrase
        for (cmd, args) in [
            (
                "core_pgp_verify_passphrase",
                serde_json::json!({ "rendererId": rid, "lockGen": cur_gen, "armoredPrivateKey": alice.private_key, "passphrase": "wrong" }),
            ),
            (
                "core_pgp_import_identity",
                serde_json::json!({ "rendererId": rid, "lockGen": cur_gen, "armoredPrivateKey": alice.private_key, "passphrase": "wrong" }),
            ),
            (
                "core_pgp_change_passphrase",
                serde_json::json!({ "rendererId": rid, "lockGen": cur_gen, "armoredPrivateKey": alice.private_key, "oldPass": "wrong", "newPass": "next#1" }),
            ),
            (
                "core_pgp_stage_decrypt",
                serde_json::json!({ "rendererId": rid, "armoredPrivateKey": alice.private_key, "passphrase": "wrong", "lockGen": cur_gen, "requestId": "req-mismatch-1" }),
            ),
        ] {
            let out = invoke_mock_ipc(&webview, cmd, args).unwrap();
            assert_eq!(out["status"], "passphrase_mismatch", "cmd={cmd}");
        }

        // 3) Stage Alice & Bob (via STORED_KEY_SENTINEL), test R2-P1-02 cancel_stage_request, A09 commit & A04 surgical revoke
        let stage_alice = invoke_mock_ipc(
            &webview,
            "core_pgp_stage_decrypt",
            serde_json::json!({
                "rendererId": rid,
                "armoredPrivateKey": alice.private_key,
                "passphrase": "alice-pass#1",
                "lockGen": cur_gen,
                "requestId": "req-alice-1"
            }),
        )
        .unwrap();
        assert_eq!(stage_alice["status"], "ok");
        let alice_handle = stage_alice["value"]["handleId"].as_str().unwrap().to_string();

        // R2-P1-02: Stage another key and cancel it by requestId -> preserves alice_handle!
        let stage_cancel_target = invoke_mock_ipc(
            &webview,
            "core_pgp_stage_decrypt",
            serde_json::json!({
                "rendererId": rid,
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "passphrase": "",
                "lockGen": cur_gen,
                "requestId": "req-cancel-me"
            }),
        )
        .unwrap();
        assert_eq!(stage_cancel_target["status"], "ok");
        assert_eq!(store_ref.session_status().unwrap().staged_count, 2);
        let cancelled_n = invoke_mock_ipc(
            &webview,
            "core_pgp_cancel_stage_request",
            serde_json::json!({
                "rendererId": rid,
                "requestId": "req-cancel-me",
                "lockGen": cur_gen
            }),
        )
        .unwrap()
        .as_u64()
        .unwrap();
        assert_eq!(cancelled_n, 1);
        assert_eq!(store_ref.session_status().unwrap().staged_count, 1);

        let stage_bob = invoke_mock_ipc(
            &webview,
            "core_pgp_stage_decrypt",
            serde_json::json!({
                "rendererId": rid,
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "passphrase": "",
                "lockGen": cur_gen,
                "requestId": "req-bob-1"
            }),
        )
        .unwrap();
        assert_eq!(stage_bob["status"], "ok");
        let bob_handle = stage_bob["value"]["handleId"].as_str().unwrap().to_string();

        // Commit Bob (newer stage_seq) first
        let commit_bob: pigeon_core::pgp::CommitResult = serde_json::from_value(
            invoke_mock_ipc(
                &webview,
                "core_pgp_commit_staged",
                serde_json::json!({
                    "rendererId": rid,
                    "handleId": bob_handle,
                    "lockGen": cur_gen,
                    "expectedSessionRev": cur_rev,
                    "commitToken": "commit-bob-1"
                }),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(commit_bob.fingerprint, bob_plain.fingerprint);
        assert_eq!(commit_bob.session_rev, cur_rev + 1);
        cur_rev = commit_bob.session_rev;

        // R2-P0-01: With live unlocked Bob session, test destination rejections & 0o600 external export!
        let seal_before = std::fs::read(vault_seal_key_path(&dir)).unwrap();
        // Relative path rejected
        assert!(invoke_mock_ipc(
            &webview,
            "export_identity_private_key_to_path",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "sessionRev": cur_rev,
                "destPath": "relative-export.asc"
            }),
        )
        .is_err());
        // Overwriting app_dir/.vault_seal.key or any file inside app_dir MUST be rejected!
        assert!(invoke_mock_ipc(
            &webview,
            "export_identity_private_key_to_path",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "sessionRev": cur_rev,
                "destPath": vault_seal_key_path(&dir).to_string_lossy()
            }),
        )
        .is_err());
        assert!(invoke_mock_ipc(
            &webview,
            "export_identity_private_key_to_path",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "sessionRev": cur_rev,
                "destPath": dir.join("inside-app-dir.asc").to_string_lossy()
            }),
        )
        .is_err());
        // Directory target rejected
        assert!(invoke_mock_ipc(
            &webview,
            "export_identity_private_key_to_path",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "sessionRev": cur_rev,
                "destPath": ext_export_dir.to_string_lossy()
            }),
        )
        .is_err());
        // Symlink pointing inside app_dir rejected
        #[cfg(unix)]
        {
            let link_path = ext_export_dir.join("evil_link.asc");
            std::os::unix::fs::symlink(vault_seal_key_path(&dir), &link_path).unwrap();
            assert!(invoke_mock_ipc(
                &webview,
                "export_identity_private_key_to_path",
                serde_json::json!({
                    "rendererId": rid,
                    "lockGen": cur_gen,
                    "sessionRev": cur_rev,
                    "destPath": link_path.to_string_lossy()
                }),
            )
            .is_err());
            let _ = std::fs::remove_file(&link_path);
        }
        assert_eq!(
            std::fs::read(vault_seal_key_path(&dir)).unwrap(),
            seal_before,
            "R2-P0-01: .vault_seal.key must remain byte-identical after rejected exports"
        );

        // Pre-populate ext_export_file with loose 0o644 permissions -> replacement MUST enforce 0o600!
        std::fs::write(&ext_export_file, "old-placeholder").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ext_export_file, std::fs::Permissions::from_mode(0o644))
                .unwrap();
        }
        invoke_mock_ipc(
            &webview,
            "export_identity_private_key_to_path",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "sessionRev": cur_rev,
                "destPath": ext_export_file.to_string_lossy()
            }),
        )
        .unwrap();
        let exported_disk = std::fs::read_to_string(&ext_export_file).unwrap();
        assert!(exported_disk.contains("BEGIN PGP PRIVATE KEY BLOCK"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&ext_export_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "R2-P0-01: exported private key file must have mode 0600");
        }
        let _ = std::fs::remove_file(&ext_export_file);

        // A02 & R2-P0-02: core_pgp_export_protected_private_key succeeds with live session + strong pass, rejects empty pass
        let bad_backup = invoke_mock_ipc(
            &webview,
            "core_pgp_export_protected_private_key",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "sessionRev": cur_rev,
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "oldPass": "",
                "backupPass": ""
            }),
        )
        .unwrap();
        assert_eq!(bad_backup["status"], "corrupted");

        let ok_backup = invoke_mock_ipc(
            &webview,
            "core_pgp_export_protected_private_key",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "sessionRev": cur_rev,
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "oldPass": "",
                "backupPass": "BackupPass#2026"
            }),
        )
        .unwrap();
        assert_eq!(ok_backup["status"], "ok");
        let backup_armor = ok_backup["value"].as_str().unwrap().to_string();
        assert!(pigeon_core::pgp::is_armored_private_key_encrypted(&backup_armor).unwrap());

        let half = &backup_armor[..backup_armor.len() / 2];
        for (cmd, args) in [
            (
                "core_pgp_verify_passphrase",
                serde_json::json!({ "rendererId": rid, "lockGen": cur_gen, "armoredPrivateKey": half, "passphrase": "BackupPass#2026" }),
            ),
            (
                "core_pgp_verify_passphrase",
                serde_json::json!({ "rendererId": rid, "lockGen": cur_gen, "armoredPrivateKey": alice.public_key, "passphrase": "alice-pass#1" }),
            ),
            (
                "core_pgp_import_identity",
                serde_json::json!({ "rendererId": rid, "lockGen": cur_gen, "armoredPrivateKey": half, "passphrase": "BackupPass#2026" }),
            ),
            (
                "core_pgp_stage_decrypt",
                serde_json::json!({ "rendererId": rid, "armoredPrivateKey": alice.public_key, "passphrase": "alice-pass#1", "lockGen": cur_gen, "requestId": "req-corrupt-1" }),
            ),
        ] {
            let out = invoke_mock_ipc(&webview, cmd, args).unwrap();
            assert_eq!(out["status"], "corrupted", "cmd={cmd}");
        }

        // A09: Older staged handle Alice MUST fail commit (both stale rev and current rev)
        assert!(invoke_mock_ipc(
            &webview,
            "core_pgp_commit_staged",
            serde_json::json!({
                "rendererId": rid,
                "handleId": alice_handle,
                "lockGen": cur_gen,
                "expectedSessionRev": cur_rev,
                "commitToken": "commit-alice-old"
            }),
        )
        .is_err());

        // A04: Surgical revoke for commit-alice-old cleans alice_handle WITHOUT touching active Bob!
        let rev_after_surgical = invoke_mock_ipc(
            &webview,
            "core_pgp_revoke_commit_or_staged",
            serde_json::json!({
                "rendererId": rid,
                "handleId": alice_handle,
                "commitToken": "commit-alice-old",
                "lockGen": cur_gen
            }),
        )
        .unwrap()
        .as_u64()
        .unwrap();
        assert_eq!(rev_after_surgical, cur_rev);
        assert!(store_ref.session_status().unwrap().unlocked);
        assert_eq!(store_ref.session_status().unwrap().staged_count, 0);

        // Encrypt with active Bob -> verify session_rev guard rejects wrong rev
        let ct_b64 = invoke_mock_ipc(
            &webview,
            "core_pgp_encrypt_for",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "sessionRev": cur_rev,
                "plaintext": "密鸽原生会话隔离测试\r\nline2\rlone",
                "recipientPubArmor": bob_plain.public_key
            }),
        )
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
        assert!(invoke_mock_ipc(
            &webview,
            "core_pgp_encrypt_for",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "sessionRev": cur_rev - 1,
                "plaintext": "stale-rev",
                "recipientPubArmor": bob_plain.public_key
            }),
        )
        .is_err());
        let dec: pigeon_core::pgp::DecryptResult = serde_json::from_value(
            invoke_mock_ipc(
                &webview,
                "core_pgp_decrypt_from",
                serde_json::json!({
                    "rendererId": rid,
                    "lockGen": cur_gen,
                    "sessionRev": cur_rev,
                    "binaryB64": ct_b64,
                    "verificationPubArmor": bob_plain.public_key
                }),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(dec.text, "密鸽原生会话隔离测试\r\nline2\rlone");
        assert!(dec.signature_ok);

        // 4) A03: Stale expectedEpoch MUST reject and preserve active PGP session untouched!
        assert!(invoke_mock_ipc(
            &webview,
            "secure_shred_all",
            serde_json::json!({ "expectedEpoch": "stale-epoch-999" }),
        )
        .is_err());
        assert!(store_ref.session_status().unwrap().unlocked);

        // 5) A03: Partial cleanup failure (unwritable .export_staging) STILL revokes active PGP session BEFORE mutation!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let staging = dir.join(".export_staging");
            std::fs::create_dir_all(&staging).unwrap();
            std::fs::write(staging.join("locked.tmp"), b"x").unwrap();
            std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o555)).unwrap();

            let err = invoke_mock_ipc(
                &webview,
                "secure_shred_all",
                serde_json::json!({ "expectedEpoch": bob_epoch }),
            )
            .unwrap_err();
            assert!(
                err.contains("PARTIAL_CLEANUP_AFTER_PGP_LOCK"),
                "A03: expected partial cleanup marker, got: {err}"
            );
            let post_partial = store_ref.session_status().unwrap();
            assert!(!post_partial.unlocked, "A03: PGP session must be locked on partial cleanup!");
            assert_eq!(post_partial.staged_count, 0);
            assert_eq!(post_partial.pending_key_count, 0);
            assert!(post_partial.min_valid_gen > cur_gen);
            cur_gen = post_partial.min_valid_gen;

            std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Clean wipe_all returns new authoritative LockResult { floor, sessionRev } and removes .vault_seal.key
        let wiped: pigeon_core::pgp::LockResult = serde_json::from_value(
            invoke_mock_ipc(&webview, "wipe_all", serde_json::json!({})).unwrap(),
        )
        .unwrap();
        let new_floor = wiped.floor;
        assert!(new_floor > cur_gen);
        assert!(wiped.session_rev > cur_rev);
        assert!(!vault_seal_key_path(&dir).exists());
        assert!(!store_ref.session_status().unwrap().unlocked);

        // 5b) R2-P1-01: commit_replacement_workspace_atomic rolls back on stale lockGen/renderer & commits atomically when valid!
        let repl_owner: pigeon_core::pgp::GeneratedKey = serde_json::from_value(
            invoke_mock_ipc(
                &webview,
                "core_pgp_generate_identity",
                serde_json::json!({
                    "rendererId": rid,
                    "lockGen": new_floor,
                    "name": "Owner",
                    "email": "owner@example.com",
                    "passphrase": "owner-pass#1",
                    "curve": "curve25519"
                }),
            )
            .unwrap(),
        )
        .unwrap();
        // Stale lockGen rejected cleanly with 0 rows committed!
        assert!(invoke_mock_ipc(
            &webview,
            "commit_replacement_workspace_atomic",
            serde_json::json!({
                "identity": {
                    "name": "Owner",
                    "email": "owner@example.com",
                    "publicKey": repl_owner.public_key,
                    "privateKey": repl_owner.private_key,
                    "fingerprint": repl_owner.fingerprint,
                    "curve": "curve25519",
                    "hasPassphrase": true,
                    "pqKeys": null,
                    "revokedAt": null,
                    "createdAt": 300
                },
                "settingsEntries": [{ "key": "primary_pass_verifier_v1", "value": "v" }],
                "contacts": [{
                    "name": "Peer1",
                    "publicKey": bob_plain.public_key,
                    "fingerprint": bob_plain.fingerprint,
                    "verified": false,
                    "createdAt": 301,
                    "messages": [{
                        "direction": "in",
                        "body": "hello",
                        "msgId": "MSG0001",
                        "blocks": ["B1"],
                        "signatureOk": true,
                        "status": "local",
                        "senderFpr": bob_plain.fingerprint,
                        "createdAt": 302
                    }]
                }],
                "expectedEpoch": "__EMPTY__",
                "rendererId": rid,
                "lockGen": new_floor - 1
            }),
        )
        .is_err());
        assert!(with_conn(&app.state::<ActiveVault>(), db::identity_get).unwrap().is_none());
        assert!(with_conn(&app.state::<ActiveVault>(), db::contacts_list).unwrap().is_empty());

        // Valid atomic replacement commit inserts owner + settings + contact + message in one tx!
        let repl_res = invoke_mock_ipc(
            &webview,
            "commit_replacement_workspace_atomic",
            serde_json::json!({
                "identity": {
                    "name": "Owner",
                    "email": "owner@example.com",
                    "publicKey": repl_owner.public_key,
                    "privateKey": repl_owner.private_key,
                    "fingerprint": repl_owner.fingerprint,
                    "curve": "curve25519",
                    "hasPassphrase": true,
                    "pqKeys": null,
                    "revokedAt": null,
                    "createdAt": 300
                },
                "settingsEntries": [{ "key": "primary_pass_verifier_v1", "value": "v" }],
                "contacts": [{
                    "name": "Peer1",
                    "publicKey": bob_plain.public_key,
                    "fingerprint": bob_plain.fingerprint,
                    "verified": false,
                    "createdAt": 301,
                    "messages": [{
                        "direction": "in",
                        "body": "hello",
                        "msgId": "MSG0001",
                        "blocks": ["B1"],
                        "signatureOk": true,
                        "status": "local",
                        "senderFpr": bob_plain.fingerprint,
                        "createdAt": 302
                    }]
                }],
                "expectedEpoch": "__EMPTY__",
                "rendererId": rid,
                "lockGen": new_floor
            }),
        )
        .unwrap();
        assert_eq!(repl_res["identity"]["privateKey"], pigeon_core::pgp::STORED_KEY_SENTINEL);
        assert_eq!(with_conn(&app.state::<ActiveVault>(), db::contacts_list).unwrap().len(), 1);
        let c0_id = with_conn(&app.state::<ActiveVault>(), db::contacts_list).unwrap()[0].id;
        assert_eq!(
            with_conn(&app.state::<ActiveVault>(), |c| db::messages_list(c, Some(c0_id)))
                .unwrap()
                .len(),
            1
        );

        // R2-P0-02: Retire renderer rid via fresh init_session -> ALL stored-key commands MUST reject retired rid!
        let init2: pigeon_core::pgp::SessionInitResult = serde_json::from_value(
            invoke_mock_ipc(&webview, "core_pgp_init_session", serde_json::json!({})).unwrap(),
        )
        .unwrap();
        assert_ne!(init2.renderer_id, rid);
        for (cmd, args) in [
            (
                "core_pgp_verify_passphrase",
                serde_json::json!({ "rendererId": rid, "lockGen": new_floor, "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL, "passphrase": "owner-pass#1" }),
            ),
            (
                "core_pgp_change_passphrase",
                serde_json::json!({ "rendererId": rid, "lockGen": new_floor, "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL, "oldPass": "owner-pass#1", "newPass": "next#2" }),
            ),
            (
                "core_pgp_stage_decrypt",
                serde_json::json!({ "rendererId": rid, "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL, "passphrase": "owner-pass#1", "lockGen": new_floor, "requestId": "req-retired" }),
            ),
            (
                "core_pgp_sign_detached_with_armored",
                serde_json::json!({ "rendererId": rid, "lockGen": new_floor, "dataB64": pigeon_core::pgp::encode_b64(b"x"), "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL, "passphrase": "" }),
            ),
            (
                "core_pgp_export_protected_private_key",
                serde_json::json!({ "rendererId": rid, "lockGen": new_floor, "sessionRev": init2.session_rev, "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL, "oldPass": "owner-pass#1", "backupPass": "Backup#2026" }),
            ),
            (
                "export_identity_private_key_to_path",
                serde_json::json!({ "rendererId": rid, "lockGen": new_floor, "sessionRev": init2.session_rev, "destPath": ext_export_file.to_string_lossy() }),
            ),
        ] {
            assert!(
                invoke_mock_ipc(&webview, cmd, args).is_err(),
                "R2-P0-02: retired rendererId must be rejected by {cmd}"
            );
        }

        // Clean DB and test legacy raw v26.12.17 armor compatibility under new renderer init2
        let wiped2: pigeon_core::pgp::LockResult = serde_json::from_value(
            invoke_mock_ipc(&webview, "wipe_all", serde_json::json!({})).unwrap(),
        )
        .unwrap();

        // 6) A02: Legacy raw v26.12.17 armor in SQLite still unlocks seamlessly via STORED_KEY_SENTINEL!
        let legacy_gen = pigeon_core::pgp::generate_identity(
            "Legacy",
            "legacy@example.com",
            None,
            pigeon_core::pgp::CurveId::Curve25519,
        )
        .unwrap();
        with_conn(&app.state::<ActiveVault>(), |c| {
            db::identity_save(
                c,
                &db::Identity {
                    name: "Legacy".into(),
                    email: "legacy@example.com".into(),
                    public_key: legacy_gen.public_key.clone(),
                    private_key: legacy_gen.private_key.clone(),
                    fingerprint: legacy_gen.fingerprint.clone(),
                    curve: "curve25519".into(),
                    has_passphrase: false,
                    pq_keys: None,
                    revoked_at: None,
                    created_at: 200,
                },
                None,
            )
        })
        .unwrap();
        let legacy_verify = invoke_mock_ipc(
            &webview,
            "core_pgp_verify_passphrase",
            serde_json::json!({
                "rendererId": init2.renderer_id,
                "lockGen": wiped2.floor,
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "passphrase": ""
            }),
        )
        .unwrap();
        assert_eq!(legacy_verify["status"], "ok");

        // 7) A04: discard_staged_for_gen cleans staged handles for a generation
        let st_cleanup = invoke_mock_ipc(
            &webview,
            "core_pgp_stage_decrypt",
            serde_json::json!({
                "rendererId": init2.renderer_id,
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "passphrase": "",
                "lockGen": wiped2.floor,
                "requestId": "req-legacy-clean"
            }),
        )
        .unwrap();
        assert_eq!(st_cleanup["status"], "ok");
        assert_eq!(store_ref.session_status().unwrap().staged_count, 1);
        let removed = invoke_mock_ipc(
            &webview,
            "core_pgp_discard_staged_for_gen",
            serde_json::json!({ "rendererId": init2.renderer_id, "lockGen": wiped2.floor }),
        )
        .unwrap()
        .as_u64()
        .unwrap();
        assert_eq!(removed, 1);
        assert_eq!(store_ref.session_status().unwrap().staged_count, 0);

        let _ = std::fs::remove_dir_all(&ext_export_dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn private_key_export_lock_before_commit_preserves_existing_file() {
        let base = std::env::temp_dir().join(format!(
            "pigeon-export-lock-race-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let app_dir = base.join("app_data");
        let ext_dir = base.join("user_docs");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::create_dir_all(&ext_dir).unwrap();
        let existing = ext_dir.join("keep_me.asc");
        std::fs::write(&existing, "ORIGINAL_CONTENT").unwrap();

        let res = db::write_private_text_file_atomic(
            &existing.to_string_lossy(),
            &app_dir,
            "NEW_SECRET_ARMOR",
            || Err("导出期间会话已锁定".into()),
        );
        assert!(res.is_err());
        assert_eq!(std::fs::read_to_string(&existing).unwrap(), "ORIGINAL_CONTENT");
        // No leftover temp files in ext_dir
        let entries: Vec<_> = std::fs::read_dir(&ext_dir).unwrap().collect();
        assert_eq!(entries.len(), 1);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn r3_residual_workspace_and_sealed_aead_corrupted_outcome() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-r3-audit-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = ActiveVault::open_root(dir.clone()).unwrap();
        let sessions = PgpSessions::new();
        let store_ref = Arc::clone(&sessions.0);

        let app = tauri::test::mock_builder()
            .manage(vault)
            .manage(HardeningState::default())
            .manage(sessions)
            .manage(PqSessions::new())
            .manage(SessionCoordLock::new())
            .invoke_handler(tauri::generate_handler![
                identity_get,
                identity_create_if_empty,
                commit_replacement_workspace_atomic,
                wipe_all,
                core_pgp_init_session,
                core_pgp_generate_identity,
                core_pgp_verify_passphrase,
                core_pgp_change_passphrase,
                core_pgp_stage_decrypt,
            ])
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();

        let init: pigeon_core::pgp::SessionInitResult = serde_json::from_value(
            invoke_mock_ipc(&webview, "core_pgp_init_session", serde_json::json!({})).unwrap(),
        )
        .unwrap();
        let rid = init.renderer_id.clone();
        let cur_gen = init.floor;

        // 1) R3-P1-02: Seed 0 identities + 1 contact + 1 message -> commit_replacement_workspace_atomic MUST reject and leave [0, 1, 1] untouched!
        let seed_contact = with_conn(&app.state::<ActiveVault>(), |c| {
            let ct = db::contact_add(
                c,
                &db::Contact {
                    id: 0,
                    name: "Leftover".into(),
                    public_key: Some("pk".into()),
                    fingerprint: Some("aa".repeat(20)),
                    verified: false,
                    created_at: 100,
                },
            )?;
            db::message_add(
                c,
                &db::Message {
                    id: 0,
                    contact_id: Some(ct.id),
                    group_id: None,
                    direction: "in".into(),
                    body: "leftover-msg".into(),
                    msg_id: "LEFT0001".into(),
                    blocks: vec!["B0".into()],
                    signature_ok: true,
                    status: "local".into(),
                    sender_fpr: Some("aa".repeat(20)),
                    channel: None,
                    endpoint_id: None,
                    created_at: 101,
                },
            )?;
            Ok(ct)
        })
        .unwrap();

        let new_owner: pigeon_core::pgp::GeneratedKey = serde_json::from_value(
            invoke_mock_ipc(
                &webview,
                "core_pgp_generate_identity",
                serde_json::json!({
                    "rendererId": rid,
                    "lockGen": cur_gen,
                    "name": "OwnerR3",
                    "email": "r3@example.com",
                    "passphrase": "OwnerPass#1",
                    "curve": "curve25519"
                }),
            )
            .unwrap(),
        )
        .unwrap();

        assert!(invoke_mock_ipc(
            &webview,
            "commit_replacement_workspace_atomic",
            serde_json::json!({
                "identity": {
                    "name": "OwnerR3",
                    "email": "r3@example.com",
                    "publicKey": new_owner.public_key,
                    "privateKey": new_owner.private_key,
                    "fingerprint": new_owner.fingerprint,
                    "curve": "curve25519",
                    "hasPassphrase": true,
                    "pqKeys": null,
                    "revokedAt": null,
                    "createdAt": 200
                },
                "settingsEntries": [],
                "contacts": [],
                "expectedEpoch": "__EMPTY__",
                "rendererId": rid,
                "lockGen": cur_gen
            }),
        )
        .is_err());
        // Verify [0, 1, 1] completely unchanged!
        assert!(with_conn(&app.state::<ActiveVault>(), db::identity_get).unwrap().is_none());
        let contacts_after = with_conn(&app.state::<ActiveVault>(), db::contacts_list).unwrap();
        assert_eq!(contacts_after.len(), 1);
        assert_eq!(contacts_after[0].id, seed_contact.id);
        assert_eq!(
            with_conn(&app.state::<ActiveVault>(), |c| db::messages_list(c, Some(seed_contact.id)))
                .unwrap()
                .len(),
            1
        );

        // 2) R3-P2-01: Flip 1 Base64 char inside ciphertext of BOTH protected & unprotected sealed rows
        //    -> stage_decrypt, verify_passphrase, and change_passphrase MUST return Ok with status == "corrupted"!
        for (case_label, pass_opt) in [("protected", Some("ProtPass#1")), ("unprotected", None)] {
            let wiped: pigeon_core::pgp::LockResult = serde_json::from_value(
                invoke_mock_ipc(&webview, "wipe_all", serde_json::json!({})).unwrap(),
            )
            .unwrap();
            let gen_k: pigeon_core::pgp::GeneratedKey = serde_json::from_value(
                invoke_mock_ipc(
                    &webview,
                    "core_pgp_generate_identity",
                    serde_json::json!({
                        "rendererId": rid,
                        "lockGen": wiped.floor,
                        "name": case_label,
                        "email": format!("{case_label}@example.com"),
                        "passphrase": pass_opt,
                        "curve": "curve25519"
                    }),
                )
                .unwrap(),
            )
            .unwrap();
            invoke_mock_ipc(
                &webview,
                "identity_create_if_empty",
                serde_json::json!({
                    "identity": {
                        "name": case_label,
                        "email": format!("{case_label}@example.com"),
                        "publicKey": gen_k.public_key,
                        "privateKey": gen_k.private_key,
                        "fingerprint": gen_k.fingerprint,
                        "curve": "curve25519",
                        "hasPassphrase": pass_opt.is_some(),
                        "pqKeys": null,
                        "revokedAt": null,
                        "createdAt": 300
                    }
                }),
            )
            .unwrap();

            // Flip 1 Base64 char inside the ciphertext region while preserving exact length
            with_conn(&app.state::<ActiveVault>(), |c| {
                let id = db::identity_get(c)?.unwrap();
                assert!(id.private_key.starts_with(NATIVE_SEALED_KEY_PREFIX));
                let mut bytes = id.private_key.into_bytes();
                let flip_idx = NATIVE_SEALED_KEY_PREFIX.len() + 48;
                bytes[flip_idx] = if bytes[flip_idx] == b'A' { b'B' } else { b'A' };
                let tampered = String::from_utf8(bytes).unwrap();
                c.execute(
                    "UPDATE identity SET private_key = ?1 WHERE id = 1",
                    rusqlite::params![tampered],
                )
                .map_err(|e| e.to_string())?;
                Ok(())
            })
            .unwrap();

            let pass_str = pass_opt.unwrap_or("");
            let st_out = invoke_mock_ipc(
                &webview,
                "core_pgp_stage_decrypt",
                serde_json::json!({
                    "rendererId": rid,
                    "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                    "passphrase": pass_str,
                    "lockGen": wiped.floor,
                    "requestId": format!("req-tamper-{case_label}")
                }),
            )
            .unwrap();
            assert_eq!(st_out["status"], "corrupted", "stage {case_label}");

            let vf_out = invoke_mock_ipc(
                &webview,
                "core_pgp_verify_passphrase",
                serde_json::json!({
                    "rendererId": rid,
                    "lockGen": wiped.floor,
                    "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                    "passphrase": pass_str
                }),
            )
            .unwrap();
            assert_eq!(vf_out["status"], "corrupted", "verify {case_label}");

            let ch_out = invoke_mock_ipc(
                &webview,
                "core_pgp_change_passphrase",
                serde_json::json!({
                    "rendererId": rid,
                    "lockGen": wiped.floor,
                    "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                    "oldPass": pass_str,
                    "newPass": "NextPass#2"
                }),
            )
            .unwrap();
            assert_eq!(ch_out["status"], "corrupted", "change {case_label}");
            assert_eq!(store_ref.session_status().unwrap().staged_count, 0);

            // Removing .vault_seal.key MUST still return Fatal Err (not Ok(Corrupted))!
            std::fs::remove_file(vault_seal_key_path(&dir)).unwrap();
            assert!(invoke_mock_ipc(
                &webview,
                "core_pgp_verify_passphrase",
                serde_json::json!({
                    "rendererId": rid,
                    "lockGen": wiped.floor,
                    "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                    "passphrase": pass_str
                }),
            )
            .is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn dearmor_test_payload_bytes(armored: &str) -> Vec<u8> {
        let mut in_body = false;
        let mut b64 = String::new();
        for raw_line in armored.lines() {
            let line = raw_line.trim();
            if line.starts_with("-----BEGIN ") {
                continue;
            }
            if line.starts_with("-----END ") {
                break;
            }
            if !in_body {
                if line.is_empty() {
                    in_body = true;
                }
                continue;
            }
            if line.starts_with('=') {
                break;
            }
            b64.push_str(line);
        }
        pigeon_core::pgp::decode_strict_b64_bounded(
            &b64,
            "test armor payload",
            pigeon_core::pgp::MAX_PGP_BINARY_KEY_BYTES,
        )
        .unwrap()
    }

    #[test]
    fn r4_binary_private_convert_rejects_appended_public_cert_with_zero_pending() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-r4-audit-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = ActiveVault::open_root(dir.clone()).unwrap();
        let sessions = PgpSessions::new();
        let store_ref = Arc::clone(&sessions.0);

        let app = tauri::test::mock_builder()
            .manage(vault)
            .manage(HardeningState::default())
            .manage(sessions)
            .manage(PqSessions::new())
            .manage(SessionCoordLock::new())
            .invoke_handler(tauri::generate_handler![
                core_pgp_init_session,
                core_pgp_binary_private_key_to_armored,
                core_pgp_binary_public_key_to_armored,
                core_pgp_discard_pending_key,
            ])
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();

        let init: pigeon_core::pgp::SessionInitResult = serde_json::from_value(
            invoke_mock_ipc(&webview, "core_pgp_init_session", serde_json::json!({})).unwrap(),
        )
        .unwrap();
        let rid = init.renderer_id;
        let gen = init.floor;

        let keys = [
            pigeon_core::pgp::generate_identity(
                "R4A",
                "r4a@example.com",
                Some("Pass#1"),
                pigeon_core::pgp::CurveId::Curve25519,
            )
            .unwrap(),
            pigeon_core::pgp::generate_identity(
                "R4B",
                "r4b@example.com",
                None,
                pigeon_core::pgp::CurveId::P256,
            )
            .unwrap(),
        ];
        let priv_bins: Vec<Vec<u8>> = keys
            .iter()
            .map(|k| dearmor_test_payload_bytes(&k.private_key))
            .collect();
        let pub_bins: Vec<Vec<u8>> = keys
            .iter()
            .map(|k| dearmor_test_payload_bytes(&k.public_key))
            .collect();

        for i in 0..keys.len() {
            let other = (i + 1) % keys.len();
            // Reject private || own_public, private || unrelated_public, private || private, private || tag0
            for bad_payload in [
                [priv_bins[i].as_slice(), pub_bins[i].as_slice()].concat(),
                [priv_bins[i].as_slice(), pub_bins[other].as_slice()].concat(),
                [priv_bins[i].as_slice(), priv_bins[i].as_slice()].concat(),
                [priv_bins[i].as_slice(), &[0xC0u8, 0x00][..]].concat(),
            ] {
                assert!(
                    invoke_mock_ipc(
                        &webview,
                        "core_pgp_binary_private_key_to_armored",
                        serde_json::json!({
                            "rendererId": rid,
                            "lockGen": gen,
                            "dataB64": pigeon_core::pgp::encode_b64(&bad_payload),
                        }),
                    )
                    .is_err(),
                    "R4-P1-01: expected rejection for concatenated/malformed private payload (profile {i})"
                );
                assert_eq!(
                    store_ref.session_status().unwrap().pending_key_count,
                    0,
                    "R4-P1-01: rejected conversion must never issue a pending handle"
                );
            }

            // Valid single private key control succeeds and issues 1 opaque pending handle
            let ok_handle = invoke_mock_ipc(
                &webview,
                "core_pgp_binary_private_key_to_armored",
                serde_json::json!({
                    "rendererId": rid,
                    "lockGen": gen,
                    "dataB64": pigeon_core::pgp::encode_b64(&priv_bins[i]),
                }),
            )
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
            assert!(ok_handle.starts_with(pigeon_core::pgp::PENDING_KEY_HANDLE_PREFIX));
            assert_eq!(store_ref.session_status().unwrap().pending_key_count, 1);
            invoke_mock_ipc(
                &webview,
                "core_pgp_discard_pending_key",
                serde_json::json!({
                    "rendererId": rid,
                    "keyHandle": ok_handle,
                }),
            )
            .unwrap();
            assert_eq!(store_ref.session_status().unwrap().pending_key_count, 0);

            // Public converter rejects public || public, public || private, public || tag0, and accepts single public
            for bad_pub in [
                [pub_bins[i].as_slice(), pub_bins[other].as_slice()].concat(),
                [pub_bins[i].as_slice(), priv_bins[i].as_slice()].concat(),
                [pub_bins[i].as_slice(), &[0x80u8, 0x00][..]].concat(),
            ] {
                assert!(invoke_mock_ipc(
                    &webview,
                    "core_pgp_binary_public_key_to_armored",
                    serde_json::json!({
                        "dataB64": pigeon_core::pgp::encode_b64(&bad_pub),
                    }),
                )
                .is_err());
            }
            let ok_pub = invoke_mock_ipc(
                &webview,
                "core_pgp_binary_public_key_to_armored",
                serde_json::json!({
                    "dataB64": pigeon_core::pgp::encode_b64(&pub_bins[i]),
                }),
            )
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
            assert!(ok_pub.contains("BEGIN PGP PUBLIC KEY BLOCK"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn core_pq_mock_runtime_isolation_sealing_rotation_and_local_crypto() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-pq-mock-runtime-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = ActiveVault::open_root(dir.clone()).unwrap();

        let pgp_sessions = PgpSessions::new();
        let pq_sessions = PqSessions::new();
        let pq_ref = Arc::clone(&pq_sessions.0);

        let app = tauri::test::mock_builder()
            .manage(vault)
            .manage(HardeningState::default())
            .manage(pgp_sessions)
            .manage(pq_sessions)
            .manage(SessionCoordLock::new())
            .invoke_handler(tauri::generate_handler![
                identity_get,
                identity_save,
                identity_create_if_empty,
                identity_update_guarded,
                restore_full_backup_atomic,
                commit_replacement_workspace_atomic,
                wipe_all,
                secure_shred_all,
                core_pgp_init_session,
                core_pgp_generate_identity,
                core_pgp_lock,
                core_pq_create_keyring,
                core_pq_discard_pending,
                core_pq_stage_unprotect,
                core_pq_cancel_stage_request,
                core_pq_discard_staged,
                core_pq_commit_staged,
                core_pq_revoke_commit_or_staged,
                core_pq_verify_passphrase,
                core_pq_reprotect,
                core_pq_stage_rotate_kem,
                core_pq_stage_prune_retiring_kem,
                core_pq_export_protected_keyring,
                core_pq_build_bundle,
                core_pq_sign_cert,
                core_pq_sign_revocation,
                core_pq_seal_v2,
                core_pq_open_seal_v2,
                core_local_encrypt_string,
                core_local_decrypt_string,
                core_local_encrypt_strings_batch,
                core_local_decrypt_strings_batch,
                core_local_encrypt_attachment_chunk,
                core_local_decrypt_attachment_chunk,
            ])
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();

        let assert_no_pq_secrets = |v: &serde_json::Value, label: &str| {
            let s = v.to_string();
            for forbidden in ["\"edSk\"", "\"mldsaSk\"", "\"xSk\"", "\"localDek\""] {
                assert!(
                    !s.contains(forbidden),
                    "{label}: secret key marker {forbidden} leaked over IPC: {s}"
                );
            }
        };

        // 0) Synchronized init_session initializes both PgpSessions and PqSessions atomically
        let init_val = invoke_mock_ipc(&webview, "core_pgp_init_session", serde_json::json!({})).unwrap();
        let init: NativeSessionInitResult = serde_json::from_value(init_val).unwrap();
        let rid = init.renderer_id.clone();
        let mut cur_gen = init.floor;
        let mut cur_pq_rev = init.pq_session_rev;
        assert_eq!(cur_pq_rev, 1);

        // 1) Create PGP + PQ keyring -> ZERO raw secrets in IPC responses!
        let pgp_gen: pigeon_core::pgp::GeneratedKey = serde_json::from_value(
            invoke_mock_ipc(
                &webview,
                "core_pgp_generate_identity",
                serde_json::json!({
                    "rendererId": rid,
                    "lockGen": cur_gen,
                    "name": "AlicePQ",
                    "email": "alice@pq.test",
                    "passphrase": "AlicePass#2026",
                    "curve": "curve25519"
                }),
            )
            .unwrap(),
        )
        .unwrap();

        let pq_created_val = invoke_mock_ipc(
            &webview,
            "core_pq_create_keyring",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "passphrase": "AlicePass#2026",
                "nowMs": 1_700_000_000_000i64
            }),
        )
        .unwrap();
        assert_no_pq_secrets(&pq_created_val, "core_pq_create_keyring");
        let pq_created: pigeon_core::pq_session::PqCreateResult =
            serde_json::from_value(pq_created_val).unwrap();
        assert!(pq_created
            .pending_pq_handle
            .starts_with(pigeon_core::pq_session::PENDING_PQ_HANDLE_PREFIX));

        // Save into SQLite via identity_create_if_empty -> sealed at rest & redacted on IPC!
        let saved_val = invoke_mock_ipc(
            &webview,
            "identity_create_if_empty",
            serde_json::json!({
                "identity": {
                    "name": "AlicePQ",
                    "email": "alice@pq.test",
                    "publicKey": pgp_gen.public_key,
                    "privateKey": pgp_gen.private_key,
                    "fingerprint": pgp_gen.fingerprint,
                    "curve": "curve25519",
                    "hasPassphrase": true,
                    "pqKeys": pq_created.pending_pq_handle,
                    "revokedAt": null,
                    "createdAt": 100
                }
            }),
        )
        .unwrap();
        assert_no_pq_secrets(&saved_val, "identity_create_if_empty");
        assert_eq!(saved_val["identity"]["privateKey"], pigeon_core::pgp::STORED_KEY_SENTINEL);
        assert_eq!(saved_val["identity"]["pqKeys"], pigeon_core::pq_session::STORED_PQ_SENTINEL);
        let ws_epoch = saved_val["workspaceEpoch"].as_str().unwrap().to_string();

        // Raw SQLite row MUST be sealed with NATIVE_SEALED_KEY_PREFIX (distinct AAD from PGP!)
        let raw_row = with_conn(&app.state::<ActiveVault>(), db::identity_get).unwrap().unwrap();
        let raw_pq_col = raw_row.pq_keys.clone().unwrap();
        assert!(raw_pq_col.starts_with(NATIVE_SEALED_KEY_PREFIX));
        assert!(!raw_pq_col.contains("\"edSk\""));
        let (unsealed_pq_json, _) = unseal_stored_pq_keys(
            &dir,
            profiles::DEFAULT_PROFILE_ID,
            &VaultKeystoreManager::file_fallback_only(),
            &raw_pq_col,
        )
        .unwrap();
        assert!(!unsealed_pq_json.contains("\"edSk\""));
        // Cross-column swap check: trying to unseal sealed PGP key with PQ AAD MUST fail!
        assert!(matches!(
            unseal_stored_pq_keys(
                &dir,
                profiles::DEFAULT_PROFILE_ID,
                &VaultKeystoreManager::file_fallback_only(),
                &raw_row.private_key,
            ),
            Err(StoredKeyError::AuthenticatedCorruption(_))
        ));

        // identity_get redacts pqKeys to STORED_PQ_SENTINEL
        let fetched = invoke_mock_ipc(&webview, "identity_get", serde_json::json!({})).unwrap();
        assert_no_pq_secrets(&fetched, "identity_get");
        assert_eq!(fetched["pqKeys"], pigeon_core::pq_session::STORED_PQ_SENTINEL);

        // 2) Verify passphrase mismatch vs success, stage unprotect, commit
        let bad_vf = invoke_mock_ipc(
            &webview,
            "core_pq_verify_passphrase",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "pqRef": pigeon_core::pq_session::STORED_PQ_SENTINEL,
                "passphrase": "wrong-pass"
            }),
        )
        .unwrap();
        assert_eq!(bad_vf["status"], "passphrase_mismatch");

        let staged_val = invoke_mock_ipc(
            &webview,
            "core_pq_stage_unprotect",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "requestId": "pq-req-1",
                "pqRef": pigeon_core::pq_session::STORED_PQ_SENTINEL,
                "passphrase": "AlicePass#2026"
            }),
        )
        .unwrap();
        assert_no_pq_secrets(&staged_val, "core_pq_stage_unprotect");
        assert_eq!(staged_val["status"], "ok");
        let staged_hid = staged_val["value"]["handleId"].as_str().unwrap().to_string();

        // Pre-commit localCrypto with staged handle works
        let pre_enc = invoke_mock_ipc(
            &webview,
            "core_local_encrypt_string",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "pqSessionRev": null,
                "handleId": staged_hid,
                "plain": "pre-commit-secret",
                "aadScope": "msg"
            }),
        )
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();

        // Commit staged -> exact pq_session_rev + 1
        let commit_val = invoke_mock_ipc(
            &webview,
            "core_pq_commit_staged",
            serde_json::json!({
                "rendererId": rid,
                "handleId": staged_hid,
                "lockGen": cur_gen,
                "expectedPqSessionRev": cur_pq_rev,
                "commitToken": "pq-tok-1"
            }),
        )
        .unwrap();
        assert_no_pq_secrets(&commit_val, "core_pq_commit_staged");
        let committed: pigeon_core::pq_session::PqCommitResult =
            serde_json::from_value(commit_val).unwrap();
        assert_eq!(committed.pq_session_rev, cur_pq_rev + 1);
        cur_pq_rev = committed.pq_session_rev;

        // 3) Active session: decrypt pre-commit string, batch localCrypto, PGA2 attachment chunk, bundle, cert, revocation, seal_v2 / open_seal_v2
        let pre_dec = invoke_mock_ipc(
            &webview,
            "core_local_decrypt_string",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "pqSessionRev": cur_pq_rev,
                "handleId": null,
                "stored": pre_enc,
                "aadScope": "msg",
                "allowLegacyPlaintext": false
            }),
        )
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
        assert_eq!(pre_dec, "pre-commit-secret");

        let batch_enc = invoke_mock_ipc(
            &webview,
            "core_local_encrypt_strings_batch",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "pqSessionRev": cur_pq_rev,
                "handleId": null,
                "items": [
                    { "plain": "m1", "aadScope": "msg" },
                    { "plain": "m2", "aadScope": "msg" }
                ]
            }),
        )
        .unwrap();
        let batch_dec = invoke_mock_ipc(
            &webview,
            "core_local_decrypt_strings_batch",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "pqSessionRev": cur_pq_rev,
                "handleId": null,
                "items": [
                    { "stored": batch_enc[0], "aadScope": "msg", "allowLegacyPlaintext": false },
                    { "stored": batch_enc[1], "aadScope": "msg", "allowLegacyPlaintext": false }
                ]
            }),
        )
        .unwrap();
        assert_eq!(batch_dec, serde_json::json!(["m1", "m2"]));

        let enc_chunk_b64 = invoke_mock_ipc(
            &webview,
            "core_local_encrypt_attachment_chunk",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "pqSessionRev": cur_pq_rev,
                "handleId": null,
                "storageId": "att-p4",
                "chunkIdx": 0,
                "plainB64": pigeon_core::pgp::encode_b64(b"binary-payload-p4"),
                "totalChunks": 1
            }),
        )
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
        let dec_chunk = invoke_mock_ipc(
            &webview,
            "core_local_decrypt_attachment_chunk",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "pqSessionRev": cur_pq_rev,
                "handleId": null,
                "storageId": "att-p4",
                "chunkIdx": 0,
                "storedB64": enc_chunk_b64,
                "requireEncrypted": true,
                "expectedTotalChunks": 1
            }),
        )
        .unwrap();
        assert_eq!(dec_chunk["format"], "pga2");
        assert_eq!(dec_chunk["isFinal"], true);
        assert_eq!(
            pigeon_core::pgp::decode_strict_b64_bounded(
                dec_chunk["plainB64"].as_str().unwrap(),
                "p",
                1024
            )
            .unwrap(),
            b"binary-payload-p4"
        );

        let bundle_val = invoke_mock_ipc(
            &webview,
            "core_pq_build_bundle",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "pqSessionRev": cur_pq_rev,
                "handleId": null,
                "req": {
                    "pgpPublic": pgp_gen.public_key,
                    "pgpFpr": pgp_gen.fingerprint,
                    "pgpSig": null,
                    "gen": 1,
                    "certs": [],
                    "revocations": []
                }
            }),
        )
        .unwrap();
        assert_no_pq_secrets(&bundle_val, "core_pq_build_bundle");

        let seal_val = invoke_mock_ipc(
            &webview,
            "core_pq_seal_v2",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "pqSessionRev": cur_pq_rev,
                "text": "hello-pigeon-seal-v2",
                "senderFpr": pgp_gen.fingerprint,
                "recipients": [{ "fpr": pgp_gen.fingerprint, "bundle": bundle_val }],
                "bundle": bundle_val,
                "ctx": null,
                "nowMs": 1_700_000_000_100i64
            }),
        )
        .unwrap();
        assert_no_pq_secrets(&seal_val, "core_pq_seal_v2");

        let opened_val = invoke_mock_ipc(
            &webview,
            "core_pq_open_seal_v2",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "pqSessionRev": cur_pq_rev,
                "seal": seal_val,
                "myFpr": pgp_gen.fingerprint,
                "senderEdPk": pq_created.meta.ed_pk,
                "senderMldsaPk": pq_created.meta.mldsa_pk,
                "opts": { "nowMs": 1_700_000_000_200i64 }
            }),
        )
        .unwrap();
        assert_eq!(opened_val["text"], "hello-pigeon-seal-v2");
        assert_eq!(opened_val["sigOk"], true);

        // 4) Atomic KEM rotation -> persists pending handle (preserving STORED_KEY_SENTINEL for PGP!) -> commit -> old seal opens via retiring epoch!
        let rot_val = invoke_mock_ipc(
            &webview,
            "core_pq_stage_rotate_kem",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "pqSessionRev": cur_pq_rev,
                "requestId": "pq-rot-1",
                "passphrase": "AlicePass#2026",
                "graceDays": 14,
                "nowMs": 1_700_000_001_000i64
            }),
        )
        .unwrap();
        assert_no_pq_secrets(&rot_val, "core_pq_stage_rotate_kem");
        let rot: pigeon_core::pq_session::PqRotateStageResult =
            serde_json::from_value(rot_val).unwrap();
        assert_eq!(rot.meta.gen, 2);

        let upd = invoke_mock_ipc(
            &webview,
            "identity_update_guarded",
            serde_json::json!({
                "identity": {
                    "name": "AlicePQ",
                    "email": "alice@pq.test",
                    "publicKey": pgp_gen.public_key,
                    "privateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                    "fingerprint": pgp_gen.fingerprint,
                    "curve": "curve25519",
                    "hasPassphrase": true,
                    "pqKeys": rot.pending_pq_handle,
                    "revokedAt": null,
                    "createdAt": 100
                },
                "expectedEpoch": ws_epoch
            }),
        )
        .unwrap();
        assert_eq!(upd["identity"]["privateKey"], pigeon_core::pgp::STORED_KEY_SENTINEL);
        assert_eq!(upd["identity"]["pqKeys"], pigeon_core::pq_session::STORED_PQ_SENTINEL);
        let raw_after_rot = with_conn(&app.state::<ActiveVault>(), db::identity_get).unwrap().unwrap();
        assert_eq!(raw_after_rot.private_key, raw_row.private_key, "PGP sealed row must stay intact when updating pqKeys");
        assert_ne!(raw_after_rot.pq_keys.as_deref(), Some(raw_pq_col.as_str()), "PQ sealed row must update cleanly");

        let rot_commit: pigeon_core::pq_session::PqCommitResult = serde_json::from_value(
            invoke_mock_ipc(
                &webview,
                "core_pq_commit_staged",
                serde_json::json!({
                    "rendererId": rid,
                    "handleId": rot.handle_id,
                    "lockGen": cur_gen,
                    "expectedPqSessionRev": cur_pq_rev,
                    "commitToken": "pq-tok-rot-2"
                }),
            )
            .unwrap(),
        )
        .unwrap();
        cur_pq_rev = rot_commit.pq_session_rev;

        let opened_ret = invoke_mock_ipc(
            &webview,
            "core_pq_open_seal_v2",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "pqSessionRev": cur_pq_rev,
                "seal": seal_val,
                "myFpr": pgp_gen.fingerprint,
                "senderEdPk": pq_created.meta.ed_pk,
                "senderMldsaPk": pq_created.meta.mldsa_pk,
                "opts": { "nowMs": 1_700_000_002_000i64 }
            }),
        )
        .unwrap();
        assert_eq!(opened_ret["text"], "hello-pigeon-seal-v2");
        assert_eq!(opened_ret["viaRetiringKey"], true);

        // 5) Export protected backup keyring (ONLY encrypted JSON, rejects < 6 chars)
        assert!(invoke_mock_ipc(
            &webview,
            "core_pq_export_protected_keyring",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "pqSessionRev": cur_pq_rev,
                "backupPassphrase": "short"
            }),
        )
        .is_err());
        let backup_pq_val = invoke_mock_ipc(
            &webview,
            "core_pq_export_protected_keyring",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "pqSessionRev": cur_pq_rev,
                "backupPassphrase": "BackupPass#2026"
            }),
        )
        .unwrap();
        assert_no_pq_secrets(&backup_pq_val, "core_pq_export_protected_keyring");
        let backup_pq_str = backup_pq_val.as_str().unwrap().to_string();
        assert!(pigeon_core::bundle::is_keyring_encrypted(&backup_pq_str));

        // 6) Synchronized core_pgp_lock revokes BOTH PGP and PQ sessions atomically!
        let lock_res: NativeLockResult = serde_json::from_value(
            invoke_mock_ipc(
                &webview,
                "core_pgp_lock",
                serde_json::json!({
                    "rendererId": rid,
                    "minValidGen": cur_gen + 1
                }),
            )
            .unwrap(),
        )
        .unwrap();
        cur_gen = lock_res.floor;
        assert!(lock_res.pq_session_rev > cur_pq_rev);
        assert!(!pq_ref.session_status().unwrap().unlocked);
        assert!(invoke_mock_ipc(
            &webview,
            "core_local_decrypt_string",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen - 1,
                "pqSessionRev": cur_pq_rev,
                "handleId": null,
                "stored": pre_enc,
                "aadScope": "msg",
                "allowLegacyPlaintext": false
            }),
        )
        .is_err());

        // 7) Tamper 1 Base64 char in sealed pq_keys -> AuthenticatedCorruption -> Ok(status == "corrupted")!
        with_conn(&app.state::<ActiveVault>(), |c| {
            let id = db::identity_get(c)?.unwrap();
            let mut bytes = id.pq_keys.unwrap().into_bytes();
            let flip_idx = NATIVE_SEALED_KEY_PREFIX.len() + 48;
            bytes[flip_idx] = if bytes[flip_idx] == b'A' { b'B' } else { b'A' };
            let tampered = String::from_utf8(bytes).unwrap();
            c.execute(
                "UPDATE identity SET pq_keys = ?1 WHERE id = 1",
                rusqlite::params![tampered],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        })
        .unwrap();
        let tamper_stage = invoke_mock_ipc(
            &webview,
            "core_pq_stage_unprotect",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "requestId": "pq-tamper-1",
                "pqRef": pigeon_core::pq_session::STORED_PQ_SENTINEL,
                "passphrase": "AlicePass#2026"
            }),
        )
        .unwrap();
        assert_eq!(tamper_stage["status"], "corrupted");

        // Removing .vault_seal.key MUST return Fatal Err (not Ok(Corrupted))!
        std::fs::remove_file(vault_seal_key_path(&dir)).unwrap();
        assert!(invoke_mock_ipc(
            &webview,
            "core_pq_stage_unprotect",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "requestId": "pq-missing-seal-1",
                "pqRef": pigeon_core::pq_session::STORED_PQ_SENTINEL,
                "passphrase": "AlicePass#2026"
            }),
        )
        .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f04_pgp_seal_aad_contract_legacy_migration_and_cross_column_rejection() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-f04-aad-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = ActiveVault::open_root(dir.clone()).unwrap();

        let app = tauri::test::mock_builder()
            .manage(vault)
            .manage(HardeningState::default())
            .manage(ExportStreams::new())
            .manage(PgpSessions::new())
            .manage(PqSessions::new())
            .manage(SessionCoordLock::new())
            .invoke_handler(pigeon_invoke_handler!())
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();

        let init: NativeSessionInitResult = serde_json::from_value(
            invoke_mock_ipc(&webview, "core_pgp_init_session", serde_json::json!({})).unwrap(),
        )
        .unwrap();
        let rid = init.renderer_id;
        let cur_gen = init.floor;

        // 1) Create new PGP + PQ identity and persist via identity_create_if_empty
        let pgp_gen = invoke_mock_ipc(
            &webview,
            "core_pgp_generate_identity",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "name": "AadUser",
                "email": "aad@pigeon.test",
                "passphrase": "AadPass#2026",
                "curve": "curve25519"
            }),
        )
        .unwrap();
        let pq_gen: pigeon_core::pq_session::PqCreateResult = serde_json::from_value(
            invoke_mock_ipc(
                &webview,
                "core_pq_create_keyring",
                serde_json::json!({
                    "rendererId": rid,
                    "lockGen": cur_gen,
                    "passphrase": "AadPass#2026"
                }),
            )
            .unwrap(),
        )
        .unwrap();
        invoke_mock_ipc(
            &webview,
            "identity_create_if_empty",
            serde_json::json!({
                "identity": {
                    "id": 1,
                    "name": "AadUser",
                    "email": "aad@pigeon.test",
                    "fingerprint": pgp_gen["fingerprint"].as_str().unwrap(),
                    "publicKey": pgp_gen["publicKey"].as_str().unwrap(),
                    "privateKey": pgp_gen["privateKey"].as_str().unwrap(),
                    "curve": "curve25519",
                    "hasPassphrase": true,
                    "pqKeys": pq_gen.pending_pq_handle,
                    "revokedAt": null,
                    "createdAt": 100
                }
            }),
        )
        .unwrap();

        let raw_row = with_conn(&app.state::<ActiveVault>(), db::identity_get).unwrap().unwrap();
        let raw_pgp_col = raw_row.private_key.clone();
        let raw_pq_col = raw_row.pq_keys.clone().unwrap();
        let seal_key = load_vault_seal_key(&dir).unwrap().unwrap();

        // 2) Newly sealed PGP row MUST decrypt strictly under pigeon/native-pgp-seal/v1
        //    and MUST NOT decrypt under legacy or PQ AAD!
        let pgp_b64 = raw_pgp_col.strip_prefix(NATIVE_SEALED_KEY_PREFIX).unwrap();
        let pgp_blob = pigeon_core::pgp::decode_strict_b64_bounded(
            pgp_b64,
            "test pgp blob",
            pigeon_core::pgp::MAX_PGP_ARMOR_BYTES + 40,
        )
        .unwrap();
        let pgp_plain = pigeon_core::pq::aead_decrypt(
            seal_key.as_slice(),
            &pgp_blob[..24],
            &pgp_blob[24..],
            Some(b"pigeon/native-pgp-seal/v1"),
        )
        .expect("new PGP row must be sealed with pigeon/native-pgp-seal/v1");
        assert!(pigeon_core::pq::aead_decrypt(
            seal_key.as_slice(),
            &pgp_blob[..24],
            &pgp_blob[24..],
            Some(b"pigeon/native-vault-seal/v1"),
        )
        .is_err());
        assert!(pigeon_core::pq::aead_decrypt(
            seal_key.as_slice(),
            &pgp_blob[..24],
            &pgp_blob[24..],
            Some(b"pigeon/native-pq-seal/v1"),
        )
        .is_err());

        // 3) Legacy Phase 3 PGP row sealed under pigeon/native-vault-seal/v1 remains readable via bounded migration path
        let legacy_nonce = pigeon_core::pq::random_array::<24>().unwrap();
        let legacy_ct = pigeon_core::pq::aead_encrypt(
            seal_key.as_slice(),
            legacy_nonce.as_slice(),
            &pgp_plain,
            Some(b"pigeon/native-vault-seal/v1"),
        )
        .unwrap();
        let mut legacy_payload = Vec::with_capacity(24 + legacy_ct.len());
        legacy_payload.extend_from_slice(legacy_nonce.as_slice());
        legacy_payload.extend_from_slice(&legacy_ct);
        let legacy_sealed_pgp = format!(
            "{NATIVE_SEALED_KEY_PREFIX}{}",
            pigeon_core::pgp::encode_b64(&legacy_payload)
        );
        with_conn(&app.state::<ActiveVault>(), |c| {
            c.execute(
                "UPDATE identity SET private_key = ?1 WHERE id = 1",
                rusqlite::params![legacy_sealed_pgp],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        })
        .unwrap();
        let legacy_stage = invoke_mock_ipc(
            &webview,
            "core_pgp_stage_decrypt",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "requestId": "f04-legacy-pgp-read",
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "passphrase": "AadPass#2026"
            }),
        )
        .unwrap();
        assert_eq!(legacy_stage["status"], "ok");

        // 4) Cross-column swaps MUST fail closed as authenticated corruption (status == "corrupted"):
        //    (a) PQ ciphertext placed into private_key column
        //    (b) New PGP ciphertext placed into pq_keys column
        //    (c) Legacy PGP ciphertext placed into pq_keys column
        with_conn(&app.state::<ActiveVault>(), |c| {
            c.execute(
                "UPDATE identity SET private_key = ?1, pq_keys = ?2 WHERE id = 1",
                rusqlite::params![raw_pq_col, raw_pgp_col],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        })
        .unwrap();
        let swap_pgp = invoke_mock_ipc(
            &webview,
            "core_pgp_stage_decrypt",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "requestId": "f04-swap-pgp",
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "passphrase": "AadPass#2026"
            }),
        )
        .unwrap();
        assert_eq!(swap_pgp["status"], "corrupted");

        let swap_pq = invoke_mock_ipc(
            &webview,
            "core_pq_stage_unprotect",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "requestId": "f04-swap-pq",
                "pqRef": pigeon_core::pq_session::STORED_PQ_SENTINEL,
                "passphrase": "AadPass#2026"
            }),
        )
        .unwrap();
        assert_eq!(swap_pq["status"], "corrupted");

        with_conn(&app.state::<ActiveVault>(), |c| {
            c.execute(
                "UPDATE identity SET pq_keys = ?1 WHERE id = 1",
                rusqlite::params![legacy_sealed_pgp],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        })
        .unwrap();
        let swap_legacy_pq = invoke_mock_ipc(
            &webview,
            "core_pq_stage_unprotect",
            serde_json::json!({
                "rendererId": rid,
                "lockGen": cur_gen,
                "requestId": "f04-swap-legacy-pq",
                "pqRef": pigeon_core::pq_session::STORED_PQ_SENTINEL,
                "passphrase": "AadPass#2026"
            }),
        )
        .unwrap();
        assert_eq!(swap_legacy_pq["status"], "corrupted");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_identity_profiles_isolation_lock_gen_switch_delete_and_security_posture() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-multi-profile-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let hardening = mem_hardening::apply_process_hardening();
        let vault = ActiveVault::open_root(dir.clone()).unwrap();
        let pgp_sessions = PgpSessions::new();
        let pq_sessions = PqSessions::new();
        let pgp_ref = Arc::clone(&pgp_sessions.0);
        let pq_ref = Arc::clone(&pq_sessions.0);

        let app = tauri::test::mock_builder()
            .manage(vault)
            .manage(HardeningState(hardening))
            .manage(ExportStreams::new())
            .manage(pgp_sessions)
            .manage(pq_sessions)
            .manage(SessionCoordLock::new())
            .invoke_handler(pigeon_invoke_handler!())
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();

        // 1) security_posture reports honest runtime posture (file_fallback_0600 in isolated unit test)
        let posture = invoke_mock_ipc(&webview, "security_posture", serde_json::json!({})).unwrap();
        assert_eq!(posture["ramEncryptedCustody"], true);
        assert_eq!(posture["kdfDefault"], "ARGON2ID");
        assert_eq!(posture["keystoreBackend"], "file_fallback_0600");
        #[cfg(unix)]
        assert_eq!(posture["coreDumpDisabled"], true);

        // 2) Default Argon2id v2 verifiers when iters is omitted
        let default_wipe_str = invoke_mock_ipc(
            &webview,
            "core_create_wipe_verifier",
            serde_json::json!({ "passphrase": "AltGuard#2026" }),
        )
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
        let wipe_v2: serde_json::Value = serde_json::from_str(&default_wipe_str).unwrap();
        assert_eq!(wipe_v2["v"], 2);
        assert_eq!(wipe_v2["alg"], "ARGON2ID");
        assert_eq!(wipe_v2["mKiB"], 32_768);
        assert_eq!(wipe_v2["t"], 3);
        assert_eq!(wipe_v2["p"], 1);
        let verify_v2 = invoke_mock_ipc(
            &webview,
            "core_verify_wipe_passphrase",
            serde_json::json!({ "passphrase": "AltGuard#2026", "storedRaw": default_wipe_str }),
        )
        .unwrap();
        assert_eq!(verify_v2["status"], "match");

        let default_primary_str = invoke_mock_ipc(
            &webview,
            "core_create_primary_passphrase_verifier",
            serde_json::json!({ "passphrase": "MainGuard#2026" }),
        )
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
        let prim_v2: serde_json::Value = serde_json::from_str(&default_primary_str).unwrap();
        assert_eq!(prim_v2["v"], 2);
        assert_eq!(prim_v2["alg"], "ARGON2ID");

        // 3) Path traversal rejected across all profile commands
        for bad_id in ["../evil", "a/b", "..", "", "BadUpper"] {
            assert!(invoke_mock_ipc(
                &webview,
                "profile_switch",
                serde_json::json!({ "profileId": bad_id, "rendererId": "r1" }),
            )
            .is_err());
            assert!(invoke_mock_ipc(
                &webview,
                "profile_update_meta",
                serde_json::json!({ "profileId": bad_id, "label": "X" }),
            )
            .is_err());
            assert!(invoke_mock_ipc(
                &webview,
                "profile_delete",
                serde_json::json!({ "profileId": bad_id, "rendererId": "r1" }),
            )
            .is_err());
        }

        // 4) Seed Profile A (default) with unlocked PGP+PQ sessions, contact, attachment, and an open export stream
        let list0 = invoke_mock_ipc(&webview, "profile_list", serde_json::json!({})).unwrap();
        assert_eq!(list0["activeProfileId"], "default");
        assert_eq!(list0["profiles"].as_array().unwrap().len(), 1);

        let init1 = invoke_mock_ipc(&webview, "core_pgp_init_session", serde_json::json!({})).unwrap();
        let rid1 = init1["rendererId"].as_str().unwrap().to_string();
        let gen1 = init1["floor"].as_u64().unwrap();
        let rev1 = init1["sessionRev"].as_u64().unwrap();
        let pq_rev1 = init1["pqSessionRev"].as_u64().unwrap();

        let gen_a = invoke_mock_ipc(
            &webview,
            "core_pgp_generate_identity",
            serde_json::json!({
                "rendererId": rid1, "lockGen": gen1,
                "name": "AliceA", "email": "a@example.com",
                "passphrase": "PassA#2026", "curve": "curve25519"
            }),
        )
        .unwrap();
        let pq_a = invoke_mock_ipc(
            &webview,
            "core_pq_create_keyring",
            serde_json::json!({ "rendererId": rid1, "lockGen": gen1, "passphrase": "PassA#2026" }),
        )
        .unwrap();
        invoke_mock_ipc(
            &webview,
            "identity_create_if_empty",
            serde_json::json!({
                "identity": {
                    "name": "AliceA", "email": "a@example.com",
                    "publicKey": gen_a["publicKey"], "privateKey": gen_a["privateKey"],
                    "fingerprint": gen_a["fingerprint"], "curve": "curve25519",
                    "hasPassphrase": true, "pqKeys": pq_a["pendingPqHandle"],
                    "revokedAt": null, "createdAt": 1700000001
                }
            }),
        )
        .unwrap();

        let st_pgp_a = invoke_mock_ipc(
            &webview,
            "core_pgp_stage_decrypt",
            serde_json::json!({
                "rendererId": rid1, "lockGen": gen1, "requestId": "stage-a",
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "passphrase": "PassA#2026"
            }),
        )
        .unwrap();
        invoke_mock_ipc(
            &webview,
            "core_pgp_commit_staged",
            serde_json::json!({
                "rendererId": rid1, "lockGen": gen1,
                "handleId": st_pgp_a["value"]["handleId"],
                "expectedSessionRev": rev1, "commitToken": "ct-a"
            }),
        )
        .unwrap();
        let st_pq_a = invoke_mock_ipc(
            &webview,
            "core_pq_stage_unprotect",
            serde_json::json!({
                "rendererId": rid1, "lockGen": gen1, "requestId": "pq-a",
                "pqRef": pigeon_core::pq_session::STORED_PQ_SENTINEL,
                "passphrase": "PassA#2026"
            }),
        )
        .unwrap();
        invoke_mock_ipc(
            &webview,
            "core_pq_commit_staged",
            serde_json::json!({
                "rendererId": rid1, "lockGen": gen1,
                "handleId": st_pq_a["value"]["handleId"],
                "expectedPqSessionRev": pq_rev1, "commitToken": "pq-ct-a"
            }),
        )
        .unwrap();
        assert!(pgp_ref.session_status().unwrap().unlocked);
        assert!(pq_ref.session_status().unwrap().unlocked);

        // Add contact and verified attachment in Profile A
        invoke_mock_ipc(
            &webview,
            "contact_add",
            serde_json::json!({
                "contact": {
                    "id": 0, "name": "ContactOnlyInA", "publicKey": null,
                    "fingerprint": "11".repeat(20), "verified": true, "createdAt": 100
                }
            }),
        )
        .unwrap();
        let att_id_a = "aaaa1111bbbb2222cccc3333dddd4444";
        invoke_mock_ipc(
            &webview,
            "attachment_put_chunk",
            serde_json::json!({
                "fileId": att_id_a, "index": 0,
                "dataB64": pigeon_core::pgp::encode_b64(b"profile-a-attachment-bytes")
            }),
        )
        .unwrap();
        invoke_mock_ipc(
            &webview,
            "attachment_assemble",
            serde_json::json!({ "fileId": att_id_a, "totalChunks": 1 }),
        )
        .unwrap();
        invoke_mock_ipc(
            &webview,
            "attachment_mark_verified",
            serde_json::json!({ "fileId": att_id_a }),
        )
        .unwrap();

        // Open an export stream in Profile A to verify profile_switch aborts it cleanly
        let export_dest = dir.join("aborted_export.bin");
        let stream_id = invoke_mock_ipc(
            &webview,
            "export_stream_open",
            serde_json::json!({ "destPath": export_dest.to_string_lossy() }),
        )
        .unwrap()
        .as_u64()
        .unwrap();

        // 5) Create Profile B and switch -> sessions locked, lockGen advanced, export stream aborted, zero data from A visible!
        let prof_b = invoke_mock_ipc(
            &webview,
            "profile_create",
            serde_json::json!({ "label": "工作身份" }),
        )
        .unwrap();
        let prof_b_id = prof_b["id"].as_str().unwrap().to_string();
        assert!(prof_b_id.starts_with("p_"));

        let sw_b = invoke_mock_ipc(
            &webview,
            "profile_switch",
            serde_json::json!({ "profileId": prof_b_id, "rendererId": rid1 }),
        )
        .unwrap();
        assert_eq!(sw_b["activeProfileId"], prof_b_id);
        let lock_gen_after_b = sw_b["lockGen"].as_u64().unwrap();
        assert!(lock_gen_after_b > gen1);

        // Both PGP & PQ sessions must be locked and old export stream closed!
        assert!(!pgp_ref.session_status().unwrap().unlocked);
        assert!(!pq_ref.session_status().unwrap().unlocked);
        assert!(invoke_mock_ipc(
            &webview,
            "export_stream_write",
            serde_json::json!({ "handleId": stream_id, "dataB64": "AQ==" }),
        )
        .is_err());

        // Old lock_gen rejected on Profile B
        assert!(invoke_mock_ipc(
            &webview,
            "core_pgp_generate_identity",
            serde_json::json!({
                "rendererId": rid1, "lockGen": gen1,
                "name": "Stale", "email": "", "passphrase": "x", "curve": "curve25519"
            }),
        )
        .is_err());

        // Profile B is completely isolated: no identity, no contacts, no Profile A attachment!
        assert!(invoke_mock_ipc(&webview, "identity_get", serde_json::json!({}))
            .unwrap()
            .is_null());
        assert_eq!(
            invoke_mock_ipc(&webview, "contacts_list", serde_json::json!({}))
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            0
        );
        let att_in_b = invoke_mock_ipc(
            &webview,
            "attachment_info",
            serde_json::json!({ "fileId": att_id_a }),
        )
        .unwrap();
        assert_eq!(att_in_b["exists"], false);

        // Add data inside Profile B
        invoke_mock_ipc(
            &webview,
            "contact_add",
            serde_json::json!({
                "contact": {
                    "id": 0, "name": "ContactOnlyInB", "publicKey": null,
                    "fingerprint": "22".repeat(20), "verified": false, "createdAt": 200
                }
            }),
        )
        .unwrap();
        let meta_b = invoke_mock_ipc(
            &webview,
            "profile_update_meta",
            serde_json::json!({
                "profileId": prof_b_id,
                "label": "工作身份·二",
                "fingerprintPrefix": "AABBCCDD11223344"
            }),
        )
        .unwrap();
        assert_eq!(meta_b["label"], "工作身份·二");
        assert_eq!(meta_b["fingerprintPrefix"], "aabbccdd11223344");

        // 6) Switch back to Profile A -> Profile A data & attachment intact, zero Profile B contacts!
        let sw_a = invoke_mock_ipc(
            &webview,
            "profile_switch",
            serde_json::json!({ "profileId": "default", "rendererId": rid1 }),
        )
        .unwrap();
        assert_eq!(sw_a["activeProfileId"], "default");
        assert!(sw_a["lockGen"].as_u64().unwrap() > lock_gen_after_b);

        let contacts_a = invoke_mock_ipc(&webview, "contacts_list", serde_json::json!({})).unwrap();
        assert_eq!(contacts_a.as_array().unwrap().len(), 1);
        assert_eq!(contacts_a[0]["name"], "ContactOnlyInA");
        let att_back_a = invoke_mock_ipc(
            &webview,
            "attachment_info",
            serde_json::json!({ "fileId": att_id_a }),
        )
        .unwrap();
        assert_eq!(att_back_a["exists"], true);
        assert_eq!(att_back_a["verified"], true);

        // 7) Delete inactive Profile B -> removes profiles/<B> dir, preserves Profile A 100%!
        let del_b = invoke_mock_ipc(
            &webview,
            "profile_delete",
            serde_json::json!({ "profileId": prof_b_id, "rendererId": rid1 }),
        )
        .unwrap();
        assert_eq!(del_b["activeProfileId"], "default");
        assert_eq!(del_b["profiles"].as_array().unwrap().len(), 1);
        assert!(!dir.join("profiles").join(&prof_b_id).exists());
        assert_eq!(
            invoke_mock_ipc(&webview, "contacts_list", serde_json::json!({}))
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            invoke_mock_ipc(&webview, "identity_get", serde_json::json!({}))
                .unwrap()["name"],
            "AliceA"
        );

        // 8) Create Profile C, switch to it, then delete active Profile C -> locks & falls back cleanly to default!
        let prof_c_id = invoke_mock_ipc(
            &webview,
            "profile_create",
            serde_json::json!({ "label": "临时身份" }),
        )
        .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        invoke_mock_ipc(
            &webview,
            "profile_switch",
            serde_json::json!({ "profileId": prof_c_id, "rendererId": rid1 }),
        )
        .unwrap();
        let del_c = invoke_mock_ipc(
            &webview,
            "profile_delete",
            serde_json::json!({ "profileId": prof_c_id, "rendererId": rid1 }),
        )
        .unwrap();
        assert_eq!(del_c["activeProfileId"], "default");
        assert_eq!(del_c["profiles"].as_array().unwrap().len(), 1);
        assert!(!dir.join("profiles").join(&prof_c_id).exists());
        assert_eq!(
            invoke_mock_ipc(&webview, "identity_get", serde_json::json!({}))
                .unwrap()["name"],
            "AliceA"
        );

        // 9) P2-02: "default" profile is protected and CANNOT be deleted even when another profile exists!
        let prof_d_id = invoke_mock_ipc(
            &webview,
            "profile_create",
            serde_json::json!({ "label": "副身份" }),
        )
        .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(invoke_mock_ipc(
            &webview,
            "profile_delete",
            serde_json::json!({ "profileId": "default", "rendererId": rid1 }),
        )
        .is_err());

        // 10) P2-01: message_set_status / message_delete / partial_upsert / partial_delete reject stale lock_gen & expected_epoch!
        let msg_row = invoke_mock_ipc(
            &webview,
            "message_add",
            serde_json::json!({
                "message": {
                    "id": 0, "contactId": null, "groupId": null, "direction": "out",
                    "body": "fence-test", "msgId": "M_FENCE_1", "blocks": [],
                    "signatureOk": true, "status": "sending", "senderFpr": null,
                    "channel": "relay", "createdAt": 500
                }
            }),
        )
        .unwrap();
        let msg_row_id = msg_row["id"].as_i64().unwrap();
        assert!(invoke_mock_ipc(
            &webview,
            "message_set_status",
            serde_json::json!({
                "id": msg_row_id, "status": "sent",
                "rendererId": rid1, "lockGen": gen1
            }),
        )
        .is_err());
        assert!(invoke_mock_ipc(
            &webview,
            "message_delete",
            serde_json::json!({
                "id": msg_row_id,
                "expectedEpoch": "stale-wrong-epoch"
            }),
        )
        .is_err());
        assert!(invoke_mock_ipc(
            &webview,
            "partial_upsert",
            serde_json::json!({
                "partial": {
                    "msgId": "P_FENCE_1", "total": 2, "received": "{}",
                    "contextContactId": null, "createdAt": 500
                },
                "rendererId": rid1, "lockGen": gen1
            }),
        )
        .is_err());
        assert!(invoke_mock_ipc(
            &webview,
            "partial_delete",
            serde_json::json!({
                "msgId": "P_FENCE_1",
                "expectedEpoch": "stale-wrong-epoch"
            }),
        )
        .is_err());

        // 11) P1-03: Symlink outside-victim probe — replacing profiles/<D> with symlink MUST NOT touch victim files!
        #[cfg(unix)]
        {
            let victim_dir = std::env::temp_dir().join(format!(
                "pigeon-symlink-victim-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(victim_dir.join("attachments")).unwrap();
            let victim_secret = victim_dir.join("attachments").join("secret.txt");
            let victim_db = victim_dir.join("pigeon.db");
            let victim_seal = victim_dir.join(db::VAULT_SEAL_KEY_FILE);
            std::fs::write(&victim_secret, b"MUST_SURVIVE").unwrap();
            let vc = db::open(&victim_db).unwrap();
            drop(vc);
            std::fs::write(&victim_seal, [9u8; 32]).unwrap();

            let prof_d_dir = dir.join("profiles").join(&prof_d_id);
            std::fs::remove_dir_all(&prof_d_dir).unwrap();
            std::os::unix::fs::symlink(&victim_dir, &prof_d_dir).unwrap();

            // profile_switch into a symlinked profile must fail closed
            assert!(invoke_mock_ipc(
                &webview,
                "profile_switch",
                serde_json::json!({ "profileId": prof_d_id, "rendererId": rid1 }),
            )
            .is_err());

            // profile_delete on a symlinked profile unlinks ONLY the symlink and leaves external victim 100% intact!
            let del_sym = invoke_mock_ipc(
                &webview,
                "profile_delete",
                serde_json::json!({ "profileId": prof_d_id, "rendererId": rid1 }),
            )
            .unwrap();
            assert_eq!(del_sym["profiles"].as_array().unwrap().len(), 1);
            assert!(std::fs::symlink_metadata(&prof_d_dir).is_err());
            assert_eq!(std::fs::read(&victim_secret).unwrap(), b"MUST_SURVIVE");
            assert!(victim_db.exists());
            assert!(victim_seal.exists());

            let _ = std::fs::remove_dir_all(&victim_dir);
        }

        // 12) P1-04: Active profile_delete failure atomicity — if opening surviving next_dir fails
        //     (e.g. default pigeon.db replaced with a symlink/dir), old active profile dir & vault MUST remain intact!
        #[cfg(unix)]
        {
            let prof_e_id = invoke_mock_ipc(
                &webview,
                "profile_create",
                serde_json::json!({ "label": "原子性校验身份" }),
            )
            .unwrap()["id"]
                .as_str()
                .unwrap()
                .to_string();
            invoke_mock_ipc(
                &webview,
                "profile_switch",
                serde_json::json!({ "profileId": prof_e_id, "rendererId": rid1 }),
            )
            .unwrap();
            invoke_mock_ipc(
                &webview,
                "contact_add",
                serde_json::json!({
                    "contact": {
                        "id": 0, "name": "SurvivesFailedDelete", "publicKey": null,
                        "fingerprint": "33".repeat(20), "verified": false, "createdAt": 300
                    }
                }),
            )
            .unwrap();
            let prof_e_dir = dir.join("profiles").join(&prof_e_id);
            let default_db = dir.join("pigeon.db");
            let saved_default_db = dir.join("pigeon.db.bak_test");
            std::fs::rename(&default_db, &saved_default_db).unwrap();
            // Inject symlink at default pigeon.db so ensure_profile_dir("default") rejects opening surviving profile
            std::os::unix::fs::symlink(&saved_default_db, &default_db).unwrap();

            assert!(invoke_mock_ipc(
                &webview,
                "profile_delete",
                serde_json::json!({ "profileId": prof_e_id, "rendererId": rid1 }),
            )
            .is_err());

            // Active profile E and its DB/contact MUST survive completely untouched!
            assert!(prof_e_dir.is_dir());
            let contacts_e =
                invoke_mock_ipc(&webview, "contacts_list", serde_json::json!({})).unwrap();
            assert_eq!(contacts_e.as_array().unwrap().len(), 1);
            assert_eq!(contacts_e[0]["name"], "SurvivesFailedDelete");
            let reg_after_err =
                invoke_mock_ipc(&webview, "profile_list", serde_json::json!({})).unwrap();
            assert_eq!(reg_after_err["activeProfileId"], prof_e_id);

            // Restore default DB and clean up E normally
            std::fs::remove_file(&default_db).unwrap();
            std::fs::rename(&saved_default_db, &default_db).unwrap();
            let del_e = invoke_mock_ipc(
                &webview,
                "profile_delete",
                serde_json::json!({ "profileId": prof_e_id, "rendererId": rid1 }),
            )
            .unwrap();
            assert_eq!(del_e["activeProfileId"], "default");
            assert!(!prof_e_dir.exists());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn first_boot_rejects_symlinked_sqlite_before_open_or_registry_create() {
        let base = std::env::temp_dir().join(format!(
            "pigeon-r2-p1-02-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root_dir = base.join("root");
        std::fs::create_dir_all(&root_dir).unwrap();
        let victim_db = base.join("victim.db");
        std::fs::write(&victim_db, b"").unwrap();
        std::os::unix::fs::symlink(&victim_db, root_dir.join("pigeon.db")).unwrap();

        let err = ActiveVault::open_root(root_dir.clone())
            .err()
            .expect("ActiveVault::open_root must reject symlinked pigeon.db on first boot");
        assert!(err.contains("符号链接"));
        assert_eq!(std::fs::metadata(&victim_db).unwrap().len(), 0);
        assert!(!root_dir.join(profiles::PROFILES_REGISTRY_FILE).exists());

        // Also reject symlinked WAL sidecar on fresh boot
        std::fs::remove_file(root_dir.join("pigeon.db")).unwrap();
        let victim_wal = base.join("victim.db-wal");
        std::fs::write(&victim_wal, b"").unwrap();
        std::os::unix::fs::symlink(&victim_wal, root_dir.join("pigeon.db-wal")).unwrap();
        let err_wal = ActiveVault::open_root(root_dir.clone())
            .err()
            .expect("ActiveVault::open_root must reject symlinked pigeon.db-wal on first boot");
        assert!(err_wal.contains("符号链接"));
        assert_eq!(std::fs::metadata(&victim_wal).unwrap().len(), 0);
        assert!(!root_dir.join(profiles::PROFILES_REGISTRY_FILE).exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn profile_delete_surfaces_cleanup_errors_and_persists_inactive_registry_first() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "pigeon-r2-p2-03-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = ActiveVault::open_root(dir.clone()).unwrap();
        let app = tauri::test::mock_builder()
            .manage(vault)
            .manage(HardeningState(mem_hardening::MemoryHardeningStatus::default()))
            .manage(ExportStreams::new())
            .manage(PgpSessions::new())
            .manage(PqSessions::new())
            .manage(SessionCoordLock::new())
            .invoke_handler(pigeon_invoke_handler!())
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();
        let rid = invoke_mock_ipc(&webview, "core_pgp_init_session", serde_json::json!({}))
            .unwrap()["rendererId"]
            .as_str()
            .unwrap()
            .to_string();

        // 1) Inactive profile_delete: locked subdir causes cleanup Err, yet profiles.json is ALREADY updated!
        let inactive_id = invoke_mock_ipc(
            &webview,
            "profile_create",
            serde_json::json!({ "label": "待删非激活" }),
        )
        .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let inactive_locked_dir = dir
            .join("profiles")
            .join(&inactive_id)
            .join("attachments")
            .join("locked");
        std::fs::create_dir_all(&inactive_locked_dir).unwrap();
        std::fs::write(inactive_locked_dir.join("residual.bin"), b"KEEP").unwrap();
        std::fs::set_permissions(&inactive_locked_dir, std::fs::Permissions::from_mode(0o500))
            .unwrap();

        let inactive_res = invoke_mock_ipc(
            &webview,
            "profile_delete",
            serde_json::json!({ "profileId": inactive_id, "rendererId": rid }),
        );
        // Restore permissions before assertions so temp dir cleanup always succeeds
        let is_err = inactive_res.is_err();
        let _ = std::fs::set_permissions(
            &inactive_locked_dir,
            std::fs::Permissions::from_mode(0o700),
        );
        let reg_after_inactive =
            invoke_mock_ipc(&webview, "profile_list", serde_json::json!({})).unwrap();
        assert_eq!(
            reg_after_inactive["profiles"].as_array().unwrap().len(),
            1,
            "registry must already drop inactive profile before target_dir cleanup"
        );
        // On non-root Unix, removing residual.bin inside 0500 dir fails and MUST be surfaced as Err
        if unsafe { libc::geteuid() } != 0 {
            assert!(is_err, "inactive profile_delete must surface residual cleanup failure");
            assert!(inactive_res
                .unwrap_err()
                .contains("清理本地目录残留失败"));
        }

        // 2) Active profile_delete: locked subdir in old_dir surfaces Err while ActiveVault & profiles.json align on default
        let active_id = invoke_mock_ipc(
            &webview,
            "profile_create",
            serde_json::json!({ "label": "待删激活" }),
        )
        .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        invoke_mock_ipc(
            &webview,
            "profile_switch",
            serde_json::json!({ "profileId": active_id, "rendererId": rid }),
        )
        .unwrap();
        let active_locked_dir = dir
            .join("profiles")
            .join(&active_id)
            .join("attachments")
            .join("locked");
        std::fs::create_dir_all(&active_locked_dir).unwrap();
        std::fs::write(active_locked_dir.join("residual.bin"), b"KEEP").unwrap();
        std::fs::set_permissions(&active_locked_dir, std::fs::Permissions::from_mode(0o500))
            .unwrap();

        let active_res = invoke_mock_ipc(
            &webview,
            "profile_delete",
            serde_json::json!({ "profileId": active_id, "rendererId": rid }),
        );
        let active_is_err = active_res.is_err();
        let _ = std::fs::set_permissions(
            &active_locked_dir,
            std::fs::Permissions::from_mode(0o700),
        );
        let reg_after_active =
            invoke_mock_ipc(&webview, "profile_list", serde_json::json!({})).unwrap();
        assert_eq!(reg_after_active["activeProfileId"], "default");
        assert_eq!(reg_after_active["profiles"].as_array().unwrap().len(), 1);
        if unsafe { libc::geteuid() } != 0 {
            assert!(active_is_err, "active profile_delete must surface residual cleanup failure");
            assert!(active_res
                .unwrap_err()
                .contains("清理旧身份目录残留失败"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase2_keystore_custody_migration_isolation_and_erasure() {
        use vault_keystore::test_support::MockKeystoreBackend;

        let dir = std::env::temp_dir().join(format!(
            "pigeon-phase2-keystore-e2e-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let mock = MockKeystoreBackend::new(KeystoreBackendKind::MacosKeychain);
        let mgr = VaultKeystoreManager::new(Arc::new(mock.clone()));
        let vault = ActiveVault::open_root_with_keystore(dir.clone(), mgr).unwrap();

        let app = tauri::test::mock_builder()
            .manage(vault)
            .manage(HardeningState::default())
            .manage(ExportStreams::new())
            .manage(PgpSessions::new())
            .manage(PqSessions::new())
            .manage(SessionCoordLock::new())
            .invoke_handler(pigeon_invoke_handler!())
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();

        // 1) Fresh profile reports hardware/OS keystore backend and creates NO plaintext .vault_seal.key on disk
        let posture0 = invoke_mock_ipc(&webview, "security_posture", serde_json::json!({})).unwrap();
        assert_eq!(posture0["keystoreBackend"], "macos_keychain");

        let init = invoke_mock_ipc(&webview, "core_pgp_init_session", serde_json::json!({})).unwrap();
        let rid = init["rendererId"].as_str().unwrap().to_string();
        let gen1 = init["floor"].as_u64().unwrap();
        let pgp_def = invoke_mock_ipc(
            &webview,
            "core_pgp_generate_identity",
            serde_json::json!({
                "rendererId": rid, "lockGen": gen1,
                "name": "KeystoreAlice", "email": "ks@example.org",
                "passphrase": "KsPass#2026", "curve": "curve25519"
            }),
        )
        .unwrap();
        let pq_def = invoke_mock_ipc(
            &webview,
            "core_pq_create_keyring",
            serde_json::json!({
                "rendererId": rid, "lockGen": gen1, "passphrase": "KsPass#2026"
            }),
        )
        .unwrap();
        let created_def = invoke_mock_ipc(
            &webview,
            "identity_create_if_empty",
            serde_json::json!({
                "identity": {
                    "name": "KeystoreAlice", "email": "ks@example.org",
                    "publicKey": pgp_def["publicKey"], "privateKey": pgp_def["privateKey"],
                    "fingerprint": pgp_def["fingerprint"], "curve": "curve25519",
                    "hasPassphrase": true, "pqKeys": pq_def["pendingPqHandle"],
                    "revokedAt": null, "createdAt": 1700001000
                }
            }),
        )
        .unwrap();
        let def_epoch = created_def["workspaceEpoch"].as_str().unwrap().to_string();
        assert!(
            !vault_seal_key_path(&dir).exists(),
            "fresh profile backed by OS keystore must NEVER write plaintext .vault_seal.key"
        );
        let def_slot_key = mock
            .snapshot_slots()
            .get("default")
            .copied()
            .expect("default profile must hold its key in keystore");

        // 2) Crash-recovery: matching leftover .vault_seal.key is cleaned up automatically;
        //    mismatched .vault_seal.key fails closed with conflict error.
        std::fs::write(vault_seal_key_path(&dir), def_slot_key).unwrap();
        let stage_ok = invoke_mock_ipc(
            &webview,
            "core_pgp_stage_decrypt",
            serde_json::json!({
                "rendererId": rid, "lockGen": gen1, "requestId": "ks-crash-ok",
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "passphrase": "KsPass#2026"
            }),
        )
        .unwrap();
        assert_eq!(stage_ok["status"], "ok");
        assert!(!vault_seal_key_path(&dir).exists());

        std::fs::write(vault_seal_key_path(&dir), [0xEEu8; 32]).unwrap();
        let conflict_err = invoke_mock_ipc(
            &webview,
            "core_pgp_stage_decrypt",
            serde_json::json!({
                "rendererId": rid, "lockGen": gen1, "requestId": "ks-conflict",
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "passphrase": "KsPass#2026"
            }),
        )
        .unwrap_err();
        assert!(conflict_err.contains("冲突"), "unexpected error: {conflict_err}");
        std::fs::remove_file(vault_seal_key_path(&dir)).unwrap();

        // 3) Create Profile B while keystore is unavailable -> security_posture flips to file_fallback_0600,
        //    and Profile B gets its own .vault_seal.key strictly inside profiles/<B>/!
        let prof_b = invoke_mock_ipc(
            &webview,
            "profile_create",
            serde_json::json!({ "label": "WorkFallback" }),
        )
        .unwrap();
        let prof_b_id = prof_b["id"].as_str().unwrap().to_string();
        let prof_b_dir = dir.join("profiles").join(&prof_b_id);

        mock.set_unavailable(true);
        let sw_b = invoke_mock_ipc(
            &webview,
            "profile_switch",
            serde_json::json!({ "profileId": prof_b_id, "rendererId": rid }),
        )
        .unwrap();
        let gen2 = sw_b["lockGen"].as_u64().unwrap();
        let posture_b = invoke_mock_ipc(&webview, "security_posture", serde_json::json!({})).unwrap();
        assert_eq!(posture_b["keystoreBackend"], "file_fallback_0600");

        let pgp_b = invoke_mock_ipc(
            &webview,
            "core_pgp_generate_identity",
            serde_json::json!({
                "rendererId": rid, "lockGen": gen2,
                "name": "WorkBob", "email": "bob@example.org",
                "passphrase": "BobPass#2026", "curve": "curve25519"
            }),
        )
        .unwrap();
        let pq_b = invoke_mock_ipc(
            &webview,
            "core_pq_create_keyring",
            serde_json::json!({
                "rendererId": rid, "lockGen": gen2, "passphrase": "BobPass#2026"
            }),
        )
        .unwrap();
        invoke_mock_ipc(
            &webview,
            "identity_create_if_empty",
            serde_json::json!({
                "identity": {
                    "name": "WorkBob", "email": "bob@example.org",
                    "publicKey": pgp_b["publicKey"], "privateKey": pgp_b["privateKey"],
                    "fingerprint": pgp_b["fingerprint"], "curve": "curve25519",
                    "hasPassphrase": true, "pqKeys": pq_b["pendingPqHandle"],
                    "revokedAt": null, "createdAt": 1700002000
                }
            }),
        )
        .unwrap();
        assert!(vault_seal_key_path(&prof_b_dir).exists());
        assert!(!vault_seal_key_path(&dir).exists());

        // 4) Failed read-back during Profile B migration preserves .vault_seal.key and reports file_fallback_0600
        mock.set_unavailable(false);
        mock.set_tamper_next_read_xor(0xAA);
        let stage_b_tamper = invoke_mock_ipc(
            &webview,
            "core_pgp_stage_decrypt",
            serde_json::json!({
                "rendererId": rid, "lockGen": gen2, "requestId": "ks-b-tamper",
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "passphrase": "BobPass#2026"
            }),
        )
        .unwrap();
        assert_eq!(stage_b_tamper["status"], "ok");
        assert!(vault_seal_key_path(&prof_b_dir).exists());
        assert_eq!(
            invoke_mock_ipc(&webview, "security_posture", serde_json::json!({})).unwrap()["keystoreBackend"],
            "file_fallback_0600"
        );

        // 5) Normal read-back migrates Profile B cleanly into its own isolated keystore slot and shreds disk file!
        let stage_b_pq = invoke_mock_ipc(
            &webview,
            "core_pq_stage_unprotect",
            serde_json::json!({
                "rendererId": rid, "lockGen": gen2, "requestId": "ks-b-migrate-pq",
                "pqRef": pigeon_core::pq_session::STORED_PQ_SENTINEL,
                "passphrase": "BobPass#2026"
            }),
        )
        .unwrap();
        assert_eq!(stage_b_pq["status"], "ok");
        assert!(!vault_seal_key_path(&prof_b_dir).exists());
        assert_eq!(
            invoke_mock_ipc(&webview, "security_posture", serde_json::json!({})).unwrap()["keystoreBackend"],
            "macos_keychain"
        );
        let bob_slot_key = mock.snapshot_slots().get(&prof_b_id).copied().unwrap();
        assert_ne!(bob_slot_key, def_slot_key, "profiles must use independent seal keys");

        // 6) Deleting Profile B erases ONLY Profile B's keystore slot; "default" remains fully decryptable
        let del_b = invoke_mock_ipc(
            &webview,
            "profile_delete",
            serde_json::json!({ "profileId": prof_b_id, "rendererId": rid }),
        )
        .unwrap();
        let gen3 = del_b["lockGen"].as_u64().unwrap();
        assert!(!mock.snapshot_slots().contains_key(&prof_b_id));
        assert_eq!(mock.snapshot_slots().get("default").copied(), Some(def_slot_key));
        assert_eq!(
            invoke_mock_ipc(&webview, "security_posture", serde_json::json!({})).unwrap()["keystoreBackend"],
            "macos_keychain"
        );
        let def_after_del = invoke_mock_ipc(
            &webview,
            "core_pgp_stage_decrypt",
            serde_json::json!({
                "rendererId": rid, "lockGen": gen3, "requestId": "ks-def-after-del",
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "passphrase": "KsPass#2026"
            }),
        )
        .unwrap();
        assert_eq!(def_after_del["status"], "ok");

        // 7) secure_shred_all with stale expectedEpoch MUST NOT erase keystore slot;
        //    matching expectedEpoch erases the active profile's keystore slot cleanly.
        assert!(invoke_mock_ipc(
            &webview,
            "secure_shred_all",
            serde_json::json!({ "expectedEpoch": "stale-epoch-123" }),
        )
        .is_err());
        assert_eq!(mock.snapshot_slots().get("default").copied(), Some(def_slot_key));

        invoke_mock_ipc(
            &webview,
            "secure_shred_all",
            serde_json::json!({ "expectedEpoch": def_epoch }),
        )
        .unwrap();
        assert!(!mock.snapshot_slots().contains_key("default"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_1_temp_unavailable_keystore_blocks_split_brain_mint_on_existing_sealed_vault() {
        use vault_keystore::test_support::MockKeystoreBackend;

        let dir = std::env::temp_dir().join(format!(
            "pigeon-p1-1-split-brain-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mock = MockKeystoreBackend::new(KeystoreBackendKind::MacosKeychain);
        let vault = ActiveVault::open_root_with_keystore(
            dir.clone(),
            VaultKeystoreManager::new(Arc::new(mock.clone())),
        )
        .unwrap();
        let app = tauri::test::mock_builder()
            .manage(vault)
            .manage(HardeningState::default())
            .manage(ExportStreams::new())
            .manage(PgpSessions::new())
            .manage(PqSessions::new())
            .manage(SessionCoordLock::new())
            .invoke_handler(pigeon_invoke_handler!())
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();

        let init = invoke_mock_ipc(&webview, "core_pgp_init_session", serde_json::json!({})).unwrap();
        let rid = init["rendererId"].as_str().unwrap().to_string();
        let gen1 = init["floor"].as_u64().unwrap();
        let pgp_v1 = invoke_mock_ipc(
            &webview,
            "core_pgp_generate_identity",
            serde_json::json!({
                "rendererId": rid, "lockGen": gen1,
                "name": "SplitBrainUser", "email": "sb@example.org",
                "passphrase": "SbPass#2026", "curve": "curve25519"
            }),
        )
        .unwrap();
        let created = invoke_mock_ipc(
            &webview,
            "identity_create_if_empty",
            serde_json::json!({
                "identity": {
                    "name": "SplitBrainUser", "email": "sb@example.org",
                    "publicKey": pgp_v1["publicKey"], "privateKey": pgp_v1["privateKey"],
                    "fingerprint": pgp_v1["fingerprint"], "curve": "curve25519",
                    "hasPassphrase": true, "pqKeys": null,
                    "revokedAt": null, "createdAt": 1700003000
                }
            }),
        )
        .unwrap();
        let epoch = created["workspaceEpoch"].as_str().unwrap().to_string();
        let k1 = mock.snapshot_slots().get("default").copied().unwrap();

        // Temporarily lock/disconnect OS keystore and attempt identity_update_guarded adding pqKeys
        mock.set_unavailable(true);
        let pq_new = invoke_mock_ipc(
            &webview,
            "core_pq_create_keyring",
            serde_json::json!({
                "rendererId": rid, "lockGen": gen1, "passphrase": "SbPass#2026"
            }),
        )
        .unwrap();
        let err = invoke_mock_ipc(
            &webview,
            "identity_update_guarded",
            serde_json::json!({
                "expectedEpoch": epoch,
                "identity": {
                    "name": "SplitBrainUser", "email": "sb@example.org",
                    "publicKey": pgp_v1["publicKey"],
                    "privateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                    "fingerprint": pgp_v1["fingerprint"], "curve": "curve25519",
                    "hasPassphrase": true, "pqKeys": pq_new["pendingPqHandle"],
                    "revokedAt": null, "createdAt": 1700003000
                }
            }),
        )
        .unwrap_err();
        assert!(err.contains("暂时不可用"), "unexpected error: {err}");
        assert!(
            !vault_seal_key_path(&dir).exists(),
            "must NEVER mint conflicting K2 fallback file on an existing sealed vault"
        );

        // Once keystore returns, original K1 decrypts cleanly with zero conflict!
        mock.set_unavailable(false);
        assert_eq!(mock.snapshot_slots().get("default").copied(), Some(k1));
        let st = invoke_mock_ipc(
            &webview,
            "core_pgp_stage_decrypt",
            serde_json::json!({
                "rendererId": rid, "lockGen": gen1, "requestId": "sb-recover",
                "armoredPrivateKey": pigeon_core::pgp::STORED_KEY_SENTINEL,
                "passphrase": "SbPass#2026"
            }),
        )
        .unwrap();
        assert_eq!(st["status"], "ok");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p2_3_post_commit_shred_partial_error_still_erases_os_keystore_slot() {
        use vault_keystore::test_support::MockKeystoreBackend;

        let dir = std::env::temp_dir().join(format!(
            "pigeon-p2-3-shred-ks-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mock = MockKeystoreBackend::new(KeystoreBackendKind::MacosKeychain);
        let vault = ActiveVault::open_root_with_keystore(
            dir.clone(),
            VaultKeystoreManager::new(Arc::new(mock.clone())),
        )
        .unwrap();
        let app = tauri::test::mock_builder()
            .manage(vault)
            .manage(HardeningState::default())
            .manage(ExportStreams::new())
            .manage(PgpSessions::new())
            .manage(PqSessions::new())
            .manage(SessionCoordLock::new())
            .invoke_handler(pigeon_invoke_handler!())
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();

        let init = invoke_mock_ipc(&webview, "core_pgp_init_session", serde_json::json!({})).unwrap();
        let rid = init["rendererId"].as_str().unwrap().to_string();
        let gen1 = init["floor"].as_u64().unwrap();
        let pgp_gen = invoke_mock_ipc(
            &webview,
            "core_pgp_generate_identity",
            serde_json::json!({
                "rendererId": rid, "lockGen": gen1,
                "name": "PartialShred", "email": "ps@example.org",
                "passphrase": "PsPass#2026", "curve": "curve25519"
            }),
        )
        .unwrap();
        let created = invoke_mock_ipc(
            &webview,
            "identity_create_if_empty",
            serde_json::json!({
                "identity": {
                    "name": "PartialShred", "email": "ps@example.org",
                    "publicKey": pgp_gen["publicKey"], "privateKey": pgp_gen["privateKey"],
                    "fingerprint": pgp_gen["fingerprint"], "curve": "curve25519",
                    "hasPassphrase": true, "pqKeys": null,
                    "revokedAt": null, "createdAt": 1700004000
                }
            }),
        )
        .unwrap();
        let epoch = created["workspaceEpoch"].as_str().unwrap().to_string();
        let slot_key = mock.snapshot_slots().get("default").copied().unwrap();

        // Pre-commit SQL rollback MUST keep OS keystore slot intact!
        with_conn(&app.state::<ActiveVault>(), |c| {
            c.execute_batch("CREATE TRIGGER fail_id_reset BEFORE UPDATE ON identity BEGIN SELECT RAISE(ABORT, 'pre_commit_fault'); END;")
                .map_err(|e| e.to_string())
        })
        .unwrap();
        let rollback_err = invoke_mock_ipc(
            &webview,
            "secure_shred_all",
            serde_json::json!({ "expectedEpoch": epoch }),
        )
        .unwrap_err();
        assert!(rollback_err.contains("pre_commit_fault"));
        assert_eq!(mock.snapshot_slots().get("default").copied(), Some(slot_key));

        // Remove SQL trigger; make attachments/locked read-only so Stage 2 fails AFTER SQL COMMIT ->
        // OS keystore slot MUST still be erased and error merged!
        with_conn(&app.state::<ActiveVault>(), |c| {
            c.execute_batch("DROP TRIGGER fail_id_reset;")
                .map_err(|e| e.to_string())
        })
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let locked_dir = dir.join("attachments").join("locked");
            std::fs::create_dir_all(&locked_dir).unwrap();
            std::fs::write(locked_dir.join("sticky.bin"), b"STICKY").unwrap();
            std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o500)).unwrap();

            let partial_res = invoke_mock_ipc(
                &webview,
                "secure_shred_all",
                serde_json::json!({ "expectedEpoch": epoch }),
            );
            let _ = std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o700));
            if unsafe { libc::geteuid() } != 0 {
                let err = partial_res.unwrap_err();
                assert!(err.contains("PARTIAL_CLEANUP_AFTER_PGP_LOCK"));
            }
            assert!(
                !mock.snapshot_slots().contains_key("default"),
                "post-commit Stage 2 partial failure must STILL erase OS keystore slot"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_p1_1_locked_at_startup_wipe_and_active_delete_detect_os_keystore_and_fail_loudly() {
        use vault_keystore::test_support::MockKeystoreBackend;

        let dir = std::env::temp_dir().join(format!(
            "pigeon-r2-p1-1-locked-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mock = MockKeystoreBackend::new(KeystoreBackendKind::MacosKeychain);
        let prof_b_id: String;
        let k_default: [u8; 32];
        let k_b: [u8; 32];

        // Phase A: Create OS-keystore-backed identities in both "default" and Profile B.
        {
            let vault = ActiveVault::open_root_with_keystore(
                dir.clone(),
                VaultKeystoreManager::new(Arc::new(mock.clone())),
            )
            .unwrap();
            let app = tauri::test::mock_builder()
                .manage(vault)
                .manage(HardeningState::default())
                .manage(ExportStreams::new())
                .manage(PgpSessions::new())
                .manage(PqSessions::new())
                .manage(SessionCoordLock::new())
                .invoke_handler(pigeon_invoke_handler!())
                .build(tauri::test::mock_context(tauri::test::noop_assets()))
                .unwrap();
            let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
                .build()
                .unwrap();
            let init =
                invoke_mock_ipc(&webview, "core_pgp_init_session", serde_json::json!({})).unwrap();
            let rid = init["rendererId"].as_str().unwrap().to_string();
            let gen1 = init["floor"].as_u64().unwrap();
            let pgp_def = invoke_mock_ipc(
                &webview,
                "core_pgp_generate_identity",
                serde_json::json!({
                    "rendererId": rid, "lockGen": gen1,
                    "name": "DefOs", "email": "def@example.org",
                    "passphrase": "DefPass#2026", "curve": "curve25519"
                }),
            )
            .unwrap();
            invoke_mock_ipc(
                &webview,
                "identity_create_if_empty",
                serde_json::json!({
                    "identity": {
                        "name": "DefOs", "email": "def@example.org",
                        "publicKey": pgp_def["publicKey"], "privateKey": pgp_def["privateKey"],
                        "fingerprint": pgp_def["fingerprint"], "curve": "curve25519",
                        "hasPassphrase": true, "pqKeys": null,
                        "revokedAt": null, "createdAt": 1700005000
                    }
                }),
            )
            .unwrap();

            let pb = invoke_mock_ipc(
                &webview,
                "profile_create",
                serde_json::json!({ "label": "WorkOs" }),
            )
            .unwrap();
            prof_b_id = pb["id"].as_str().unwrap().to_string();
            let sw = invoke_mock_ipc(
                &webview,
                "profile_switch",
                serde_json::json!({ "profileId": prof_b_id, "rendererId": rid }),
            )
            .unwrap();
            let gen2 = sw["lockGen"].as_u64().unwrap();
            let pgp_b = invoke_mock_ipc(
                &webview,
                "core_pgp_generate_identity",
                serde_json::json!({
                    "rendererId": rid, "lockGen": gen2,
                    "name": "WorkOs", "email": "work@example.org",
                    "passphrase": "WorkPass#2026", "curve": "curve25519"
                }),
            )
            .unwrap();
            invoke_mock_ipc(
                &webview,
                "identity_create_if_empty",
                serde_json::json!({
                    "identity": {
                        "name": "WorkOs", "email": "work@example.org",
                        "publicKey": pgp_b["publicKey"], "privateKey": pgp_b["privateKey"],
                        "fingerprint": pgp_b["fingerprint"], "curve": "curve25519",
                        "hasPassphrase": true, "pqKeys": null,
                        "revokedAt": null, "createdAt": 1700005100
                    }
                }),
            )
            .unwrap();

            let snap = mock.snapshot_slots();
            k_default = snap["default"];
            k_b = snap[&prof_b_id];
        }

        // Phase B: Reopen while OS keystore is LOCKED/UNAVAILABLE (cached backend = FileFallback0600).
        mock.set_unavailable(true);
        mock.set_delete_locked(true);
        {
            let vault = ActiveVault::open_root_with_keystore(
                dir.clone(),
                VaultKeystoreManager::new(Arc::new(mock.clone())),
            )
            .unwrap();
            let app = tauri::test::mock_builder()
                .manage(vault)
                .manage(HardeningState::default())
                .manage(ExportStreams::new())
                .manage(PgpSessions::new())
                .manage(PqSessions::new())
                .manage(SessionCoordLock::new())
                .invoke_handler(pigeon_invoke_handler!())
                .build(tauri::test::mock_context(tauri::test::noop_assets()))
                .unwrap();
            let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
                .build()
                .unwrap();
            assert_eq!(
                invoke_mock_ipc(&webview, "security_posture", serde_json::json!({})).unwrap()
                    ["keystoreBackend"],
                "file_fallback_0600"
            );

            // Active profile_delete on Profile B MUST pass was_os_keystore_backed=true and fail loudly!
            let del_err = invoke_mock_ipc(
                &webview,
                "profile_delete",
                serde_json::json!({ "profileId": prof_b_id, "rendererId": "r-locked" }),
            )
            .unwrap_err();
            assert!(del_err.contains("locked"), "unexpected error: {del_err}");
            assert_eq!(mock.snapshot_slots().get(&prof_b_id).copied(), Some(k_b));

            // secure_shred_all on "default" (also cached as FileFallback0600!) MUST pass true and fail loudly!
            let shred_err = invoke_mock_ipc(
                &webview,
                "secure_shred_all",
                serde_json::json!({}),
            )
            .unwrap_err();
            assert!(shred_err.contains("locked"), "unexpected error: {shred_err}");
            assert_eq!(mock.snapshot_slots().get("default").copied(), Some(k_default));
            assert_eq!(
                mock.delete_calls_with_flags(),
                vec![(prof_b_id.clone(), true), ("default".to_string(), true)]
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_p2_2_has_sealed_identity_records_matches_exact_prefix_not_wildcard() {
        let conn = db::open(Path::new(":memory:")).unwrap();
        let fake_wildcard = db::Identity {
            name: "Wildcard".into(),
            email: "".into(),
            public_key: "pub".into(),
            private_key: "XXPIGEONXNATIVEISEALEDXV1XX:not-sealed".into(),
            fingerprint: "11".repeat(20),
            curve: "curve25519".into(),
            has_passphrase: false,
            pq_keys: None,
            revoked_at: None,
            created_at: 1,
        };
        db::identity_create_if_empty(&conn, &fake_wildcard).unwrap();
        assert!(!db::has_sealed_identity_records(&conn, NATIVE_SEALED_KEY_PREFIX).unwrap());

        let exact = db::Identity {
            private_key: format!("{NATIVE_SEALED_KEY_PREFIX}YWJj"),
            ..fake_wildcard
        };
        db::identity_save(&conn, &exact, None).unwrap();
        assert!(db::has_sealed_identity_records(&conn, NATIVE_SEALED_KEY_PREFIX).unwrap());
    }
}
