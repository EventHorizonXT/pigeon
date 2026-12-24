//! Cross-platform hardware/OS keystore custody for per-profile 32-byte vault seal keys.
//!
//! Replaces plaintext `.vault_seal.key` on disk with isolated per-profile slots backed by:
//! - iOS / macOS: Keychain Services (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`)
//! - Android: Android Keystore AES-256-GCM key wrapper (StrongBox preferred, TEE fallback)
//!   initialized safely from Tauri's `JniHandle` (never `ndk-context`), with GCM AAD binding
//! - Windows: Per-current-user DPAPI (`CryptProtectData`, `CRYPTPROTECT_UI_FORBIDDEN`)
//! - Linux: Secret Service (pure-Rust `keyring` via `zbus` + `async-io` + RustCrypto)
//! - Fallback: Owner-only `0600` `.vault_seal.key` (reported honestly as `file_fallback_0600`)
//!
//! Lock hierarchy invariant:
//! `SessionCoordLock -> ActiveVault -> PgpSessionStore -> PqSessionStore -> {ExportStreams, VAULT_SEAL_LOCK}`.
//! Functions in this module NEVER acquire any outer lock while holding `VAULT_SEAL_LOCK`.

use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{db, mem_hardening, profiles};

pub const DEFAULT_KEYRING_SERVICE: &str = "app.pigeon.desktop.vault_seal";
pub const SEAL_KEY_LEN: usize = 32;
pub type SealKeyWithKind = (Zeroizing<[u8; SEAL_KEY_LEN]>, KeystoreBackendKind);
pub const VAULT_SEAL_KEY_FILE: &str = db::VAULT_SEAL_KEY_FILE;
pub const VAULT_SEAL_SHREDDING_FILE: &str = db::VAULT_SEAL_SHREDDING_FILE;
pub const VAULT_SEAL_DPAPI_FILE: &str = db::VAULT_SEAL_DPAPI_FILE;
pub const VAULT_SEAL_ANDROID_FILE: &str = db::VAULT_SEAL_ANDROID_FILE;
pub const KEYSTORE_TEMP_UNAVAILABLE_MSG: &str =
    "系统密钥库暂时不可用，请先解锁系统密钥库后重试";

#[cfg(any(target_os = "android", test))]
const ANDROID_TAG_STRONGBOX: u8 = 1;
#[cfg(any(target_os = "android", test))]
const ANDROID_TAG_TEE: u8 = 2;
#[cfg(any(target_os = "android", test))]
const ANDROID_IV_LEN: usize = 12;
#[cfg(any(target_os = "android", test))]
const ANDROID_CT_TAG_LEN: usize = SEAL_KEY_LEN + 16;
#[cfg(any(target_os = "android", test))]
const ANDROID_BLOB_LEN: usize = 1 + ANDROID_IV_LEN + ANDROID_CT_TAG_LEN;
#[cfg(target_os = "windows")]
const MAX_DPAPI_BLOB_BYTES: u64 = 16 * 1024;

static VAULT_SEAL_LOCK: Mutex<()> = Mutex::new(());

/// Capture Android `JavaVM`, application `Context`, and `PigeonKeystoreBridge` class once from
/// Tauri 2's WebView JNI handle (replacing uninitialized `ndk-context`). Safe no-op on non-Android.
#[cfg(target_os = "android")]
pub fn init_android_bridge<R: tauri::Runtime>(app: &tauri::App<R>) {
    android::init_from_app(app);
}

/// Identifies the active seal-key custody backend exposed via `security_posture`.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeystoreBackendKind {
    IosKeychain,
    MacosKeychain,
    AndroidKeystoreStrongBox,
    AndroidKeystoreTee,
    WindowsDpapi,
    LinuxSecretService,
    FileFallback0600,
}

impl KeystoreBackendKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IosKeychain => "ios_keychain",
            Self::MacosKeychain => "macos_keychain",
            Self::AndroidKeystoreStrongBox => "android_keystore_strongbox",
            Self::AndroidKeystoreTee => "android_keystore_tee",
            Self::WindowsDpapi => "windows_dpapi",
            Self::LinuxSecretService => "linux_secret_service",
            Self::FileFallback0600 => "file_fallback_0600",
        }
    }

    pub const fn is_hardware_or_os_keystore(self) -> bool {
        !matches!(self, Self::FileFallback0600)
    }
}

/// Errors returned by a concrete `SealKeyBackend` implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeystoreError {
    /// The OS keystore is reachable and operational, and this profile has no stored slot yet.
    NotFound,
    /// The OS keystore is unavailable, locked, missing entitlement, or daemon is absent.
    Unavailable(String),
    /// Hard integrity, symlink, or corruption error that must fail closed.
    Fatal(String),
}

/// Result of inspecting existing custody state for a profile without generating new entropy.
#[derive(Debug)]
pub enum ExistingKeyProbe {
    Found(Zeroizing<[u8; SEAL_KEY_LEN]>, KeystoreBackendKind),
    AbsentKeystoreReady(KeystoreBackendKind),
    AbsentKeystoreUnavailable,
}

/// Injectable platform keystore abstraction keeping production OS FFI/JNI isolated from tests.
pub trait SealKeyBackend: Send + Sync {
    fn get(
        &self,
        app_dir: &Path,
        profile_id: &str,
    ) -> Result<(Zeroizing<[u8; SEAL_KEY_LEN]>, KeystoreBackendKind), KeystoreError>;

    fn put(
        &self,
        app_dir: &Path,
        profile_id: &str,
        key: &[u8; SEAL_KEY_LEN],
    ) -> Result<KeystoreBackendKind, KeystoreError>;

    fn delete(
        &self,
        app_dir: &Path,
        profile_id: &str,
        was_os_keystore_backed: bool,
    ) -> Result<(), String>;

    fn default_backend_kind(&self) -> KeystoreBackendKind;

    fn is_file_fallback_only(&self) -> bool {
        false
    }
}

/// Coordinates per-profile keystore reads, zero-loss legacy migrations, creations, and erasures.
#[derive(Clone)]
pub struct VaultKeystoreManager {
    backend: Arc<dyn SealKeyBackend>,
}

impl VaultKeystoreManager {
    pub fn new(backend: Arc<dyn SealKeyBackend>) -> Self {
        Self { backend }
    }

    pub fn os_default() -> Self {
        Self::new(Arc::new(OsKeystoreBackend::default()))
    }

    #[cfg(test)]
    pub fn file_fallback_only() -> Self {
        Self::new(Arc::new(FileFallbackOnlyBackend))
    }

    pub fn is_file_fallback_only(&self) -> bool {
        self.backend.is_file_fallback_only()
    }

    /// Read-only lookup (with atomic zero-loss migration when a legacy `.vault_seal.key` exists
    /// and the OS keystore is reachable). Never generates a new random key.
    pub fn load_existing_seal_key(
        &self,
        app_dir: &Path,
        profile_id: &str,
    ) -> Result<Option<SealKeyWithKind>, String> {
        let _guard = VAULT_SEAL_LOCK
            .lock()
            .map_err(|_| "本地封装密钥互斥锁异常".to_string())?;
        match self.load_existing_inner(app_dir, profile_id)? {
            ExistingKeyProbe::Found(key, kind) => Ok(Some((key, kind))),
            ExistingKeyProbe::AbsentKeystoreReady(_)
            | ExistingKeyProbe::AbsentKeystoreUnavailable => Ok(None),
        }
    }

    /// Load existing key (migrating legacy `.vault_seal.key` when possible), or generate a fresh
    /// 32-byte key stored strictly in the OS keystore after constant-time read-back verification.
    ///
    /// If the profile already holds sealed DB records or a wrapped keystore blob (`.vault_seal.ks`
    /// / `.vault_seal.dpapi`) and the OS keystore is temporarily unavailable, **fails closed**
    /// instead of minting a conflicting fallback key `K2` (P1-1).
    ///
    /// If `backend.put` returns `KeystoreError::Fatal`, propagates the error fail-closed (P2-2).
    pub fn load_or_create_seal_key_guarded(
        &self,
        app_dir: &Path,
        profile_id: &str,
        has_existing_sealed_records: bool,
    ) -> Result<SealKeyWithKind, String> {
        let _guard = VAULT_SEAL_LOCK
            .lock()
            .map_err(|_| "本地封装密钥互斥锁异常".to_string())?;
        match self.load_existing_inner(app_dir, profile_id)? {
            ExistingKeyProbe::Found(key, kind) => Ok((key, kind)),
            ExistingKeyProbe::AbsentKeystoreReady(_) => {
                let key = pigeon_core::pq::random_array::<SEAL_KEY_LEN>()
                    .map_err(|e| e.to_string())?;
                match self.backend.put(app_dir, profile_id, &key) {
                    Ok(_) => match self.backend.get(app_dir, profile_id) {
                        Ok((read_back, read_kind)) if ct_eq_32(&key, &read_back) => {
                            Ok((key, read_kind))
                        }
                        Ok(_) | Err(KeystoreError::NotFound) | Err(KeystoreError::Unavailable(_)) => {
                            let _ = self.backend.delete(app_dir, profile_id, true);
                            write_legacy_file_key_atomic(app_dir, &key)?;
                            Ok((key, KeystoreBackendKind::FileFallback0600))
                        }
                        Err(KeystoreError::Fatal(msg)) => Err(msg),
                    },
                    Err(KeystoreError::Fatal(msg)) => Err(msg),
                    Err(KeystoreError::Unavailable(_)) | Err(KeystoreError::NotFound) => {
                        let _ = self.backend.delete(app_dir, profile_id, false);
                        write_legacy_file_key_atomic(app_dir, &key)?;
                        Ok((key, KeystoreBackendKind::FileFallback0600))
                    }
                }
            }
            ExistingKeyProbe::AbsentKeystoreUnavailable => {
                if !self.backend.is_file_fallback_only()
                    && (has_existing_sealed_records || has_wrapped_blob_on_disk(app_dir))
                {
                    return Err(KEYSTORE_TEMP_UNAVAILABLE_MSG.to_string());
                }
                let key = pigeon_core::pq::random_array::<SEAL_KEY_LEN>()
                    .map_err(|e| e.to_string())?;
                write_legacy_file_key_atomic(app_dir, &key)?;
                Ok((key, KeystoreBackendKind::FileFallback0600))
            }
        }
    }

    #[cfg(test)]
    pub fn load_or_create_seal_key(
        &self,
        app_dir: &Path,
        profile_id: &str,
    ) -> Result<SealKeyWithKind, String> {
        self.load_or_create_seal_key_guarded(app_dir, profile_id, false)
    }

    /// Resolve the active backend kind for `security_posture` (and trigger seamless zero-loss
    /// migration of legacy `.vault_seal.key` when present).
    ///
    /// On startup / `profile_switch`, a conflict or symlink error does not brick opening the app
    /// shell so the user can inspect errors or reset; every cryptographic seal/unseal still calls
    /// `load_existing_seal_key` / `load_or_create_seal_key_guarded` and fails closed.
    pub fn probe_or_migrate_backend_kind(
        &self,
        app_dir: &Path,
        profile_id: &str,
    ) -> KeystoreBackendKind {
        let Ok(_guard) = VAULT_SEAL_LOCK.lock() else {
            return KeystoreBackendKind::FileFallback0600;
        };
        sweep_stale_shred_file(app_dir);
        match self.load_existing_inner(app_dir, profile_id) {
            Ok(ExistingKeyProbe::Found(_, kind)) => kind,
            Ok(ExistingKeyProbe::AbsentKeystoreReady(kind)) => kind,
            Ok(ExistingKeyProbe::AbsentKeystoreUnavailable) | Err(_) => {
                KeystoreBackendKind::FileFallback0600
            }
        }
    }

    /// Erase the profile's OS keystore slot and shred all local seal files (`.vault_seal.key`,
    /// `.vault_seal.key.shredding`, `.vault_seal.dpapi`, `.vault_seal.ks`) without following symlinks.
    pub fn delete_seal_key(
        &self,
        app_dir: &Path,
        profile_id: &str,
        was_os_keystore_backed: bool,
    ) -> Result<(), String> {
        profiles::validate_profile_id(profile_id)?;
        let _guard = VAULT_SEAL_LOCK
            .lock()
            .map_err(|_| "本地封装密钥互斥锁异常".to_string())?;
        let os_backed = was_os_keystore_backed || has_wrapped_blob_on_disk(app_dir);
        let mut errs: Vec<String> = Vec::new();
        if !self.backend.is_file_fallback_only() {
            if let Err(e) = self.backend.delete(app_dir, profile_id, os_backed) {
                errs.push(e);
            }
        }
        for name in [
            VAULT_SEAL_KEY_FILE,
            VAULT_SEAL_SHREDDING_FILE,
            VAULT_SEAL_DPAPI_FILE,
            VAULT_SEAL_ANDROID_FILE,
        ] {
            let p = app_dir.join(name);
            if let Err(e) = db::shred_file(&p) {
                errs.push(format!("清理本地封装密钥文件失败 ({name}): {e}"));
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("；"))
        }
    }

    /// Erase ONLY the OS keystore slot (used when a profile directory itself is a symlink so we
    /// never follow the symlink into an unrelated directory).
    pub fn delete_keystore_slot_only(
        &self,
        app_dir: &Path,
        profile_id: &str,
        was_os_keystore_backed: bool,
    ) -> Result<(), String> {
        profiles::validate_profile_id(profile_id)?;
        if self.backend.is_file_fallback_only() {
            return Ok(());
        }
        let _guard = VAULT_SEAL_LOCK
            .lock()
            .map_err(|_| "本地封装密钥互斥锁异常".to_string())?;
        self.backend
            .delete(app_dir, profile_id, was_os_keystore_backed)
    }

    fn load_existing_inner(
        &self,
        app_dir: &Path,
        profile_id: &str,
    ) -> Result<ExistingKeyProbe, String> {
        profiles::validate_profile_id(profile_id)?;
        sweep_stale_shred_file(app_dir);

        if self.backend.is_file_fallback_only() {
            return Ok(match read_legacy_file_key(app_dir)? {
                Some(file_key) => {
                    ExistingKeyProbe::Found(file_key, KeystoreBackendKind::FileFallback0600)
                }
                None => ExistingKeyProbe::AbsentKeystoreUnavailable,
            });
        }

        match self.backend.get(app_dir, profile_id) {
            Ok((ks_key, kind)) => {
                if let Some(file_key) = read_legacy_file_key(app_dir)? {
                    let all_zeros = [0u8; SEAL_KEY_LEN];
                    let is_interrupted_shred =
                        ct_eq_32(&file_key, &all_zeros) && !ct_eq_32(&ks_key, &all_zeros);
                    if ct_eq_32(&ks_key, &file_key) || is_interrupted_shred {
                        // Crash-recovery cleanup: identical key already persisted in OS keystore,
                        // or prior interrupted shred left an all-zero legacy file.
                        let _ = zero_overwrite_and_remove_file(&legacy_seal_key_path(app_dir));
                    } else {
                        return Err(
                            "本地封装密钥冲突：系统密钥库与磁盘旧密钥文件不一致，已中止解封以防数据损坏"
                                .into(),
                        );
                    }
                }
                Ok(ExistingKeyProbe::Found(ks_key, kind))
            }
            Err(KeystoreError::NotFound) => {
                let Some(file_key) = read_legacy_file_key(app_dir)? else {
                    return Ok(ExistingKeyProbe::AbsentKeystoreReady(
                        self.backend.default_backend_kind(),
                    ));
                };
                // Atomic zero-loss migration: write -> read-back verify -> atomic rename + shred legacy file.
                match self.backend.put(app_dir, profile_id, &file_key) {
                    Ok(_) => match self.backend.get(app_dir, profile_id) {
                        Ok((read_back, read_kind)) if ct_eq_32(&file_key, &read_back) => {
                            let _ =
                                zero_overwrite_and_remove_file(&legacy_seal_key_path(app_dir));
                            Ok(ExistingKeyProbe::Found(file_key, read_kind))
                        }
                        Ok(_)
                        | Err(KeystoreError::NotFound)
                        | Err(KeystoreError::Unavailable(_)) => {
                            let _ = self.backend.delete(app_dir, profile_id, true);
                            Ok(ExistingKeyProbe::Found(
                                file_key,
                                KeystoreBackendKind::FileFallback0600,
                            ))
                        }
                        Err(KeystoreError::Fatal(msg)) => Err(msg),
                    },
                    Err(KeystoreError::Fatal(msg)) => Err(msg),
                    Err(KeystoreError::Unavailable(_)) | Err(KeystoreError::NotFound) => {
                        let _ = self.backend.delete(app_dir, profile_id, false);
                        Ok(ExistingKeyProbe::Found(
                            file_key,
                            KeystoreBackendKind::FileFallback0600,
                        ))
                    }
                }
            }
            Err(KeystoreError::Unavailable(_)) => Ok(match read_legacy_file_key(app_dir)? {
                Some(file_key) => {
                    ExistingKeyProbe::Found(file_key, KeystoreBackendKind::FileFallback0600)
                }
                None => ExistingKeyProbe::AbsentKeystoreUnavailable,
            }),
            Err(KeystoreError::Fatal(msg)) => Err(msg),
        }
    }
}

pub fn legacy_seal_key_path(app_dir: &Path) -> PathBuf {
    app_dir.join(VAULT_SEAL_KEY_FILE)
}

pub fn has_wrapped_blob_on_disk(app_dir: &Path) -> bool {
    for name in [VAULT_SEAL_DPAPI_FILE, VAULT_SEAL_ANDROID_FILE] {
        if std::fs::symlink_metadata(app_dir.join(name)).is_ok() {
            return true;
        }
    }
    false
}

/// Read-only check used by `security_posture` to detect an un-migrated non-zero `.vault_seal.key`
/// without triggering interactive keystore prompts.
pub fn has_non_zero_legacy_seal_file(app_dir: &Path) -> bool {
    let Ok(Some(key)) = read_legacy_file_key(app_dir) else {
        return false;
    };
    !ct_eq_32(&key, &[0u8; SEAL_KEY_LEN])
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "linux", test))]
pub fn slot_account_name(profile_id: &str) -> Result<String, String> {
    profiles::validate_profile_id(profile_id)?;
    Ok(format!("profile:{profile_id}"))
}

fn ct_eq_32(a: &[u8; SEAL_KEY_LEN], b: &[u8; SEAL_KEY_LEN]) -> bool {
    a.ct_eq(b).into()
}

fn sweep_stale_shred_file(app_dir: &Path) {
    let shred_path = app_dir.join(VAULT_SEAL_SHREDDING_FILE);
    if std::fs::symlink_metadata(&shred_path).is_ok() {
        let _ = db::shred_file(&shred_path);
    }
}

fn read_legacy_file_key(app_dir: &Path) -> Result<Option<Zeroizing<[u8; SEAL_KEY_LEN]>>, String> {
    let path = legacy_seal_key_path(app_dir);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("检查本地封装密钥元信息失败: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("本地封装密钥路径类型非法（禁止符号链接或目录）".into());
    }
    let bytes = Zeroizing::new(
        std::fs::read(&path).map_err(|e| format!("读取本地封装密钥失败: {e}"))?,
    );
    if bytes.len() != SEAL_KEY_LEN {
        return Err("本地封装密钥长度损坏".into());
    }
    let mut key = Zeroizing::new([0u8; SEAL_KEY_LEN]);
    key.copy_from_slice(&bytes);
    Ok(Some(key))
}

#[cfg(any(target_os = "windows", target_os = "android", test))]
fn read_wrapped_blob_strict(
    path: &Path,
    label: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, KeystoreError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(KeystoreError::Fatal(format!("检查{label}元信息失败: {e}"))),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(KeystoreError::Fatal(format!(
            "{label}路径类型非法（禁止符号链接或目录）"
        )));
    }
    if meta.len() > max_bytes {
        return Err(KeystoreError::Fatal(format!("{label}体积异常过大")));
    }
    std::fs::read(path)
        .map(Some)
        .map_err(|e| KeystoreError::Fatal(format!("读取{label}失败: {e}")))
}

fn write_file_atomic_0600(dest: &Path, bytes: &[u8], label: &str) -> Result<(), String> {
    profiles::reject_symlink(dest, label)?;
    let temp = db::make_atomic_temp_path(dest)?;
    let write_res = (|| -> Result<(), String> {
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&temp)
            .map_err(|e| format!("创建临时{label}文件失败: {e}"))?;
        mem_hardening::harden_file_permissions(&temp)?;
        file.write_all(bytes)
            .map_err(|e| format!("写入{label}失败: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("同步{label}失败: {e}"))?;
        db::commit_atomic_temp(&temp, dest)?;
        let _ = mem_hardening::harden_file_permissions(dest);
        let _ = mem_hardening::apply_ios_file_protection_complete(dest);
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    write_res
}

fn write_legacy_file_key_atomic(app_dir: &Path, key: &[u8; SEAL_KEY_LEN]) -> Result<(), String> {
    write_file_atomic_0600(&legacy_seal_key_path(app_dir), key, "本地封装密钥")
}

/// Atomically rename the legacy seal file out of the way to `.vault_seal.key.shredding` FIRST,
/// then zero-overwrite, `sync_all`, and remove it. If the directory is read-only or rename fails,
/// `.vault_seal.key` retains its original valid 32 bytes instead of being left zeroed on disk (P1-2).
fn zero_overwrite_and_remove_file(path: &Path) -> Result<(), String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("检查旧封装密钥元信息失败: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("本地封装密钥路径类型非法（禁止符号链接或目录）".into());
    }
    let parent = path
        .parent()
        .ok_or_else(|| "旧封装密钥路径缺少父目录".to_string())?;
    let shred_path = parent.join(VAULT_SEAL_SHREDDING_FILE);
    #[cfg(windows)]
    if std::fs::symlink_metadata(&shred_path).is_ok() {
        let _ = db::shred_file(&shred_path);
    }
    if let Ok(sm) = std::fs::symlink_metadata(&shred_path) {
        if sm.file_type().is_symlink() {
            let _ = std::fs::remove_file(&shred_path);
        }
    }
    std::fs::rename(path, &shred_path)
        .map_err(|e| format!("原子移出旧封装密钥失败: {e}"))?;

    let shred_meta = std::fs::symlink_metadata(&shred_path)
        .map_err(|e| format!("检查待清理旧封装密钥失败: {e}"))?;
    if shred_meta.file_type().is_symlink() || !shred_meta.file_type().is_file() {
        return Err("待清理旧封装密钥路径类型非法（禁止符号链接或目录）".into());
    }
    let mut file = db::open_write_nofollow_same_inode(&shred_path, &shred_meta)?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("定位旧封装密钥文件失败: {e}"))?;
    let zeros = [0u8; SEAL_KEY_LEN];
    file.write_all(&zeros)
        .map_err(|e| format!("清零旧封装密钥失败: {e}"))?;
    let mut rem = shred_meta.len().saturating_sub(SEAL_KEY_LEN as u64);
    let pad = [0u8; 4096];
    while rem > 0 {
        let chunk = (rem as usize).min(pad.len());
        file.write_all(&pad[..chunk])
            .map_err(|e| format!("清零旧封装密钥尾部失败: {e}"))?;
        rem -= chunk as u64;
    }
    file.sync_all()
        .map_err(|e| format!("同步清零旧封装密钥失败: {e}"))?;
    drop(file);
    std::fs::remove_file(&shred_path).map_err(|e| format!("删除旧封装密钥失败: {e}"))?;
    Ok(())
}

/// Explicit `0600` file-only backend used when running isolated unit tests without touching
/// the host developer's real OS Keychain.
#[cfg(test)]
struct FileFallbackOnlyBackend;

#[cfg(test)]
impl SealKeyBackend for FileFallbackOnlyBackend {
    fn get(
        &self,
        _app_dir: &Path,
        _profile_id: &str,
    ) -> Result<(Zeroizing<[u8; SEAL_KEY_LEN]>, KeystoreBackendKind), KeystoreError> {
        Err(KeystoreError::Unavailable("file fallback only".into()))
    }

    fn put(
        &self,
        _app_dir: &Path,
        _profile_id: &str,
        _key: &[u8; SEAL_KEY_LEN],
    ) -> Result<KeystoreBackendKind, KeystoreError> {
        Err(KeystoreError::Unavailable("file fallback only".into()))
    }

    fn delete(
        &self,
        _app_dir: &Path,
        _profile_id: &str,
        _was_os_keystore_backed: bool,
    ) -> Result<(), String> {
        Ok(())
    }

    fn default_backend_kind(&self) -> KeystoreBackendKind {
        KeystoreBackendKind::FileFallback0600
    }

    fn is_file_fallback_only(&self) -> bool {
        true
    }
}

/// Production platform backend dispatcher.
pub struct OsKeystoreBackend {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    inner: apple::AppleKeychainBackend,
    #[cfg(target_os = "windows")]
    inner: windows::DpapiBackend,
    #[cfg(target_os = "android")]
    inner: android::AndroidKeystoreBackend,
    #[cfg(target_os = "linux")]
    inner: linux::SecretServiceBackend,
}

impl Default for OsKeystoreBackend {
    fn default() -> Self {
        Self {
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            inner: apple::AppleKeychainBackend::new(DEFAULT_KEYRING_SERVICE),
            #[cfg(target_os = "windows")]
            inner: windows::DpapiBackend,
            #[cfg(target_os = "android")]
            inner: android::AndroidKeystoreBackend,
            #[cfg(target_os = "linux")]
            inner: linux::SecretServiceBackend::new(DEFAULT_KEYRING_SERVICE),
        }
    }
}

impl SealKeyBackend for OsKeystoreBackend {
    fn get(
        &self,
        app_dir: &Path,
        profile_id: &str,
    ) -> Result<(Zeroizing<[u8; SEAL_KEY_LEN]>, KeystoreBackendKind), KeystoreError> {
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "windows",
            target_os = "android",
            target_os = "linux"
        ))]
        {
            self.inner.get(app_dir, profile_id)
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "windows",
            target_os = "android",
            target_os = "linux"
        )))]
        {
            let _ = (app_dir, profile_id);
            Err(KeystoreError::Unavailable("unsupported platform".into()))
        }
    }

    fn put(
        &self,
        app_dir: &Path,
        profile_id: &str,
        key: &[u8; SEAL_KEY_LEN],
    ) -> Result<KeystoreBackendKind, KeystoreError> {
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "windows",
            target_os = "android",
            target_os = "linux"
        ))]
        {
            self.inner.put(app_dir, profile_id, key)
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "windows",
            target_os = "android",
            target_os = "linux"
        )))]
        {
            let _ = (app_dir, profile_id, key);
            Err(KeystoreError::Unavailable("unsupported platform".into()))
        }
    }

    fn delete(
        &self,
        app_dir: &Path,
        profile_id: &str,
        was_os_keystore_backed: bool,
    ) -> Result<(), String> {
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "windows",
            target_os = "android",
            target_os = "linux"
        ))]
        {
            self.inner
                .delete(app_dir, profile_id, was_os_keystore_backed)
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "windows",
            target_os = "android",
            target_os = "linux"
        )))]
        {
            let _ = (app_dir, profile_id, was_os_keystore_backed);
            Ok(())
        }
    }

    fn default_backend_kind(&self) -> KeystoreBackendKind {
        #[cfg(target_os = "ios")]
        {
            KeystoreBackendKind::IosKeychain
        }
        #[cfg(target_os = "macos")]
        {
            KeystoreBackendKind::MacosKeychain
        }
        #[cfg(target_os = "windows")]
        {
            KeystoreBackendKind::WindowsDpapi
        }
        #[cfg(target_os = "android")]
        {
            KeystoreBackendKind::AndroidKeystoreTee
        }
        #[cfg(target_os = "linux")]
        {
            KeystoreBackendKind::LinuxSecretService
        }
        #[cfg(not(any(
            target_os = "ios",
            target_os = "macos",
            target_os = "windows",
            target_os = "android",
            target_os = "linux"
        )))]
        {
            KeystoreBackendKind::FileFallback0600
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod apple {
    use core::ffi::c_void;
    use std::path::Path;
    use std::ptr::{addr_of, null, null_mut};

    use zeroize::Zeroizing;

    use super::{slot_account_name, KeystoreBackendKind, KeystoreError, SEAL_KEY_LEN};

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    const ERR_SEC_SUCCESS: i32 = 0;
    const ERR_SEC_USER_CANCELED: i32 = -128;
    const ERR_SEC_NOT_AVAILABLE: i32 = -25291;
    const ERR_SEC_AUTH_FAILED: i32 = -25293;
    const ERR_SEC_NO_SUCH_KEYCHAIN: i32 = -25294;
    const ERR_SEC_INVALID_KEYCHAIN: i32 = -25295;
    const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
    const ERR_SEC_NO_DEFAULT_KEYCHAIN: i32 = -25307;
    const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
    const ERR_SEC_DECODE: i32 = -26275;
    const ERR_SEC_MISSING_ENTITLEMENT: i32 = -34018;

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFBooleanTrue: *const c_void;
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;

        fn CFRelease(cf: *const c_void);
        fn CFStringCreateWithBytes(
            alloc: *const c_void,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> *const c_void;
        fn CFDataCreate(alloc: *const c_void, bytes: *const u8, length: isize) -> *const c_void;
        fn CFDataGetLength(the_data: *const c_void) -> isize;
        fn CFDataGetBytePtr(the_data: *const c_void) -> *const u8;
        fn CFGetTypeID(cf: *const c_void) -> usize;
        fn CFDataGetTypeID() -> usize;
        fn CFDictionaryCreate(
            allocator: *const c_void,
            keys: *const *const c_void,
            values: *const *const c_void,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> *const c_void;
    }

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        static kSecClass: *const c_void;
        static kSecClassGenericPassword: *const c_void;
        static kSecAttrService: *const c_void;
        static kSecAttrAccount: *const c_void;
        static kSecAttrAccessible: *const c_void;
        static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: *const c_void;
        static kSecValueData: *const c_void;
        static kSecReturnData: *const c_void;
        static kSecMatchLimit: *const c_void;
        static kSecMatchLimitOne: *const c_void;

        fn SecItemAdd(attributes: *const c_void, result: *mut *const c_void) -> i32;
        fn SecItemCopyMatching(query: *const c_void, result: *mut *const c_void) -> i32;
        fn SecItemUpdate(query: *const c_void, attributes_to_update: *const c_void) -> i32;
        fn SecItemDelete(query: *const c_void) -> i32;
    }

    struct CfRef(*const c_void);

    impl CfRef {
        fn new(ptr: *const c_void) -> Option<Self> {
            if ptr.is_null() {
                None
            } else {
                Some(Self(ptr))
            }
        }

        fn as_ptr(&self) -> *const c_void {
            self.0
        }
    }

    impl Drop for CfRef {
        fn drop(&mut self) {
            // SAFETY: `CfRef` exclusively owns a non-null CoreFoundation object retained/created for us.
            unsafe {
                CFRelease(self.0);
            }
        }
    }

    fn cf_string(s: &str) -> Result<CfRef, KeystoreError> {
        let len = isize::try_from(s.len())
            .map_err(|_| KeystoreError::Fatal("CFString 长度溢出".into()))?;
        // SAFETY: `s.as_bytes()` is valid UTF-8 for `len` bytes.
        let ptr =
            unsafe { CFStringCreateWithBytes(null(), s.as_ptr(), len, K_CF_STRING_ENCODING_UTF8, 0) };
        CfRef::new(ptr).ok_or_else(|| KeystoreError::Unavailable("创建 CFString 失败".into()))
    }

    fn cf_data(bytes: &[u8]) -> Result<CfRef, KeystoreError> {
        let len = isize::try_from(bytes.len())
            .map_err(|_| KeystoreError::Fatal("CFData 长度溢出".into()))?;
        // SAFETY: `bytes` is valid for `len` bytes.
        let ptr = unsafe { CFDataCreate(null(), bytes.as_ptr(), len) };
        CfRef::new(ptr).ok_or_else(|| KeystoreError::Unavailable("创建 CFData 失败".into()))
    }

    fn cf_dict(pairs: &[(*const c_void, *const c_void)]) -> Result<CfRef, KeystoreError> {
        let keys: Vec<*const c_void> = pairs.iter().map(|(k, _)| *k).collect();
        let vals: Vec<*const c_void> = pairs.iter().map(|(_, v)| *v).collect();
        let n = isize::try_from(pairs.len())
            .map_err(|_| KeystoreError::Fatal("CFDictionary 项数溢出".into()))?;
        // SAFETY: `keys` and `vals` hold `n` valid CF object pointers for the call duration;
        // CoreFoundation retains each key/value via the standard type callbacks.
        let ptr = unsafe {
            CFDictionaryCreate(
                null(),
                keys.as_ptr(),
                vals.as_ptr(),
                n,
                addr_of!(kCFTypeDictionaryKeyCallBacks),
                addr_of!(kCFTypeDictionaryValueCallBacks),
            )
        };
        CfRef::new(ptr).ok_or_else(|| KeystoreError::Unavailable("创建 CFDictionary 失败".into()))
    }

    fn map_os_status_unavailable(status: i32) -> bool {
        matches!(
            status,
            ERR_SEC_INTERACTION_NOT_ALLOWED
                | ERR_SEC_AUTH_FAILED
                | ERR_SEC_MISSING_ENTITLEMENT
                | ERR_SEC_NOT_AVAILABLE
                | ERR_SEC_NO_DEFAULT_KEYCHAIN
                | ERR_SEC_NO_SUCH_KEYCHAIN
                | ERR_SEC_INVALID_KEYCHAIN
                | ERR_SEC_USER_CANCELED
        )
    }

    fn backend_kind() -> KeystoreBackendKind {
        #[cfg(target_os = "ios")]
        {
            KeystoreBackendKind::IosKeychain
        }
        #[cfg(target_os = "macos")]
        {
            KeystoreBackendKind::MacosKeychain
        }
    }

    pub struct AppleKeychainBackend {
        service: String,
    }

    impl AppleKeychainBackend {
        pub fn new(service: &str) -> Self {
            Self {
                service: service.to_string(),
            }
        }

        pub fn get(
            &self,
            _app_dir: &Path,
            profile_id: &str,
        ) -> Result<(Zeroizing<[u8; SEAL_KEY_LEN]>, KeystoreBackendKind), KeystoreError> {
            let account = slot_account_name(profile_id).map_err(KeystoreError::Fatal)?;
            let svc = cf_string(&self.service)?;
            let acct = cf_string(&account)?;
            // SAFETY: Static framework symbol constants are valid process-lifetime CF references.
            let query = unsafe {
                cf_dict(&[
                    (kSecClass, kSecClassGenericPassword),
                    (kSecAttrService, svc.as_ptr()),
                    (kSecAttrAccount, acct.as_ptr()),
                    (kSecReturnData, kCFBooleanTrue),
                    (kSecMatchLimit, kSecMatchLimitOne),
                ])?
            };
            let mut result_ptr: *const c_void = null_mut();
            // SAFETY: `query` is a valid CFDictionary; `result_ptr` receives an owned CFTypeRef on success.
            let status = unsafe { SecItemCopyMatching(query.as_ptr(), &mut result_ptr) };
            let result_ref = CfRef::new(result_ptr);
            if status == ERR_SEC_ITEM_NOT_FOUND {
                return Err(KeystoreError::NotFound);
            }
            if status != ERR_SEC_SUCCESS {
                if map_os_status_unavailable(status) {
                    return Err(KeystoreError::Unavailable(format!(
                        "Apple Keychain 不可用 (OSStatus={status})"
                    )));
                }
                if status == ERR_SEC_DECODE {
                    return Err(KeystoreError::Fatal(format!(
                        "Apple Keychain 密钥条目损坏 (OSStatus={status})"
                    )));
                }
                return Err(KeystoreError::Unavailable(format!(
                    "读取 Apple Keychain 失败 (OSStatus={status})"
                )));
            }
            let data = result_ref
                .ok_or_else(|| KeystoreError::Fatal("Apple Keychain 返回空数据".into()))?;
            // SAFETY: `data.as_ptr()` is guaranteed non-null; verify its CF type before reading bytes.
            let is_data = unsafe { CFGetTypeID(data.as_ptr()) == CFDataGetTypeID() };
            if !is_data {
                return Err(KeystoreError::Fatal(
                    "Apple Keychain 返回的数据类型异常".into(),
                ));
            }
            let len = unsafe { CFDataGetLength(data.as_ptr()) };
            if len != SEAL_KEY_LEN as isize {
                return Err(KeystoreError::Fatal(format!(
                    "Apple Keychain 封装密钥长度异常: {len}"
                )));
            }
            let byte_ptr = unsafe { CFDataGetBytePtr(data.as_ptr()) };
            if byte_ptr.is_null() {
                return Err(KeystoreError::Fatal(
                    "Apple Keychain 数据指针为空".into(),
                ));
            }
            // SAFETY: Verified non-null `CFData` of exact length `SEAL_KEY_LEN`.
            let slice = unsafe { std::slice::from_raw_parts(byte_ptr, SEAL_KEY_LEN) };
            let mut key = Zeroizing::new([0u8; SEAL_KEY_LEN]);
            key.copy_from_slice(slice);
            Ok((key, backend_kind()))
        }

        pub fn put(
            &self,
            _app_dir: &Path,
            profile_id: &str,
            key: &[u8; SEAL_KEY_LEN],
        ) -> Result<KeystoreBackendKind, KeystoreError> {
            let account = slot_account_name(profile_id).map_err(KeystoreError::Fatal)?;
            let svc = cf_string(&self.service)?;
            let acct = cf_string(&account)?;
            let value = cf_data(key)?;
            // SAFETY: Static framework symbol constants are valid process-lifetime CF references.
            let attrs = unsafe {
                cf_dict(&[
                    (kSecClass, kSecClassGenericPassword),
                    (kSecAttrService, svc.as_ptr()),
                    (kSecAttrAccount, acct.as_ptr()),
                    (
                        kSecAttrAccessible,
                        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                    ),
                    (kSecValueData, value.as_ptr()),
                ])?
            };
            // SAFETY: `attrs` is a valid CFDictionary; passing null result skips allocating return refs.
            let status = unsafe { SecItemAdd(attrs.as_ptr(), null_mut()) };
            if status == ERR_SEC_SUCCESS {
                return Ok(backend_kind());
            }
            if status == ERR_SEC_DUPLICATE_ITEM {
                let query = unsafe {
                    cf_dict(&[
                        (kSecClass, kSecClassGenericPassword),
                        (kSecAttrService, svc.as_ptr()),
                        (kSecAttrAccount, acct.as_ptr()),
                    ])?
                };
                let update_attrs = unsafe {
                    cf_dict(&[
                        (
                            kSecAttrAccessible,
                            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                        ),
                        (kSecValueData, value.as_ptr()),
                    ])?
                };
                let upd_status = unsafe { SecItemUpdate(query.as_ptr(), update_attrs.as_ptr()) };
                if upd_status == ERR_SEC_SUCCESS {
                    return Ok(backend_kind());
                }
                if map_os_status_unavailable(upd_status) {
                    return Err(KeystoreError::Unavailable(format!(
                        "Apple Keychain 不可用 (OSStatus={upd_status})"
                    )));
                }
                return Err(KeystoreError::Fatal(format!(
                    "更新 Apple Keychain 密钥失败 (OSStatus={upd_status})"
                )));
            }
            if map_os_status_unavailable(status) {
                return Err(KeystoreError::Unavailable(format!(
                    "Apple Keychain 不可用 (OSStatus={status})"
                )));
            }
            Err(KeystoreError::Unavailable(format!(
                "写入 Apple Keychain 失败 (OSStatus={status})"
            )))
        }

        pub fn delete(
            &self,
            _app_dir: &Path,
            profile_id: &str,
            was_os_keystore_backed: bool,
        ) -> Result<(), String> {
            let account = slot_account_name(profile_id)?;
            let svc = cf_string(&self.service).map_err(|e| format!("{e:?}"))?;
            let acct = cf_string(&account).map_err(|e| format!("{e:?}"))?;
            let query = unsafe {
                cf_dict(&[
                    (kSecClass, kSecClassGenericPassword),
                    (kSecAttrService, svc.as_ptr()),
                    (kSecAttrAccount, acct.as_ptr()),
                ])
            }
            .map_err(|e| format!("{e:?}"))?;
            let status = unsafe { SecItemDelete(query.as_ptr()) };
            if status == ERR_SEC_SUCCESS || status == ERR_SEC_ITEM_NOT_FOUND {
                return Ok(());
            }
            if !was_os_keystore_backed && map_os_status_unavailable(status) {
                return Ok(());
            }
            Err(format!(
                "移除 Apple Keychain 密钥槽位失败 (OSStatus={status})"
            ))
        }
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use core::ffi::c_void;
    use std::path::Path;
    use std::ptr::null_mut;

    use zeroize::{Zeroize, Zeroizing};

    use super::{
        read_wrapped_blob_strict, write_file_atomic_0600, KeystoreBackendKind, KeystoreError,
        MAX_DPAPI_BLOB_BYTES, SEAL_KEY_LEN, VAULT_SEAL_DPAPI_FILE,
    };
    use crate::{db, profiles};

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    struct LocalBlobGuard {
        blob: DataBlob,
        zeroize_on_drop: bool,
    }

    impl Drop for LocalBlobGuard {
        fn drop(&mut self) {
            if !self.blob.pb_data.is_null() {
                if self.zeroize_on_drop && self.blob.cb_data > 0 {
                    // SAFETY: DPAPI allocated `cb_data` writable bytes at `pb_data`.
                    unsafe {
                        std::slice::from_raw_parts_mut(
                            self.blob.pb_data,
                            self.blob.cb_data as usize,
                        )
                        .zeroize();
                    }
                }
                // SAFETY: `pb_data` was allocated by `LocalAlloc` via `CryptProtectData`/`CryptUnprotectData`.
                unsafe {
                    LocalFree(self.blob.pb_data.cast::<c_void>());
                }
                self.blob.pb_data = null_mut();
                self.blob.cb_data = 0;
            }
        }
    }

    fn dpapi_entropy(profile_id: &str) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
        profiles::validate_profile_id(profile_id).map_err(KeystoreError::Fatal)?;
        Ok(Zeroizing::new(
            format!("pigeon/dpapi-vault-seal/v1:{profile_id}").into_bytes(),
        ))
    }

    pub struct DpapiBackend;

    impl DpapiBackend {
        pub fn get(
            &self,
            app_dir: &Path,
            profile_id: &str,
        ) -> Result<(Zeroizing<[u8; SEAL_KEY_LEN]>, KeystoreBackendKind), KeystoreError> {
            let path = app_dir.join(VAULT_SEAL_DPAPI_FILE);
            let Some(mut ciphertext) =
                read_wrapped_blob_strict(&path, "DPAPI 封装密钥", MAX_DPAPI_BLOB_BYTES)?
            else {
                return Err(KeystoreError::NotFound);
            };
            let mut entropy = dpapi_entropy(profile_id)?;
            let ct_len = u32::try_from(ciphertext.len())
                .map_err(|_| KeystoreError::Fatal("DPAPI 密文长度溢出".into()))?;
            let ent_len = u32::try_from(entropy.len())
                .map_err(|_| KeystoreError::Fatal("DPAPI 熵长度溢出".into()))?;
            let in_blob = DataBlob {
                cb_data: ct_len,
                pb_data: ciphertext.as_mut_ptr(),
            };
            let ent_blob = DataBlob {
                cb_data: ent_len,
                pb_data: entropy.as_mut_ptr(),
            };
            let mut out_guard = LocalBlobGuard {
                blob: DataBlob {
                    cb_data: 0,
                    pb_data: null_mut(),
                },
                zeroize_on_drop: true,
            };
            // SAFETY: All input/entropy buffers live for the duration of the synchronous call;
            // `out_guard` owns and zeroizes the `LocalAlloc` plaintext buffer before freeing it.
            let ok = unsafe {
                CryptUnprotectData(
                    &in_blob,
                    null_mut(),
                    &ent_blob,
                    null_mut(),
                    null_mut(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out_guard.blob,
                )
            };
            if ok == 0 {
                return Err(KeystoreError::Fatal(
                    "DPAPI 解封本地封装密钥失败（可能来自其他 Windows 用户或文件已损坏）".into(),
                ));
            }
            if out_guard.blob.pb_data.is_null() || out_guard.blob.cb_data as usize != SEAL_KEY_LEN {
                return Err(KeystoreError::Fatal("DPAPI 解封密钥长度异常".into()));
            }
            // SAFETY: Verified non-null buffer of exact length `SEAL_KEY_LEN`.
            let plain =
                unsafe { std::slice::from_raw_parts(out_guard.blob.pb_data, SEAL_KEY_LEN) };
            let mut key = Zeroizing::new([0u8; SEAL_KEY_LEN]);
            key.copy_from_slice(plain);
            Ok((key, KeystoreBackendKind::WindowsDpapi))
        }

        pub fn put(
            &self,
            app_dir: &Path,
            profile_id: &str,
            key: &[u8; SEAL_KEY_LEN],
        ) -> Result<KeystoreBackendKind, KeystoreError> {
            let mut plain = Zeroizing::new(*key);
            let mut entropy = dpapi_entropy(profile_id)?;
            let ent_len = u32::try_from(entropy.len())
                .map_err(|_| KeystoreError::Fatal("DPAPI 熵长度溢出".into()))?;
            let in_blob = DataBlob {
                cb_data: SEAL_KEY_LEN as u32,
                pb_data: plain.as_mut_ptr(),
            };
            let ent_blob = DataBlob {
                cb_data: ent_len,
                pb_data: entropy.as_mut_ptr(),
            };
            let mut out_guard = LocalBlobGuard {
                blob: DataBlob {
                    cb_data: 0,
                    pb_data: null_mut(),
                },
                zeroize_on_drop: false,
            };
            // SAFETY: Input buffers remain valid for the duration of the synchronous call.
            let ok = unsafe {
                CryptProtectData(
                    &in_blob,
                    std::ptr::null(),
                    &ent_blob,
                    null_mut(),
                    null_mut(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out_guard.blob,
                )
            };
            if ok == 0 || out_guard.blob.pb_data.is_null() || out_guard.blob.cb_data == 0 {
                return Err(KeystoreError::Unavailable(
                    "Windows DPAPI 封装密钥不可用".into(),
                ));
            }
            let ct = unsafe {
                std::slice::from_raw_parts(out_guard.blob.pb_data, out_guard.blob.cb_data as usize)
            };
            let dest = app_dir.join(VAULT_SEAL_DPAPI_FILE);
            write_file_atomic_0600(&dest, ct, "DPAPI 封装密钥").map_err(KeystoreError::Fatal)?;
            Ok(KeystoreBackendKind::WindowsDpapi)
        }

        pub fn delete(
            &self,
            app_dir: &Path,
            _profile_id: &str,
            _was_os_keystore_backed: bool,
        ) -> Result<(), String> {
            db::shred_file(&app_dir.join(VAULT_SEAL_DPAPI_FILE))
        }
    }
}

#[cfg(target_os = "android")]
mod android {
    use std::path::Path;
    use std::sync::{mpsc, OnceLock};
    use std::time::Duration;

    use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
    use jni::{JNIEnv, JavaVM};
    use tauri::Manager;
    use zeroize::{Zeroize, Zeroizing};

    use super::{
        read_wrapped_blob_strict, write_file_atomic_0600, KeystoreBackendKind, KeystoreError,
        ANDROID_BLOB_LEN, ANDROID_TAG_STRONGBOX, ANDROID_TAG_TEE, SEAL_KEY_LEN,
        VAULT_SEAL_ANDROID_FILE,
    };
    use crate::{db, profiles};

    struct AndroidBridge {
        vm: JavaVM,
        bridge_class: GlobalRef,
        app_context: GlobalRef,
    }

    static ANDROID_BRIDGE: OnceLock<AndroidBridge> = OnceLock::new();

    fn keystore_alias(profile_id: &str) -> Result<String, KeystoreError> {
        profiles::validate_profile_id(profile_id).map_err(KeystoreError::Fatal)?;
        Ok(format!("app.pigeon.vault_seal.profile.{profile_id}"))
    }

    fn clear_exception(env: &mut JNIEnv<'_>) {
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
    }

    /// Always clears any pending Java exception both BEFORE and AFTER `SetByteArrayRegion`
    /// so ART CheckJNI never aborts on `JNI SetByteArrayRegion called with exception pending` (P0-3).
    fn zeroize_java_byte_array(env: &mut JNIEnv<'_>, arr: &JByteArray<'_>, len: usize) {
        if len == 0 {
            return;
        }
        clear_exception(env);
        let zeros = vec![0i8; len];
        let _ = env.set_byte_array_region(arr, 0, &zeros);
        clear_exception(env);
    }

    /// Capture `JavaVM`, application `Context`, and `PigeonKeystoreBridge` class from Tauri 2's
    /// WebView JNI handle (without relying on `ndk-context`). Stores directly inside `exec` so
    /// even a late UI-thread completion after the 5s wait still initializes `ANDROID_BRIDGE`.
    pub fn init_from_app<R: tauri::Runtime>(app: &tauri::App<R>) {
        if ANDROID_BRIDGE.get().is_some() {
            return;
        }
        let Some(window) = app.get_webview_window("main") else {
            return;
        };
        let (tx, rx) = mpsc::channel::<()>();
        let scheduled = window.with_webview(move |wv| {
            wv.jni_handle().exec(move |env, activity, _webview| {
                let capture = (|| -> Option<AndroidBridge> {
                    let vm = env.get_java_vm().ok()?;
                    let app_ctx_obj = env
                        .call_method(
                            activity,
                            "getApplicationContext",
                            "()Landroid/content/Context;",
                            &[],
                        )
                        .ok()?
                        .l()
                        .ok()?;
                    if app_ctx_obj.is_null() {
                        return None;
                    }
                    let app_context = env.new_global_ref(&app_ctx_obj).ok()?;
                    let pkg_from_class = env
                        .call_method(activity, "getClass", "()Ljava/lang/Class;", &[])
                        .ok()
                        .and_then(|v| v.l().ok())
                        .and_then(|cls_obj| {
                            env.call_method(&cls_obj, "getPackage", "()Ljava/lang/Package;", &[])
                                .ok()
                                .and_then(|v| v.l().ok())
                        })
                        .filter(|pkg_obj| !pkg_obj.is_null())
                        .and_then(|pkg_obj| {
                            env.call_method(&pkg_obj, "getName", "()Ljava/lang/String;", &[])
                                .ok()
                                .and_then(|v| v.l().ok())
                        });
                    let pkg_obj = match pkg_from_class {
                        Some(obj) => obj,
                        None => {
                            clear_exception(env);
                            env.call_method(activity, "getPackageName", "()Ljava/lang/String;", &[])
                                .ok()?
                                .l()
                                .ok()?
                        }
                    };
                    let pkg_name: String = env.get_string(&JString::from(pkg_obj)).ok()?.into();
                    let class_loader = env
                        .call_method(
                            activity,
                            "getClassLoader",
                            "()Ljava/lang/ClassLoader;",
                            &[],
                        )
                        .ok()?
                        .l()
                        .ok()?;
                    let bridge_name = env
                        .new_string(format!("{pkg_name}.PigeonKeystoreBridge"))
                        .ok()?;
                    let bridge_obj = env
                        .call_method(
                            &class_loader,
                            "loadClass",
                            "(Ljava/lang/String;)Ljava/lang/Class;",
                            &[JValue::Object(&bridge_name)],
                        )
                        .ok()?
                        .l()
                        .ok()?;
                    if bridge_obj.is_null() {
                        return None;
                    }
                    let bridge_class = env.new_global_ref(&bridge_obj).ok()?;
                    Some(AndroidBridge {
                        vm,
                        bridge_class,
                        app_context,
                    })
                })();
                match capture {
                    Some(bridge) => {
                        let _ = ANDROID_BRIDGE.set(bridge);
                    }
                    None => {
                        clear_exception(env);
                    }
                }
                let _ = tx.send(());
            });
        });
        if scheduled.is_err() {
            return;
        }
        let _ = rx.recv_timeout(Duration::from_secs(5));
    }

    fn with_bridge<T, F>(f: F) -> Result<T, KeystoreError>
    where
        F: for<'local> FnOnce(
            &mut JNIEnv<'local>,
            &JClass<'local>,
            &JObject<'local>,
        ) -> Result<T, KeystoreError>,
    {
        let bridge = ANDROID_BRIDGE
            .get()
            .ok_or_else(|| KeystoreError::Unavailable("Android Keystore 桥接尚未就绪".into()))?;
        let mut env = bridge
            .vm
            .attach_current_thread()
            .map_err(|e| KeystoreError::Unavailable(format!("附加 JNI 线程失败: {e}")))?;
        let bridge_cls = <&JClass>::from(bridge.bridge_class.as_obj());
        let app_ctx = bridge.app_context.as_obj();
        let res = f(&mut env, bridge_cls, app_ctx);
        if res.is_err() {
            clear_exception(&mut env);
        }
        res
    }

    fn backend_kind_from_tag(tag: u8) -> Result<KeystoreBackendKind, KeystoreError> {
        match tag {
            ANDROID_TAG_STRONGBOX => Ok(KeystoreBackendKind::AndroidKeystoreStrongBox),
            ANDROID_TAG_TEE => Ok(KeystoreBackendKind::AndroidKeystoreTee),
            other => Err(KeystoreError::Fatal(format!(
                "Android Keystore 封装标签无效: {other}"
            ))),
        }
    }

    pub struct AndroidKeystoreBackend;

    impl AndroidKeystoreBackend {
        pub fn get(
            &self,
            app_dir: &Path,
            profile_id: &str,
        ) -> Result<(Zeroizing<[u8; SEAL_KEY_LEN]>, KeystoreBackendKind), KeystoreError> {
            let blob_path = app_dir.join(VAULT_SEAL_ANDROID_FILE);
            let Some(blob) = read_wrapped_blob_strict(
                &blob_path,
                "Android Keystore 封装密钥",
                ANDROID_BLOB_LEN as u64,
            )?
            else {
                return Err(KeystoreError::NotFound);
            };
            if blob.len() != ANDROID_BLOB_LEN {
                return Err(KeystoreError::Fatal(format!(
                    "Android Keystore 封装密钥长度损坏: {}",
                    blob.len()
                )));
            }
            let kind = backend_kind_from_tag(blob[0])?;
            let alias = keystore_alias(profile_id)?;
            // Once `.vault_seal.ks` exists on disk, ALL unwrap/JNI/bridge failures MUST fail closed
            // as `KeystoreError::Fatal` (matching Windows DPAPI, closing P1-1).
            let plain_key = with_bridge(|env, bridge, _app_ctx| {
                let j_alias = env.new_string(&alias).map_err(|e| {
                    clear_exception(env);
                    KeystoreError::Fatal(format!("构造别名失败: {e}"))
                })?;
                let j_blob = env.byte_array_from_slice(&blob).map_err(|e| {
                    clear_exception(env);
                    KeystoreError::Fatal(format!("构造密文数组失败: {e}"))
                })?;
                let res_obj = env
                    .call_static_method(
                        bridge,
                        "unwrapKey",
                        "(Ljava/lang/String;[B)[B",
                        &[JValue::Object(&j_alias), JValue::Object(&j_blob)],
                    )
                    .map_err(|e| {
                        clear_exception(env);
                        KeystoreError::Fatal(format!("Android Keystore 解封失败: {e}"))
                    })?
                    .l()
                    .map_err(|e| {
                        clear_exception(env);
                        KeystoreError::Fatal(format!("解析解封结果失败: {e}"))
                    })?;
                if res_obj.is_null() {
                    return Err(KeystoreError::Fatal(
                        "Android Keystore 解封返回空结果".into(),
                    ));
                }
                let j_plain = JByteArray::from(res_obj);
                let out_len = env.get_array_length(&j_plain).map_err(|e| {
                    clear_exception(env);
                    KeystoreError::Fatal(format!("读取解封长度失败: {e}"))
                })? as usize;
                let mut raw_vec = Zeroizing::new(vec![0i8; out_len]);
                let read_res = env.get_byte_array_region(&j_plain, 0, &mut raw_vec);
                clear_exception(env);
                zeroize_java_byte_array(env, &j_plain, out_len);
                read_res.map_err(|e| KeystoreError::Fatal(format!("读取解封字节失败: {e}")))?;
                if raw_vec.len() != SEAL_KEY_LEN {
                    return Err(KeystoreError::Fatal(format!(
                        "Android Keystore 解封密钥长度异常: {}",
                        raw_vec.len()
                    )));
                }
                let mut key = Zeroizing::new([0u8; SEAL_KEY_LEN]);
                for (dst, src) in key.iter_mut().zip(raw_vec.iter()) {
                    *dst = *src as u8;
                }
                Ok(key)
            })
            .map_err(|e| match e {
                KeystoreError::Fatal(msg) => KeystoreError::Fatal(msg),
                KeystoreError::Unavailable(msg) => KeystoreError::Fatal(msg),
                KeystoreError::NotFound => KeystoreError::Fatal("Android Keystore 槽位丢失".into()),
            })?;
            Ok((plain_key, kind))
        }

        pub fn put(
            &self,
            app_dir: &Path,
            profile_id: &str,
            key: &[u8; SEAL_KEY_LEN],
        ) -> Result<KeystoreBackendKind, KeystoreError> {
            let alias = keystore_alias(profile_id)?;
            let mut key_copy = Zeroizing::new(*key);
            let blob = with_bridge(|env, bridge, app_ctx| {
                let j_alias = env.new_string(&alias).map_err(|e| {
                    clear_exception(env);
                    KeystoreError::Unavailable(format!("构造别名失败: {e}"))
                })?;
                let j_plain = env
                    .byte_array_from_slice(key_copy.as_slice())
                    .map_err(|e| {
                        clear_exception(env);
                        KeystoreError::Unavailable(format!("构造待封装字节数组失败: {e}"))
                    })?;
                let res_obj = env
                    .call_static_method(
                        bridge,
                        "wrapKey",
                        "(Landroid/content/Context;Ljava/lang/String;[B)[B",
                        &[
                            JValue::Object(app_ctx),
                            JValue::Object(&j_alias),
                            JValue::Object(&j_plain),
                        ],
                    )
                    .map_err(|e| {
                        // P0-3: clear pending Java exception FIRST before calling SetByteArrayRegion!
                        clear_exception(env);
                        zeroize_java_byte_array(env, &j_plain, SEAL_KEY_LEN);
                        KeystoreError::Unavailable(format!("Android Keystore 封装失败: {e}"))
                    })?
                    .l()
                    .map_err(|e| {
                        clear_exception(env);
                        zeroize_java_byte_array(env, &j_plain, SEAL_KEY_LEN);
                        KeystoreError::Unavailable(format!("解析封装结果失败: {e}"))
                    })?;
                zeroize_java_byte_array(env, &j_plain, SEAL_KEY_LEN);
                key_copy.zeroize();
                if res_obj.is_null() {
                    return Err(KeystoreError::Unavailable(
                        "Android Keystore 封装返回空结果".into(),
                    ));
                }
                let j_blob = JByteArray::from(res_obj);
                let out = env.convert_byte_array(&j_blob).map_err(|e| {
                    clear_exception(env);
                    KeystoreError::Unavailable(format!("读取封装字节失败: {e}"))
                })?;
                Ok(out)
            })?;
            if blob.len() != ANDROID_BLOB_LEN {
                return Err(KeystoreError::Unavailable(format!(
                    "Android Keystore 封装输出长度异常: {}",
                    blob.len()
                )));
            }
            let kind = backend_kind_from_tag(blob[0])?;
            let dest = app_dir.join(VAULT_SEAL_ANDROID_FILE);
            write_file_atomic_0600(&dest, &blob, "Android Keystore 封装密钥")
                .map_err(KeystoreError::Fatal)?;
            Ok(kind)
        }

        pub fn delete(
            &self,
            app_dir: &Path,
            profile_id: &str,
            was_os_keystore_backed: bool,
        ) -> Result<(), String> {
            let mut errs: Vec<String> = Vec::new();
            let os_backed =
                was_os_keystore_backed || std::fs::symlink_metadata(app_dir.join(VAULT_SEAL_ANDROID_FILE)).is_ok();
            let alias = keystore_alias(profile_id).map_err(|e| format!("{e:?}"))?;
            let res = with_bridge(|env, bridge, _app_ctx| {
                let j_alias = env.new_string(&alias).map_err(|e| {
                    clear_exception(env);
                    KeystoreError::Unavailable(format!("构造别名失败: {e}"))
                })?;
                let _ = env
                    .call_static_method(
                        bridge,
                        "deleteKey",
                        "(Ljava/lang/String;)Z",
                        &[JValue::Object(&j_alias)],
                    )
                    .map_err(|e| {
                        clear_exception(env);
                        KeystoreError::Unavailable(format!("删除 Android Keystore 别名失败: {e}"))
                    })?;
                Ok(())
            });
            if let Err(err) = res {
                match err {
                    KeystoreError::Fatal(msg) => errs.push(msg),
                    KeystoreError::Unavailable(msg) if os_backed => errs.push(msg),
                    KeystoreError::Unavailable(_) | KeystoreError::NotFound => {}
                }
            }
            if let Err(e) = db::shred_file(&app_dir.join(VAULT_SEAL_ANDROID_FILE)) {
                errs.push(e);
            }
            if errs.is_empty() {
                Ok(())
            } else {
                Err(errs.join("；"))
            }
        }
    }

    pub fn install_apk(apk_path: &Path) -> Result<(), String> {
        const INSTALL_LAUNCHED: i32 = 1;
        const INSTALL_NEEDS_PERMISSION: i32 = 2;
        let path_str = apk_path
            .to_str()
            .ok_or_else(|| "APK 路径包含非 UTF-8 字符".to_string())?;
        with_bridge(|env, bridge, app_ctx| {
            let j_path = env.new_string(path_str).map_err(|e| {
                clear_exception(env);
                KeystoreError::Fatal(format!("构造 APK 路径失败: {e}"))
            })?;
            let status = env
                .call_static_method(
                    bridge,
                    "installApk",
                    "(Landroid/content/Context;Ljava/lang/String;)I",
                    &[JValue::Object(app_ctx), JValue::Object(&j_path)],
                )
                .map_err(|e| {
                    clear_exception(env);
                    KeystoreError::Fatal(format!("调用系统 APK 安装器失败: {e}"))
                })?
                .i()
                .map_err(|e| {
                    clear_exception(env);
                    KeystoreError::Fatal(format!("解析 APK 安装器返回值失败: {e}"))
                })?;
            match status {
                INSTALL_LAUNCHED => Ok(()),
                INSTALL_NEEDS_PERMISSION => Err(KeystoreError::Fatal(
                    "已打开系统「安装未知应用」权限页，请允许「密鸽」安装应用后返回再次点击「立即安装」"
                        .into(),
                )),
                _ => Err(KeystoreError::Fatal("未能调起系统 APK 安装器".into())),
            }
        })
        .map_err(|e| match e {
            KeystoreError::Fatal(m) | KeystoreError::Unavailable(m) => m,
            KeystoreError::NotFound => "Android 桥接不可用".into(),
        })
    }
}

#[cfg(target_os = "android")]
pub fn android_install_apk(apk_path: &Path) -> Result<(), String> {
    android::install_apk(apk_path)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::path::Path;

    use keyring::{Entry, Error as KeyringError};
    use zeroize::Zeroizing;

    use super::{slot_account_name, KeystoreBackendKind, KeystoreError, SEAL_KEY_LEN};

    pub struct SecretServiceBackend {
        service: String,
    }

    impl SecretServiceBackend {
        pub fn new(service: &str) -> Self {
            Self {
                service: service.to_string(),
            }
        }

        fn run_isolated<T, F>(f: F) -> Result<T, KeystoreError>
        where
            T: Send + 'static,
            F: FnOnce() -> Result<T, KeystoreError> + Send + 'static,
        {
            // Isolate keyring's internal async-io block_on from any caller async executor.
            std::thread::spawn(f)
                .join()
                .map_err(|_| {
                    KeystoreError::Unavailable("Linux Secret Service 线程异常终止".into())
                })?
        }

        pub fn get(
            &self,
            _app_dir: &Path,
            profile_id: &str,
        ) -> Result<(Zeroizing<[u8; SEAL_KEY_LEN]>, KeystoreBackendKind), KeystoreError> {
            let service = self.service.clone();
            let account = slot_account_name(profile_id).map_err(KeystoreError::Fatal)?;
            Self::run_isolated(move || {
                let entry = Entry::new(&service, &account).map_err(|e| {
                    KeystoreError::Unavailable(format!("连接 Linux Secret Service 失败: {e}"))
                })?;
                match entry.get_password() {
                    Ok(b64) => {
                        let b64 = Zeroizing::new(b64);
                        let raw = Zeroizing::new(
                            pigeon_core::pgp::decode_strict_b64_bounded(
                                &b64,
                                "linux secret service seal key",
                                64,
                            )
                            .map_err(|e| {
                                KeystoreError::Fatal(format!(
                                    "Linux Secret Service 密钥格式损坏: {e}"
                                ))
                            })?,
                        );
                        if raw.len() != SEAL_KEY_LEN {
                            return Err(KeystoreError::Fatal(format!(
                                "Linux Secret Service 密钥长度异常: {}",
                                raw.len()
                            )));
                        }
                        let mut key = Zeroizing::new([0u8; SEAL_KEY_LEN]);
                        key.copy_from_slice(&raw);
                        Ok((key, KeystoreBackendKind::LinuxSecretService))
                    }
                    Err(KeyringError::NoEntry) => Err(KeystoreError::NotFound),
                    // P2-4: Integrity anomalies MUST fail closed instead of falling back.
                    Err(KeyringError::BadEncoding(bytes)) => Err(KeystoreError::Fatal(format!(
                        "Linux Secret Service 密钥编码损坏（{} 字节）",
                        bytes.len()
                    ))),
                    Err(KeyringError::Ambiguous(items)) => Err(KeystoreError::Fatal(format!(
                        "Linux Secret Service 存在重复密钥条目: {} 项",
                        items.len()
                    ))),
                    Err(e) => Err(KeystoreError::Unavailable(format!(
                        "Linux Secret Service 不可用: {e}"
                    ))),
                }
            })
        }

        pub fn put(
            &self,
            _app_dir: &Path,
            profile_id: &str,
            key: &[u8; SEAL_KEY_LEN],
        ) -> Result<KeystoreBackendKind, KeystoreError> {
            let service = self.service.clone();
            let account = slot_account_name(profile_id).map_err(KeystoreError::Fatal)?;
            let encoded = Zeroizing::new(pigeon_core::pgp::encode_b64(key));
            Self::run_isolated(move || {
                let entry = Entry::new(&service, &account).map_err(|e| {
                    KeystoreError::Unavailable(format!("连接 Linux Secret Service 失败: {e}"))
                })?;
                entry.set_password(&encoded).map_err(|e| {
                    KeystoreError::Unavailable(format!("写入 Linux Secret Service 失败: {e}"))
                })?;
                Ok(KeystoreBackendKind::LinuxSecretService)
            })
        }

        pub fn delete(
            &self,
            _app_dir: &Path,
            profile_id: &str,
            was_os_keystore_backed: bool,
        ) -> Result<(), String> {
            let service = self.service.clone();
            let account = slot_account_name(profile_id)?;
            if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
                return if was_os_keystore_backed {
                    Err("移除 Linux Secret Service 密钥槽位失败：缺少 D-Bus 会话总线".into())
                } else {
                    Ok(())
                };
            }
            std::thread::spawn(move || {
                let entry = match Entry::new(&service, &account) {
                    Ok(e) => e,
                    Err(e) => {
                        return if was_os_keystore_backed {
                            Err(format!("连接 Linux Secret Service 失败: {e}"))
                        } else {
                            Ok(())
                        };
                    }
                };
                match entry.delete_credential() {
                    Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
                    // P1-3: On fallback profiles without Secret Service daemon, suppress
                    // NoStorageAccess / PlatformFailure; on active OS-keystore-backed profiles,
                    // propagate locked/auth/platform failures loudly!
                    Err(KeyringError::NoStorageAccess(e)) => {
                        if was_os_keystore_backed {
                            Err(format!(
                                "移除 Linux Secret Service 密钥槽位失败（密钥环已锁定或拒绝访问）: {e}"
                            ))
                        } else {
                            Ok(())
                        }
                    }
                    Err(KeyringError::PlatformFailure(e)) => {
                        if was_os_keystore_backed {
                            Err(format!("移除 Linux Secret Service 密钥槽位失败: {e}"))
                        } else {
                            Ok(())
                        }
                    }
                    Err(e) => Err(format!("移除 Linux Secret Service 密钥槽位失败: {e}")),
                }
            })
            .join()
            .map_err(|_| "移除 Linux Secret Service 密钥槽位线程异常终止".to_string())?
        }
    }
}

#[cfg(test)]
pub mod test_support {
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use zeroize::Zeroizing;

    use super::{KeystoreBackendKind, KeystoreError, SealKeyBackend, SEAL_KEY_LEN};

    #[derive(Clone, Default)]
    pub struct MockKeystoreState {
        pub slots: HashMap<String, [u8; SEAL_KEY_LEN]>,
        pub unavailable: bool,
        pub tamper_next_read_xor: u8,
        pub fail_put: bool,
        pub fatal_put_msg: Option<String>,
        pub delete_locked: bool,
        pub delete_absent_daemon: bool,
        pub delete_calls: Vec<(String, bool)>,
        pub put_calls: usize,
        pub get_calls: usize,
    }

    #[derive(Clone)]
    pub struct MockKeystoreBackend {
        pub kind: KeystoreBackendKind,
        pub state: Arc<Mutex<MockKeystoreState>>,
    }

    impl MockKeystoreBackend {
        pub fn new(kind: KeystoreBackendKind) -> Self {
            Self {
                kind,
                state: Arc::new(Mutex::new(MockKeystoreState::default())),
            }
        }

        pub fn snapshot_slots(&self) -> HashMap<String, [u8; SEAL_KEY_LEN]> {
            self.state.lock().unwrap().slots.clone()
        }

        pub fn set_slot(&self, profile_id: &str, key: [u8; SEAL_KEY_LEN]) {
            self.state
                .lock()
                .unwrap()
                .slots
                .insert(profile_id.to_string(), key);
        }

        pub fn set_unavailable(&self, unavailable: bool) {
            self.state.lock().unwrap().unavailable = unavailable;
        }

        pub fn set_tamper_next_read_xor(&self, mask: u8) {
            self.state.lock().unwrap().tamper_next_read_xor = mask;
        }

        pub fn set_fail_put(&self, fail: bool) {
            self.state.lock().unwrap().fail_put = fail;
        }

        pub fn set_fatal_put(&self, msg: Option<String>) {
            self.state.lock().unwrap().fatal_put_msg = msg;
        }

        pub fn set_delete_locked(&self, locked: bool) {
            self.state.lock().unwrap().delete_locked = locked;
        }

        pub fn set_delete_absent_daemon(&self, absent: bool) {
            self.state.lock().unwrap().delete_absent_daemon = absent;
        }

        pub fn delete_calls(&self) -> Vec<String> {
            self.state
                .lock()
                .unwrap()
                .delete_calls
                .iter()
                .map(|(id, _)| id.clone())
                .collect()
        }

        pub fn delete_calls_with_flags(&self) -> Vec<(String, bool)> {
            self.state.lock().unwrap().delete_calls.clone()
        }
    }

    impl SealKeyBackend for MockKeystoreBackend {
        fn get(
            &self,
            _app_dir: &Path,
            profile_id: &str,
        ) -> Result<(Zeroizing<[u8; SEAL_KEY_LEN]>, KeystoreBackendKind), KeystoreError> {
            let mut st = self.state.lock().unwrap();
            st.get_calls += 1;
            if st.unavailable {
                return Err(KeystoreError::Unavailable("mock keystore unavailable".into()));
            }
            let Some(mut key) = st.slots.get(profile_id).copied() else {
                return Err(KeystoreError::NotFound);
            };
            if st.tamper_next_read_xor != 0 {
                key[0] ^= st.tamper_next_read_xor;
                st.tamper_next_read_xor = 0;
            }
            Ok((Zeroizing::new(key), self.kind))
        }

        fn put(
            &self,
            _app_dir: &Path,
            profile_id: &str,
            key: &[u8; SEAL_KEY_LEN],
        ) -> Result<KeystoreBackendKind, KeystoreError> {
            let mut st = self.state.lock().unwrap();
            st.put_calls += 1;
            if let Some(msg) = st.fatal_put_msg.clone() {
                return Err(KeystoreError::Fatal(msg));
            }
            if st.unavailable {
                return Err(KeystoreError::Unavailable("mock keystore unavailable".into()));
            }
            if st.fail_put {
                return Err(KeystoreError::Unavailable("mock keystore put failure".into()));
            }
            st.slots.insert(profile_id.to_string(), *key);
            Ok(self.kind)
        }

        fn delete(
            &self,
            _app_dir: &Path,
            profile_id: &str,
            was_os_keystore_backed: bool,
        ) -> Result<(), String> {
            let mut st = self.state.lock().unwrap();
            st.delete_calls
                .push((profile_id.to_string(), was_os_keystore_backed));
            if st.delete_locked {
                if was_os_keystore_backed {
                    return Err("mock keystore locked during delete".into());
                }
                // Match real locked Apple/Linux keystores: suppressed call does NOT erase the locked slot!
                return Ok(());
            }
            if st.delete_absent_daemon && !was_os_keystore_backed {
                return Ok(());
            }
            st.slots.remove(profile_id);
            Ok(())
        }

        fn default_backend_kind(&self) -> KeystoreBackendKind {
            self.kind
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::MockKeystoreBackend;
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-vault-ks-{tag}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn fresh_profile_stores_only_in_keystore_without_plaintext_file() {
        let dir = temp_dir("fresh");
        let mock = MockKeystoreBackend::new(KeystoreBackendKind::MacosKeychain);
        let mgr = VaultKeystoreManager::new(Arc::new(mock.clone()));

        assert_eq!(
            mgr.probe_or_migrate_backend_kind(&dir, "default"),
            KeystoreBackendKind::MacosKeychain
        );
        let (key, kind) = mgr.load_or_create_seal_key(&dir, "default").unwrap();
        assert_eq!(kind, KeystoreBackendKind::MacosKeychain);
        assert!(kind.is_hardware_or_os_keystore());
        assert!(!legacy_seal_key_path(&dir).exists());
        assert_eq!(mock.snapshot_slots().get("default").copied(), Some(*key));

        let (loaded, loaded_kind) = mgr.load_existing_seal_key(&dir, "default").unwrap().unwrap();
        assert_eq!(loaded_kind, KeystoreBackendKind::MacosKeychain);
        assert!(ct_eq_32(&key, &loaded));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_seal_key_migrates_atomically_and_shreds_disk_copy_after_readback() {
        let dir = temp_dir("migrate-ok");
        let legacy_key = [0x42u8; SEAL_KEY_LEN];
        write_legacy_file_key_atomic(&dir, &legacy_key).unwrap();
        assert!(legacy_seal_key_path(&dir).exists());

        let mock = MockKeystoreBackend::new(KeystoreBackendKind::IosKeychain);
        let mgr = VaultKeystoreManager::new(Arc::new(mock.clone()));

        let (loaded, kind) = mgr.load_existing_seal_key(&dir, "default").unwrap().unwrap();
        assert_eq!(kind, KeystoreBackendKind::IosKeychain);
        assert!(ct_eq_32(&loaded, &legacy_key));
        assert!(
            !legacy_seal_key_path(&dir).exists(),
            "legacy file must be shredded after read-back"
        );
        assert!(!dir.join(VAULT_SEAL_SHREDDING_FILE).exists());
        assert_eq!(
            mock.snapshot_slots().get("default").copied(),
            Some(legacy_key)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_readback_aborts_migration_and_preserves_legacy_file_zero_loss() {
        let dir = temp_dir("migrate-tamper");
        let legacy_key = [0x7Au8; SEAL_KEY_LEN];
        write_legacy_file_key_atomic(&dir, &legacy_key).unwrap();

        let mock = MockKeystoreBackend::new(KeystoreBackendKind::AndroidKeystoreStrongBox);
        mock.set_tamper_next_read_xor(0xFF);
        let mgr = VaultKeystoreManager::new(Arc::new(mock.clone()));

        let (loaded, kind) = mgr.load_existing_seal_key(&dir, "default").unwrap().unwrap();
        assert_eq!(kind, KeystoreBackendKind::FileFallback0600);
        assert!(ct_eq_32(&loaded, &legacy_key));
        assert!(
            legacy_seal_key_path(&dir).exists(),
            "legacy .vault_seal.key MUST survive failed read-back"
        );
        assert_eq!(std::fs::read(legacy_seal_key_path(&dir)).unwrap(), legacy_key);
        assert!(
            !mock.snapshot_slots().contains_key("default"),
            "partial keystore slot must be rolled back"
        );
        assert_eq!(mock.delete_calls(), vec!["default".to_string()]);

        // Put failure during migration must also preserve legacy .vault_seal.key untouched
        mock.set_fail_put(true);
        let (loaded2, kind2) = mgr.load_existing_seal_key(&dir, "default").unwrap().unwrap();
        assert_eq!(kind2, KeystoreBackendKind::FileFallback0600);
        assert!(ct_eq_32(&loaded2, &legacy_key));
        assert!(legacy_seal_key_path(&dir).exists());

        // P2-2: Fatal put error MUST propagate fail-closed without fallback or deleting symlink!
        mock.set_fail_put(false);
        mock.set_fatal_put(Some("symlink fatal put failure".into()));
        let fatal_err = mgr.load_existing_seal_key(&dir, "default").unwrap_err();
        assert!(fatal_err.contains("symlink fatal put failure"));
        assert!(legacy_seal_key_path(&dir).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unavailable_keystore_honestly_falls_back_to_0600_file_for_new_and_legacy_profiles() {
        let dir = temp_dir("unavailable");
        let mock = MockKeystoreBackend::new(KeystoreBackendKind::LinuxSecretService);
        mock.set_unavailable(true);
        let mgr = VaultKeystoreManager::new(Arc::new(mock.clone()));

        // P1-1: Existing sealed records or wrapped blob MUST fail closed instead of minting K2
        let sealed_err = mgr
            .load_or_create_seal_key_guarded(&dir, "default", true)
            .unwrap_err();
        assert!(sealed_err.contains("暂时不可用"));
        assert!(!legacy_seal_key_path(&dir).exists());

        std::fs::write(dir.join(VAULT_SEAL_ANDROID_FILE), [2u8; ANDROID_BLOB_LEN]).unwrap();
        let blob_err = mgr
            .load_or_create_seal_key_guarded(&dir, "default", false)
            .unwrap_err();
        assert!(blob_err.contains("暂时不可用"));
        assert!(!legacy_seal_key_path(&dir).exists());
        std::fs::remove_file(dir.join(VAULT_SEAL_ANDROID_FILE)).unwrap();

        assert_eq!(
            mgr.probe_or_migrate_backend_kind(&dir, "default"),
            KeystoreBackendKind::FileFallback0600
        );
        let (created, kind) = mgr.load_or_create_seal_key(&dir, "default").unwrap();
        assert_eq!(kind, KeystoreBackendKind::FileFallback0600);
        assert!(legacy_seal_key_path(&dir).exists());
        assert!(has_non_zero_legacy_seal_file(&dir));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(legacy_seal_key_path(&dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Subsequent read with keystore still unavailable succeeds cleanly
        let (loaded, loaded_kind) = mgr.load_existing_seal_key(&dir, "default").unwrap().unwrap();
        assert_eq!(loaded_kind, KeystoreBackendKind::FileFallback0600);
        assert!(ct_eq_32(&created, &loaded));

        // Once Secret Service becomes available later, it seamlessly migrates!
        mock.set_unavailable(false);
        let (migrated, migrated_kind) = mgr.load_existing_seal_key(&dir, "default").unwrap().unwrap();
        assert_eq!(migrated_kind, KeystoreBackendKind::LinuxSecretService);
        assert!(ct_eq_32(&created, &migrated));
        assert!(!legacy_seal_key_path(&dir).exists());
        assert!(!has_non_zero_legacy_seal_file(&dir));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_2_rename_first_shred_survives_readonly_dir_and_all_zero_interrupted_shred() {
        let dir = temp_dir("p1-2-shred");
        let legacy_key = [0x61u8; SEAL_KEY_LEN];
        write_legacy_file_key_atomic(&dir, &legacy_key).unwrap();

        let mock = MockKeystoreBackend::new(KeystoreBackendKind::MacosKeychain);
        let mgr = VaultKeystoreManager::new(Arc::new(mock.clone()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if unsafe { libc::geteuid() } != 0 {
                // Make parent dir read-only so rename fails — original valid 32-byte key MUST survive intact!
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
                let (loaded, kind) = mgr.load_existing_seal_key(&dir, "default").unwrap().unwrap();
                assert_eq!(kind, KeystoreBackendKind::MacosKeychain);
                assert!(ct_eq_32(&loaded, &legacy_key));
                assert_eq!(std::fs::read(legacy_seal_key_path(&dir)).unwrap(), legacy_key);

                // Restore permissions: next load cleanly renames & shreds legacy file!
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
                let (loaded2, kind2) =
                    mgr.load_existing_seal_key(&dir, "default").unwrap().unwrap();
                assert_eq!(kind2, KeystoreBackendKind::MacosKeychain);
                assert!(ct_eq_32(&loaded2, &legacy_key));
                assert!(!legacy_seal_key_path(&dir).exists());
            }
        }

        // Simulate interrupted prior shred leaving all-zero [0u8; 32] `.vault_seal.key` on disk
        mock.set_slot("default", legacy_key);
        write_legacy_file_key_atomic(&dir, &[0u8; SEAL_KEY_LEN]).unwrap();
        assert!(!has_non_zero_legacy_seal_file(&dir));
        let (recovered, kind3) = mgr.load_existing_seal_key(&dir, "default").unwrap().unwrap();
        assert_eq!(kind3, KeystoreBackendKind::MacosKeychain);
        assert!(ct_eq_32(&recovered, &legacy_key));
        assert!(!legacy_seal_key_path(&dir).exists());

        // Stale `.vault_seal.key.shredding` is swept cleanly on probe
        std::fs::write(dir.join(VAULT_SEAL_SHREDDING_FILE), [0x11u8; SEAL_KEY_LEN]).unwrap();
        assert_eq!(
            mgr.probe_or_migrate_backend_kind(&dir, "default"),
            KeystoreBackendKind::MacosKeychain
        );
        assert!(!dir.join(VAULT_SEAL_SHREDDING_FILE).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_3_delete_propagates_locked_os_keystore_and_allows_fallback_when_daemon_absent() {
        let dir = temp_dir("p1-3-delete");
        let mock = MockKeystoreBackend::new(KeystoreBackendKind::LinuxSecretService);
        let mgr = VaultKeystoreManager::new(Arc::new(mock.clone()));

        // Fallback profile with absent daemon deletes local file cleanly with Ok(())
        write_legacy_file_key_atomic(&dir, &[0x22u8; SEAL_KEY_LEN]).unwrap();
        mock.set_delete_absent_daemon(true);
        mock.set_delete_locked(true);
        mgr.delete_seal_key(&dir, "default", false).unwrap();
        assert!(!legacy_seal_key_path(&dir).exists());

        // OS-keystore-backed profile with locked keystore MUST return Err instead of swallowing
        mock.set_slot("default", [0x88u8; SEAL_KEY_LEN]);
        let err = mgr.delete_seal_key(&dir, "default", true).unwrap_err();
        assert!(err.contains("locked"), "unexpected error: {err}");
        assert!(mock.snapshot_slots().contains_key("default"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crash_recovery_cleans_matching_legacy_file_and_fails_closed_on_conflict() {
        let dir = temp_dir("crash-recovery");
        let key = [0x33u8; SEAL_KEY_LEN];
        write_legacy_file_key_atomic(&dir, &key).unwrap();

        let mock = MockKeystoreBackend::new(KeystoreBackendKind::WindowsDpapi);
        mock.set_slot("default", key);
        let mgr = VaultKeystoreManager::new(Arc::new(mock.clone()));

        let (loaded, kind) = mgr.load_existing_seal_key(&dir, "default").unwrap().unwrap();
        assert_eq!(kind, KeystoreBackendKind::WindowsDpapi);
        assert!(ct_eq_32(&loaded, &key));
        assert!(!legacy_seal_key_path(&dir).exists());

        // Conflicting legacy file MUST fail closed!
        write_legacy_file_key_atomic(&dir, &[0x99u8; SEAL_KEY_LEN]).unwrap();
        let err = mgr.load_existing_seal_key(&dir, "default").unwrap_err();
        assert!(err.contains("冲突"), "unexpected error: {err}");
        assert!(
            legacy_seal_key_path(&dir).exists(),
            "conflicting file must not be destroyed"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_symlinks_for_legacy_and_wrapped_blob_files() {
        let dir = temp_dir("symlinks");
        let victim = dir.join("victim.bin");
        std::fs::write(&victim, [0x55u8; SEAL_KEY_LEN]).unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&victim, legacy_seal_key_path(&dir)).unwrap();
            let mock = MockKeystoreBackend::new(KeystoreBackendKind::MacosKeychain);
            let mgr = VaultKeystoreManager::new(Arc::new(mock));
            assert!(mgr.load_existing_seal_key(&dir, "default").is_err());
            assert!(mgr.load_or_create_seal_key(&dir, "default").is_err());
            // Victim must remain untouched
            assert_eq!(std::fs::read(&victim).unwrap(), [0x55u8; SEAL_KEY_LEN]);

            let dpapi_link = dir.join(VAULT_SEAL_DPAPI_FILE);
            let ks_link = dir.join(VAULT_SEAL_ANDROID_FILE);
            std::os::unix::fs::symlink(&victim, &dpapi_link).unwrap();
            std::os::unix::fs::symlink(&victim, &ks_link).unwrap();
            assert!(matches!(
                read_wrapped_blob_strict(&dpapi_link, "dpapi", 1024),
                Err(KeystoreError::Fatal(_))
            ));
            assert!(matches!(
                read_wrapped_blob_strict(&ks_link, "ks", ANDROID_BLOB_LEN as u64),
                Err(KeystoreError::Fatal(_))
            ));

            // delete_seal_key unlinks symlinks without wiping victim target
            mgr.delete_seal_key(&dir, "default", false).unwrap();
            assert!(std::fs::symlink_metadata(legacy_seal_key_path(&dir)).is_err());
            assert!(std::fs::symlink_metadata(&dpapi_link).is_err());
            assert!(std::fs::symlink_metadata(&ks_link).is_err());
            assert_eq!(std::fs::read(&victim).unwrap(), [0x55u8; SEAL_KEY_LEN]);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn android_blob_constants_match_spec() {
        assert_eq!(ANDROID_TAG_STRONGBOX, 1);
        assert_eq!(ANDROID_TAG_TEE, 2);
        assert_eq!(ANDROID_IV_LEN, 12);
        assert_eq!(ANDROID_CT_TAG_LEN, 48);
        assert_eq!(ANDROID_BLOB_LEN, 61);
        assert_eq!(slot_account_name("default").unwrap(), "profile:default");
        assert!(slot_account_name("../escape").is_err());
    }

    #[test]
    fn os_keystore_backend_constructs_and_reports_platform_kind() {
        let mgr = VaultKeystoreManager::os_default();
        let kind = mgr.backend.default_backend_kind();
        #[cfg(target_os = "macos")]
        assert_eq!(kind, KeystoreBackendKind::MacosKeychain);
        #[cfg(target_os = "ios")]
        assert_eq!(kind, KeystoreBackendKind::IosKeychain);
        #[cfg(target_os = "windows")]
        assert_eq!(kind, KeystoreBackendKind::WindowsDpapi);
        #[cfg(target_os = "android")]
        assert_eq!(kind, KeystoreBackendKind::AndroidKeystoreTee);
        #[cfg(target_os = "linux")]
        assert_eq!(kind, KeystoreBackendKind::LinuxSecretService);
        let _ = kind;
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_keychain_ephemeral_selftest_cleans_up_via_drop() {
        use super::apple::AppleKeychainBackend;

        let nonce = pigeon_core::pq::random_array::<6>().unwrap();
        let mut hex = String::with_capacity(12);
        for b in nonce.as_slice() {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let service = format!(
            "app.pigeon.desktop.vault_seal.selftest.{}.{hex}",
            std::process::id()
        );
        struct CleanupGuard {
            backend: AppleKeychainBackend,
            profile_id: String,
        }
        impl Drop for CleanupGuard {
            fn drop(&mut self) {
                let _ = self.backend.delete(Path::new("."), &self.profile_id, false);
            }
        }
        let guard = CleanupGuard {
            backend: AppleKeychainBackend::new(&service),
            profile_id: "default".to_string(),
        };
        let key = [0xA5u8; SEAL_KEY_LEN];
        match guard.backend.put(Path::new("."), "default", &key) {
            Ok(KeystoreBackendKind::MacosKeychain) => {
                let (got, kind) = guard.backend.get(Path::new("."), "default").unwrap();
                assert_eq!(kind, KeystoreBackendKind::MacosKeychain);
                assert!(ct_eq_32(&key, &got));
                guard.backend.delete(Path::new("."), "default", true).unwrap();
                assert!(matches!(
                    guard.backend.get(Path::new("."), "default"),
                    Err(KeystoreError::NotFound)
                ));
            }
            // Headless/locked CI environments without unlocked login keychain report Unavailable cleanly.
            Err(KeystoreError::Unavailable(_)) => {}
            other => panic!("unexpected macOS Keychain selftest result: {other:?}"),
        }
    }
}
