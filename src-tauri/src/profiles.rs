//! Multi-identity physical sandbox registry (`profiles.json`) with strict single-active
//! switching and zero-move backward compatibility for existing installs.
//!
//! Layout inside `app_data_dir()` (`root_dir`):
//! - `profiles.json` (non-sensitive metadata ONLY, `0600` on Unix, atomic write+sync+rename)
//! - `"default"` profile maps in-place to `root_dir` (`pigeon.db`, `attachments/`, `.vault_seal.key`)
//! - Additional profiles `<id>` map exclusively to `root_dir/profiles/<id>/` (`0700` on Unix)

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{db, mem_hardening};

pub const DEFAULT_PROFILE_ID: &str = "default";
pub const DEFAULT_PROFILE_LABEL: &str = "默认身份";
pub const MAX_PROFILES: usize = 16;
pub const MAX_PROFILE_LABEL_CHARS: usize = 64;
pub const PROFILES_REGISTRY_FILE: &str = "profiles.json";
pub const PROFILES_DIR_NAME: &str = "profiles";
pub const MAX_REGISTRY_FILE_BYTES: u64 = 64 * 1024;
const PROFILES_SCHEMA_VERSION: u32 = 1;

/// Non-sensitive summary metadata of a local identity profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSummary {
    pub id: String,
    pub label: String,
    pub fingerprint_prefix: Option<String>,
    pub created_at: i64,
    pub last_used_at: i64,
}

/// Snapshot returned by `profile_list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileRegistrySnapshot {
    pub active_profile_id: String,
    pub profiles: Vec<ProfileSummary>,
}

/// Result returned by `profile_switch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSwitchResult {
    pub active_profile_id: String,
    pub profiles: Vec<ProfileSummary>,
    pub lock_gen: u64,
}

/// Result returned by `profile_delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileDeleteResult {
    pub active_profile_id: String,
    pub profiles: Vec<ProfileSummary>,
    pub lock_gen: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileRegistryFile {
    pub v: u32,
    pub active_profile_id: String,
    pub profiles: Vec<ProfileSummary>,
}

/// Strictly validate a profile identifier against `^[a-z0-9][a-z0-9_-]{0,47}$`.
/// Rejects path traversal (`..`), separators (`/`, `\`), whitespace, uppercase, empty, and >48 chars.
pub fn validate_profile_id(id: &str) -> Result<(), String> {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 48 {
        return Err("身份档案 ID 长度无效（需 1–48 位小写字母、数字、下划线或连字符）".into());
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err("身份档案 ID 必须以小写字母或数字开头".into());
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err("身份档案 ID 包含非法字符".into());
    }
    Ok(())
}

pub fn sanitize_profile_label(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return fallback.to_string();
    }
    trimmed.chars().take(MAX_PROFILE_LABEL_CHARS).collect()
}

pub fn sanitize_fingerprint_prefix(raw: &str) -> Option<String> {
    let hex_only: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(16)
        .collect::<String>()
        .to_ascii_lowercase();
    if hex_only.is_empty() {
        None
    } else {
        Some(hex_only)
    }
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Resolve the isolated filesystem directory for `profile_id` inside `root_dir`.
///
/// - `"default"` maps in-place to `root_dir` (zero file moves for existing installs).
/// - Every other valid `profile_id` maps exclusively to `root_dir/profiles/<profile_id>`.
pub fn profile_dir(root_dir: &Path, profile_id: &str) -> Result<PathBuf, String> {
    validate_profile_id(profile_id)?;
    if profile_id == DEFAULT_PROFILE_ID {
        Ok(root_dir.to_path_buf())
    } else {
        Ok(root_dir.join(PROFILES_DIR_NAME).join(profile_id))
    }
}

pub fn registry_path(root_dir: &Path) -> PathBuf {
    root_dir.join(PROFILES_REGISTRY_FILE)
}

/// Reject `path` if it exists as a symlink (`symlink_metadata`).
pub fn reject_symlink(path: &Path, label: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("安全校验失败：{label}禁止使用符号链接"))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("检查{label}元数据失败: {e}")),
    }
}

/// Reject symlinks on SQLite database files (`pigeon.db`, `-wal`, `-shm`) inside `dir`.
pub fn reject_sqlite_symlinks(dir: &Path) -> Result<(), String> {
    for name in ["pigeon.db", "pigeon.db-wal", "pigeon.db-shm"] {
        let p = dir.join(name);
        match std::fs::symlink_metadata(&p) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err(format!("安全校验失败：数据库文件 {name} 路径类型非法（禁止符号链接或目录）"));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("检查数据库文件 {name} 元数据失败: {e}")),
        }
    }
    Ok(())
}

/// Ensure the profile directory (and `profiles/` parent for non-default profiles) exists with
/// owner-only `0700` permissions, symlink rejection, and Apple backup exclusion.
///
/// Returns `(dir, dir_backup_excluded)` where `dir_backup_excluded` reflects ONLY this profile's
/// own directory (never latched from prior profiles).
pub fn ensure_profile_dir(root_dir: &Path, profile_id: &str) -> Result<(PathBuf, bool), String> {
    validate_profile_id(profile_id)?;
    reject_symlink(root_dir, "应用数据根目录")?;
    std::fs::create_dir_all(root_dir).map_err(|e| format!("创建应用数据根目录失败: {e}"))?;
    reject_symlink(root_dir, "应用数据根目录")?;
    mem_hardening::harden_dir_permissions(root_dir)?;
    let _ = mem_hardening::apply_ios_file_protection_complete(root_dir);
    let root_excl = mem_hardening::exclude_path_from_backup(root_dir);
    if profile_id == DEFAULT_PROFILE_ID {
        reject_sqlite_symlinks(root_dir)?;
        let att_dir = root_dir.join("attachments");
        if att_dir.exists() {
            let _ = mem_hardening::apply_ios_file_protection_complete(&att_dir);
        }
        return Ok((root_dir.to_path_buf(), root_excl));
    }
    let profiles_root = root_dir.join(PROFILES_DIR_NAME);
    reject_symlink(&profiles_root, "多身份根目录")?;
    std::fs::create_dir_all(&profiles_root).map_err(|e| format!("创建多身份根目录失败: {e}"))?;
    let profiles_root_meta = std::fs::symlink_metadata(&profiles_root)
        .map_err(|e| format!("检查多身份根目录失败: {e}"))?;
    if profiles_root_meta.file_type().is_symlink() || !profiles_root_meta.file_type().is_dir() {
        return Err("安全校验失败：多身份根目录路径类型非法（禁止符号链接或非目录）".into());
    }
    mem_hardening::harden_dir_permissions(&profiles_root)?;
    let _ = mem_hardening::apply_ios_file_protection_complete(&profiles_root);
    let _ = mem_hardening::exclude_path_from_backup(&profiles_root);

    let dir = profiles_root.join(profile_id);
    reject_symlink(&dir, "身份档案目录")?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建身份档案目录失败: {e}"))?;
    let dir_meta =
        std::fs::symlink_metadata(&dir).map_err(|e| format!("检查身份档案目录失败: {e}"))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err("安全校验失败：身份档案目录路径类型非法（禁止符号链接或非目录）".into());
    }
    mem_hardening::harden_dir_permissions(&dir)?;
    let _ = mem_hardening::apply_ios_file_protection_complete(&dir);
    reject_sqlite_symlinks(&dir)?;
    let att_dir = dir.join("attachments");
    if att_dir.exists() {
        let _ = mem_hardening::apply_ios_file_protection_complete(&att_dir);
    }
    let dir_excl = mem_hardening::exclude_path_from_backup(&dir);
    Ok((dir, dir_excl))
}

fn validate_registry(reg: &ProfileRegistryFile) -> Result<(), String> {
    if reg.v != PROFILES_SCHEMA_VERSION {
        return Err(format!("不支持的身份档案索引版本: {}", reg.v));
    }
    if reg.profiles.is_empty() {
        return Err("身份档案索引不能为空".into());
    }
    if reg.profiles.len() > MAX_PROFILES {
        return Err("身份档案数量超出上限".into());
    }
    validate_profile_id(&reg.active_profile_id)?;
    let mut seen = std::collections::HashSet::with_capacity(reg.profiles.len());
    for p in &reg.profiles {
        validate_profile_id(&p.id)?;
        if !seen.insert(p.id.as_str()) {
            return Err(format!("身份档案索引包含重复 ID: {}", p.id));
        }
    }
    if !seen.contains(reg.active_profile_id.as_str()) {
        return Err("当前激活档案 ID 不存在于档案索引中".into());
    }
    Ok(())
}

/// Atomically persist `profiles.json` (temp file + `0600` + `sync_all` + atomic rename).
pub fn save_registry(root_dir: &Path, reg: &ProfileRegistryFile) -> Result<(), String> {
    validate_registry(reg)?;
    reject_symlink(root_dir, "应用数据根目录")?;
    std::fs::create_dir_all(root_dir).map_err(|e| format!("创建应用数据根目录失败: {e}"))?;
    mem_hardening::harden_dir_permissions(root_dir)?;
    let dest = registry_path(root_dir);
    reject_symlink(&dest, "身份档案索引")?;
    let temp = db::make_atomic_temp_path(&dest)?;
    let payload =
        serde_json::to_string_pretty(reg).map_err(|e| format!("序列化身份档案索引失败: {e}"))?;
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
            .map_err(|e| format!("创建临时身份档案索引失败: {e}"))?;
        mem_hardening::harden_file_permissions(&temp)?;
        file.write_all(payload.as_bytes())
            .map_err(|e| format!("写入身份档案索引失败: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("同步身份档案索引失败: {e}"))?;
        db::commit_atomic_temp(&temp, &dest)?;
        mem_hardening::harden_file_permissions(&dest)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    write_res
}

/// Unlink a symlink path without following its target (supporting directory symlinks on Windows).
pub fn unlink_symlink(path: &Path, label: &str) -> Result<(), String> {
    std::fs::remove_file(path)
        .or_else(|_| std::fs::remove_dir(path))
        .map_err(|e| format!("移除异常符号链接{label}失败: {e}"))
}

fn read_existing_default_identity_meta(root_dir: &Path) -> Result<(String, Option<String>), String> {
    reject_symlink(root_dir, "应用数据根目录")?;
    reject_sqlite_symlinks(root_dir)?;
    let db_path = root_dir.join("pigeon.db");
    match std::fs::symlink_metadata(&db_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err("安全校验失败：数据库文件 pigeon.db 路径类型非法（禁止符号链接或目录）".into());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((DEFAULT_PROFILE_LABEL.to_string(), None));
        }
        Err(e) => return Err(format!("检查数据库文件 pigeon.db 元数据失败: {e}")),
    }
    let Ok(conn) = db::open(&db_path) else {
        return Ok((DEFAULT_PROFILE_LABEL.to_string(), None));
    };
    match db::identity_get(&conn) {
        Ok(Some(id)) => {
            let label = sanitize_profile_label(&id.name, DEFAULT_PROFILE_LABEL);
            let fp = sanitize_fingerprint_prefix(&id.fingerprint);
            Ok((label, fp))
        }
        _ => Ok((DEFAULT_PROFILE_LABEL.to_string(), None)),
    }
}

/// Load `profiles.json` or lazily synthesize a `"default"` profile entry on first startup,
/// seeding its label and fingerprint prefix from any pre-existing `pigeon.db` identity.
pub fn load_or_init_registry(root_dir: &Path) -> Result<ProfileRegistryFile, String> {
    reject_symlink(root_dir, "应用数据根目录")?;
    let path = registry_path(root_dir);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err("身份档案索引路径类型非法（禁止符号链接或目录）".into());
            }
            if meta.len() > MAX_REGISTRY_FILE_BYTES {
                return Err(format!(
                    "身份档案索引文件超过安全体积上限（最大 {MAX_REGISTRY_FILE_BYTES} 字节）"
                ));
            }
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("读取身份档案索引失败: {e}"))?;
            let reg: ProfileRegistryFile = serde_json::from_str(&raw)
                .map_err(|e| format!("解析身份档案索引 JSON 失败: {e}"))?;
            validate_registry(&reg)?;
            Ok(reg)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            reject_sqlite_symlinks(root_dir)?;
            let ts = now_ms();
            let (label, fp) = read_existing_default_identity_meta(root_dir)?;
            let reg = ProfileRegistryFile {
                v: PROFILES_SCHEMA_VERSION,
                active_profile_id: DEFAULT_PROFILE_ID.to_string(),
                profiles: vec![ProfileSummary {
                    id: DEFAULT_PROFILE_ID.to_string(),
                    label,
                    fingerprint_prefix: fp,
                    created_at: ts,
                    last_used_at: ts,
                }],
            };
            save_registry(root_dir, &reg)?;
            Ok(reg)
        }
        Err(e) => Err(format!("检查身份档案索引失败: {e}")),
    }
}

/// Generate a fresh collision-free profile ID `p_<12 hex>` and create its isolated directory.
pub fn create_profile(
    root_dir: &Path,
    label: Option<&str>,
) -> Result<(ProfileRegistryFile, ProfileSummary), String> {
    let mut reg = load_or_init_registry(root_dir)?;
    if reg.profiles.len() >= MAX_PROFILES {
        return Err(format!("最多支持同时保存 {MAX_PROFILES} 个本地身份档案"));
    }
    let mut id = String::new();
    for _ in 0..8 {
        let rand_bytes = pigeon_core::pq::random_array::<6>().map_err(|e| e.to_string())?;
        let mut suffix = String::with_capacity(12);
        for b in rand_bytes.as_slice() {
            use std::fmt::Write as _;
            let _ = write!(&mut suffix, "{b:02x}");
        }
        let candidate = format!("p_{suffix}");
        if !reg.profiles.iter().any(|p| p.id == candidate) {
            id = candidate;
            break;
        }
    }
    if id.is_empty() {
        return Err("无法分配唯一的身份档案 ID".into());
    }
    validate_profile_id(&id)?;
    let _ = ensure_profile_dir(root_dir, &id)?;
    let ts = now_ms();
    let fallback = format!("身份 {}", reg.profiles.len() + 1);
    let summary = ProfileSummary {
        id,
        label: sanitize_profile_label(label.unwrap_or(""), &fallback),
        fingerprint_prefix: None,
        created_at: ts,
        last_used_at: ts,
    };
    reg.profiles.push(summary.clone());
    save_registry(root_dir, &reg)?;
    Ok((reg, summary))
}

/// Update non-sensitive metadata (`label` and/or `fingerprint_prefix`) for an existing profile.
///
/// - `label`: `Some(s)` trims and updates if non-empty.
/// - `fingerprint_prefix`: `None` keeps unchanged; `Some("")` clears to `None`; `Some(hex)` updates.
pub fn update_profile_meta(
    root_dir: &Path,
    profile_id: &str,
    label: Option<&str>,
    fingerprint_prefix: Option<&str>,
) -> Result<ProfileSummary, String> {
    validate_profile_id(profile_id)?;
    let mut reg = load_or_init_registry(root_dir)?;
    let Some(entry) = reg.profiles.iter_mut().find(|p| p.id == profile_id) else {
        return Err(format!("身份档案不存在: {profile_id}"));
    };
    if let Some(raw_label) = label {
        let trimmed = raw_label.trim();
        if !trimmed.is_empty() {
            entry.label = sanitize_profile_label(trimmed, &entry.label);
        }
    }
    if let Some(raw_fp) = fingerprint_prefix {
        entry.fingerprint_prefix = sanitize_fingerprint_prefix(raw_fp);
    }
    let updated = entry.clone();
    save_registry(root_dir, &reg)?;
    Ok(updated)
}

/// Safely overwrite and remove SQLite database files (`pigeon.db`, `-wal`, `-shm`) inside `dir`.
pub fn remove_sqlite_files(dir: &Path) -> Result<(), String> {
    let mut errs: Vec<String> = Vec::new();
    for name in ["pigeon.db", "pigeon.db-wal", "pigeon.db-shm"] {
        let p = dir.join(name);
        match std::fs::symlink_metadata(&p) {
            Ok(meta) => {
                if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&p) {
                        let zeros = vec![0u8; (meta.len() as usize).min(256 * 1024)];
                        if !zeros.is_empty() {
                            let _ = f.write_all(&zeros);
                            let _ = f.sync_all();
                        }
                    }
                    if let Err(e) = std::fs::remove_file(&p) {
                        errs.push(format!("移除 {name} 失败: {e}"));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => errs.push(format!("检查 {name} 元数据失败: {e}")),
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("；"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_id_validation_blocks_path_traversal_and_invalid_chars() {
        assert!(validate_profile_id("default").is_ok());
        assert!(validate_profile_id("p_0123456789ab").is_ok());
        assert!(validate_profile_id("work-2026_1").is_ok());
        assert!(validate_profile_id("a").is_ok());
        assert!(validate_profile_id(&"a".repeat(48)).is_ok());

        for bad in [
            "",
            "..",
            "../other",
            "a/b",
            "a\\b",
            "-leading-dash",
            "_leading_underscore",
            "UpperCase",
            "has space",
            "dot.name",
            &"a".repeat(49),
            "p\0null",
        ] {
            assert!(
                validate_profile_id(bad).is_err(),
                "expected invalid profile id: {bad:?}"
            );
        }
    }

    #[test]
    fn registry_lifecycle_and_directory_mapping() {
        let root = std::env::temp_dir().join(format!(
            "pigeon-profiles-unit-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();

        let reg0 = load_or_init_registry(&root).unwrap();
        assert_eq!(reg0.active_profile_id, DEFAULT_PROFILE_ID);
        assert_eq!(reg0.profiles.len(), 1);
        assert_eq!(profile_dir(&root, DEFAULT_PROFILE_ID).unwrap(), root);

        let (reg1, created) = create_profile(&root, Some("工作身份")).unwrap();
        assert_eq!(reg1.profiles.len(), 2);
        assert_eq!(created.label, "工作身份");
        assert!(created.id.starts_with("p_"));
        let p_dir = profile_dir(&root, &created.id).unwrap();
        assert_eq!(p_dir, root.join("profiles").join(&created.id));
        assert!(p_dir.is_dir());

        let updated = update_profile_meta(
            &root,
            &created.id,
            Some("工作身份·主"),
            Some("AABB CC DD 1122 3344"),
        )
        .unwrap();
        assert_eq!(updated.label, "工作身份·主");
        assert_eq!(
            updated.fingerprint_prefix.as_deref(),
            Some("aabbccdd11223344")
        );

        // Clearing fingerprint_prefix with empty string sets None
        let cleared = update_profile_meta(&root, &created.id, None, Some("")).unwrap();
        assert_eq!(cleared.fingerprint_prefix, None);
        assert_eq!(cleared.label, "工作身份·主");

        let _ = std::fs::remove_dir_all(&root);
    }
}
