mod db;

use db::{
    AttachmentChunkResult, AttachmentInfo, AttachmentVerifiedMeta, Db, FailedUnlockResult,
    IdentityGateStatus, IdentityGuardResult, PartialMessage, PersistedFileTransfer, SettingEntry,
    SettingsGuardResult,
};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use tauri::Manager;
use tauri_plugin_fs::{FilePath, FsExt, OpenOptions as FsOpenOptions};
use zeroize::Zeroizing;

struct AppDataDir(PathBuf);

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
}

type Conn<'a> = std::sync::MutexGuard<'a, rusqlite::Connection>;

fn with_conn<T>(db: &Db, f: impl FnOnce(&rusqlite::Connection) -> Result<T, String>) -> Result<T, String> {
    let conn: Conn = db.0.lock().map_err(|_| "数据库被占用".to_string())?;
    f(&conn)
}

fn check_expected_epoch_in_tx(
    conn: &rusqlite::Connection,
    expected_epoch: Option<&str>,
) -> Result<(), String> {
    if let Some(exp) = expected_epoch {
        if !exp.is_empty() {
            let gate = db::identity_gate_status(conn)?;
            if !gate.exists || gate.workspace_epoch != exp {
                return Err("身份状态已在其他会话中发生变更，本次写入已中止".into());
            }
        }
    }
    Ok(())
}

fn open_content_uri_writer(app: &tauri::AppHandle, raw_uri: &str) -> Result<std::fs::File, String> {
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
    let mut buf = vec![0u8; 65_536];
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
fn identity_gate_status(db: tauri::State<Db>) -> Result<IdentityGateStatus, String> {
    with_conn(&db, |c| db::identity_gate_status(c))
}

#[tauri::command]
fn identity_get(db: tauri::State<Db>) -> Result<Option<db::Identity>, String> {
    with_conn(&db, |c| db::identity_get(c))
}

#[tauri::command]
fn identity_save(
    db: tauri::State<Db>,
    identity: db::Identity,
    expected_epoch: Option<String>,
) -> Result<db::Identity, String> {
    with_conn(&db, |c| db::identity_save(c, &identity, expected_epoch.as_deref()))
}

#[tauri::command]
fn identity_create_if_empty(db: tauri::State<Db>, identity: db::Identity) -> Result<IdentityGuardResult, String> {
    with_conn(&db, |c| db::identity_create_if_empty(c, &identity))
}

#[tauri::command]
fn identity_update_guarded(
    db: tauri::State<Db>,
    identity: db::Identity,
    expected_epoch: String,
) -> Result<IdentityGuardResult, String> {
    with_conn(&db, |c| db::identity_update_guarded(c, &identity, &expected_epoch))
}

#[tauri::command]
fn restore_full_backup_atomic(
    db: tauri::State<Db>,
    identity: db::Identity,
    settings_entries: Vec<SettingEntry>,
) -> Result<IdentityGuardResult, String> {
    with_conn(&db, |c| db::restore_full_backup_atomic(c, &identity, &settings_entries))
}

#[tauri::command]
fn failed_unlock_increment(
    db: tauri::State<Db>,
    limit: i64,
    expected_epoch: Option<String>,
) -> Result<FailedUnlockResult, String> {
    with_conn(&db, |c| db::failed_unlock_increment(c, limit, expected_epoch.as_deref()))
}

#[tauri::command]
fn failed_unlock_reset(
    db: tauri::State<Db>,
    expected_epoch: Option<String>,
) -> Result<SettingsGuardResult, String> {
    with_conn(&db, |c| db::failed_unlock_reset(c, expected_epoch.as_deref()))
}

#[tauri::command]
fn contacts_list(db: tauri::State<Db>) -> Result<Vec<db::Contact>, String> {
    with_conn(&db, |c| db::contacts_list(c))
}

#[tauri::command]
fn contact_add(db: tauri::State<Db>, contact: db::Contact) -> Result<db::Contact, String> {
    with_conn(&db, |c| db::contact_add(c, &contact))
}

#[tauri::command]
fn contact_update(db: tauri::State<Db>, contact: db::Contact) -> Result<db::Contact, String> {
    with_conn(&db, |c| db::contact_update(c, &contact))
}

#[tauri::command]
fn contact_delete(db: tauri::State<Db>, id: i64) -> Result<(), String> {
    with_conn(&db, |c| db::contact_delete(c, id))
}

#[tauri::command]
fn messages_list(db: tauri::State<Db>, contact_id: Option<i64>) -> Result<Vec<db::Message>, String> {
    with_conn(&db, |c| db::messages_list(c, contact_id))
}

#[tauri::command]
fn message_add(db: tauri::State<Db>, message: db::Message) -> Result<db::Message, String> {
    with_conn(&db, |c| db::message_add(c, &message))
}

#[tauri::command]
fn message_set_status(db: tauri::State<Db>, id: i64, status: String) -> Result<(), String> {
    with_conn(&db, |c| db::message_set_status(c, id, &status))
}

#[tauri::command]
fn message_update_body(
    db: tauri::State<Db>,
    id: i64,
    body: String,
    expected_epoch: Option<String>,
) -> Result<(), String> {
    with_conn(&db, |c| db::message_update_body(c, id, &body, expected_epoch.as_deref()))
}

#[tauri::command]
fn message_delete(db: tauri::State<Db>, id: i64) -> Result<(), String> {
    with_conn(&db, |c| db::message_delete(c, id))
}

#[tauri::command]
fn groups_list(db: tauri::State<Db>) -> Result<Vec<db::Group>, String> {
    with_conn(&db, |c| db::groups_list(c))
}

#[tauri::command]
fn group_upsert(db: tauri::State<Db>, group: db::Group) -> Result<db::Group, String> {
    with_conn(&db, |c| db::group_upsert(c, &group))
}

#[tauri::command]
fn group_delete(db: tauri::State<Db>, id: String) -> Result<(), String> {
    with_conn(&db, |c| db::group_delete(c, &id))
}

#[tauri::command]
fn messages_list_by_group(db: tauri::State<Db>, group_id: String) -> Result<Vec<db::Message>, String> {
    with_conn(&db, |c| db::messages_list_by_group(c, &group_id))
}

#[tauri::command]
fn message_exists_by_msg_id(
    db: tauri::State<Db>,
    msg_id: String,
    sender_fpr: Option<String>,
    group_id: Option<String>,
) -> Result<bool, String> {
    with_conn(&db, |c| {
        db::message_exists_by_msg_id(c, &msg_id, sender_fpr.as_deref(), group_id.as_deref())
    })
}

#[tauri::command]
fn partial_list(db: tauri::State<Db>) -> Result<Vec<PartialMessage>, String> {
    with_conn(&db, |c| db::partial_list(c))
}

#[tauri::command]
fn partial_upsert(db: tauri::State<Db>, partial: PartialMessage) -> Result<(), String> {
    with_conn(&db, |c| db::partial_upsert(c, &partial))
}

#[tauri::command]
fn partial_delete(db: tauri::State<Db>, msg_id: String) -> Result<(), String> {
    with_conn(&db, |c| db::partial_delete(c, &msg_id))
}

#[tauri::command]
fn file_transfer_list(db: tauri::State<Db>) -> Result<Vec<PersistedFileTransfer>, String> {
    with_conn(&db, |c| db::file_transfer_list(c))
}

#[tauri::command]
fn file_transfer_upsert(
    db: tauri::State<Db>,
    transfer: PersistedFileTransfer,
    expected_epoch: Option<String>,
) -> Result<(), String> {
    with_conn(&db, |c| db::file_transfer_upsert(c, &transfer, expected_epoch.as_deref()))
}

#[tauri::command]
fn file_transfer_delete(
    db: tauri::State<Db>,
    storage_id: String,
    expected_epoch: Option<String>,
) -> Result<(), String> {
    with_conn(&db, |c| {
        check_expected_epoch_in_tx(c, expected_epoch.as_deref())?;
        db::file_transfer_delete(c, &storage_id)
    })
}

#[tauri::command]
fn settings_get(db: tauri::State<Db>, key: String) -> Result<Option<String>, String> {
    with_conn(&db, |c| db::settings_get(c, &key))
}

#[tauri::command]
fn settings_set(
    db: tauri::State<Db>,
    key: String,
    value: String,
    expected_epoch: Option<String>,
) -> Result<(), String> {
    with_conn(&db, |c| {
        check_expected_epoch_in_tx(c, expected_epoch.as_deref())?;
        db::settings_set(c, &key, &value)
    })
}

#[tauri::command]
fn settings_batch_set_guarded(
    db: tauri::State<Db>,
    entries: Vec<SettingEntry>,
    expected_epoch: String,
    advance_epoch: bool,
) -> Result<SettingsGuardResult, String> {
    with_conn(&db, |c| db::settings_batch_set_guarded(c, &entries, &expected_epoch, advance_epoch))
}

#[tauri::command]
fn wipe_all(
    db: tauri::State<Db>,
    app_dir: tauri::State<AppDataDir>,
    expected_epoch: Option<String>,
) -> Result<(), String> {
    with_conn(&db, |c| db::secure_shred_all(c, &app_dir.0, expected_epoch.as_deref()))
}

#[tauri::command]
fn secure_shred_all(
    db: tauri::State<Db>,
    app_dir: tauri::State<AppDataDir>,
    expected_epoch: Option<String>,
) -> Result<(), String> {
    with_conn(&db, |c| db::secure_shred_all(c, &app_dir.0, expected_epoch.as_deref()))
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
    app_dir: tauri::State<AppDataDir>,
    streams: tauri::State<ExportStreams>,
    dest_path: String,
) -> Result<u64, String> {
    let entry = if db::is_content_uri(&dest_path) {
        // 先校验 URI 语法，随后全程写入应用私有暂存文件，仅在 finish 完整性校验通过后才打开截断 content:// 目标（P1-30）
        tauri::Url::parse(dest_path.trim()).map_err(|e| format!("无效的目标 URI: {e}"))?;
        let staging_dir = app_dir.0.join(".export_staging");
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

#[tauri::command]
fn attachment_put_chunk(
    db: tauri::State<Db>,
    app_dir: tauri::State<AppDataDir>,
    file_id: String,
    index: u32,
    data_b64: String,
    expected_epoch: Option<String>,
) -> Result<(), String> {
    // NEW-P0-02: 在同一 DB 互斥锁临界区内完成代次校验与分片落盘，消除校验后与并发抹除/切换身份之间的竞态窗口
    with_conn(&db, |c| {
        check_expected_epoch_in_tx(c, expected_epoch.as_deref())?;
        db::attachment_put_chunk(&app_dir.0, &file_id, index, &data_b64)
    })
}

#[tauri::command]
fn attachment_assemble(
    db: tauri::State<Db>,
    app_dir: tauri::State<AppDataDir>,
    file_id: String,
    total_chunks: u32,
    expected_epoch: Option<String>,
) -> Result<u64, String> {
    with_conn(&db, |c| {
        check_expected_epoch_in_tx(c, expected_epoch.as_deref())?;
        db::attachment_assemble(&app_dir.0, &file_id, total_chunks)
    })
}

#[tauri::command]
fn attachment_mark_verified(
    db: tauri::State<Db>,
    app_dir: tauri::State<AppDataDir>,
    file_id: String,
    meta: Option<AttachmentVerifiedMeta>,
    expected_epoch: Option<String>,
) -> Result<(), String> {
    with_conn(&db, |c| {
        check_expected_epoch_in_tx(c, expected_epoch.as_deref())?;
        db::attachment_mark_verified(&app_dir.0, &file_id, meta.as_ref())
    })
}

#[tauri::command]
fn attachment_cleanup_unverified(
    db: tauri::State<Db>,
    app_dir: tauri::State<AppDataDir>,
    keep_storage_ids: Vec<String>,
    expected_epoch: Option<String>,
) -> Result<u64, String> {
    with_conn(&db, |c| {
        check_expected_epoch_in_tx(c, expected_epoch.as_deref())?;
        db::attachment_cleanup_unverified(&app_dir.0, &keep_storage_ids)
    })
}

#[tauri::command]
fn attachment_info(app_dir: tauri::State<AppDataDir>, file_id: String) -> Result<AttachmentInfo, String> {
    db::attachment_info(&app_dir.0, &file_id)
}

#[tauri::command]
fn attachment_read_chunk(
    app_dir: tauri::State<AppDataDir>,
    file_id: String,
    offset: u64,
    length: u64,
) -> Result<AttachmentChunkResult, String> {
    db::attachment_read_chunk(&app_dir.0, &file_id, offset, length)
}

#[tauri::command]
fn attachment_save_to_path(
    app: tauri::AppHandle,
    app_dir: tauri::State<AppDataDir>,
    file_id: String,
    dest_path: String,
) -> Result<u64, String> {
    if db::is_content_uri(&dest_path) {
        // 先校验源文件可读再打开并截断文档 URI，避免源缺失破坏目标文档（P1-30）
        let info = db::attachment_info(&app_dir.0, &file_id)?;
        if !info.exists || !info.verified {
            return Err("本地附件文件不存在或尚未校验完成".into());
        }
        let mut src = std::fs::File::open(app_dir.0.join("attachments").join(format!("{file_id}.bin")))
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
    db::attachment_save_to_path(&app_dir.0, &file_id, &dest_path)
}

#[tauri::command]
fn attachment_delete(
    db: tauri::State<Db>,
    app_dir: tauri::State<AppDataDir>,
    file_id: String,
    expected_epoch: Option<String>,
) -> Result<(), String> {
    with_conn(&db, |c| {
        check_expected_epoch_in_tx(c, expected_epoch.as_deref())?;
        db::attachment_delete(&app_dir.0, &file_id)
    })
}

// ---------- pigeon-core 原生加速命令（纯 Rust 密码核心，后台线程池执行；仅覆盖 Rust 侧口令缓冲零化，IPC JSON 与 JS 字符串不在零化边界内） ----------

#[tauri::command]
async fn core_create_wipe_verifier(
    passphrase: String,
    iters: Option<u32>,
) -> Result<String, String> {
    let pass = Zeroizing::new(passphrase);
    let cost = iters.unwrap_or(pigeon_core::kdf::DEFAULT_PBKDF2_ITERS);
    tauri::async_runtime::spawn_blocking(move || {
        pigeon_core::kdf::create_wipe_verifier(&pass, cost).map_err(|e| e.to_string())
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
    let cost = iters.unwrap_or(pigeon_core::kdf::DEFAULT_PBKDF2_ITERS);
    tauri::async_runtime::spawn_blocking(move || {
        pigeon_core::kdf::create_primary_passphrase_verifier(&pass, cost).map_err(|e| e.to_string())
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

#[tauri::command]
async fn core_protect_keyring(
    keyring_json: String,
    passphrase: String,
) -> Result<String, String> {
    let json = Zeroizing::new(keyring_json);
    let pass = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        pigeon_core::bundle::protect_keyring_json(&json, &pass).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("密钥环加密任务异常中止: {e}"))?
}

#[tauri::command]
async fn core_unprotect_keyring(
    stored: String,
    passphrase: String,
) -> Result<pigeon_core::bundle::UnprotectKeyringOutcome, String> {
    let raw = Zeroizing::new(stored);
    let pass = Zeroizing::new(passphrase);
    tauri::async_runtime::spawn_blocking(move || {
        pigeon_core::bundle::unprotect_keyring_detailed(&raw, &pass).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("密钥环解密任务异常中止: {e}"))?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            let conn = db::open(&dir.join("pigeon.db"))?;
            app.manage(Db(Mutex::new(conn)));
            app.manage(AppDataDir(dir));
            app.manage(ExportStreams::new());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            identity_gate_status,
            identity_get,
            identity_save,
            identity_create_if_empty,
            identity_update_guarded,
            restore_full_backup_atomic,
            failed_unlock_increment,
            failed_unlock_reset,
            contacts_list,
            contact_add,
            contact_update,
            contact_delete,
            messages_list,
            messages_list_by_group,
            message_add,
            message_set_status,
            message_update_body,
            message_delete,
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
            write_text_file,
            export_stream_open,
            export_stream_write,
            export_stream_finish,
            export_stream_abort,
            attachment_put_chunk,
            attachment_assemble,
            attachment_mark_verified,
            attachment_cleanup_unverified,
            attachment_info,
            attachment_read_chunk,
            attachment_save_to_path,
            attachment_delete,
            core_create_wipe_verifier,
            core_verify_wipe_passphrase,
            core_create_primary_passphrase_verifier,
            core_verify_primary_passphrase,
            core_protect_keyring,
            core_unprotect_keyring,
        ])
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
    fn core_keyring_native_commands_roundtrip_and_fail_closed() {
        use pigeon_core::bundle::{create_keyring, UnprotectKeyringOutcome};
        tauri::async_runtime::block_on(async {
            let kr = create_keyring(1_734_400_000_000).unwrap();
            let kr_json = serde_json::to_string(&kr).unwrap();

            // 1) Encrypted roundtrip via native commands (310,000 PBKDF2-SHA256 iters)
            let enc = core_protect_keyring(kr_json.clone(), "NativePass#2026".into())
                .await
                .unwrap();
            assert!(!enc.contains(&kr.ed_sk));
            let ok_out = core_unprotect_keyring(enc.clone(), "NativePass#2026".into())
                .await
                .unwrap();
            match ok_out {
                UnprotectKeyringOutcome::Ok { keyring } => {
                    assert_eq!(keyring.get("edPk").and_then(|v| v.as_str()), Some(kr.ed_pk.as_str()));
                }
                other => panic!("expected Ok, got {other:?}"),
            }

            // 2) Wrong / empty passphrase -> PassphraseMismatch (distinct from Corrupted)
            assert!(matches!(
                core_unprotect_keyring(enc.clone(), "WrongPass".into()).await.unwrap(),
                UnprotectKeyringOutcome::PassphraseMismatch { .. }
            ));
            assert!(matches!(
                core_unprotect_keyring(enc.clone(), "".into()).await.unwrap(),
                UnprotectKeyringOutcome::PassphraseMismatch { .. }
            ));

            // 3) Plaintext keyring with empty passphrase roundtrip
            let plain_out = core_protect_keyring(kr_json.clone(), "".into())
                .await
                .unwrap();
            assert!(matches!(
                core_unprotect_keyring(plain_out, "".into()).await.unwrap(),
                UnprotectKeyringOutcome::Ok { .. }
            ));

            // 4) Corrupted JSON, bad iters, binary64 adjacent fraction, non-canonical Base64, mismatched keypair -> Corrupted
            assert!(matches!(
                core_unprotect_keyring("{broken".into(), "NativePass#2026".into())
                    .await
                    .unwrap(),
                UnprotectKeyringOutcome::Corrupted { .. }
            ));
            let bad_adj = enc.replace("310000", "309999.9999999999");
            assert!(matches!(
                core_unprotect_keyring(bad_adj, "NativePass#2026".into())
                    .await
                    .unwrap(),
                UnprotectKeyringOutcome::Corrupted { .. }
            ));
            let mut bad_b64_val: serde_json::Value = serde_json::from_str(&enc).unwrap();
            let orig_salt = bad_b64_val["salt"].as_str().unwrap().to_string();
            bad_b64_val["salt"] = serde_json::Value::String(orig_salt.trim_end_matches('=').to_string());
            assert!(matches!(
                core_unprotect_keyring(bad_b64_val.to_string(), "NativePass#2026".into())
                    .await
                    .unwrap(),
                UnprotectKeyringOutcome::Corrupted { .. }
            ));
            let mut mismatched = kr.clone();
            mismatched.ed_pk = create_keyring(1_734_400_000_001).unwrap().ed_pk;
            let mismatched_json = serde_json::to_string(&mismatched).unwrap();
            assert!(core_protect_keyring(mismatched_json.clone(), "NativePass#2026".into())
                .await
                .is_err());
            assert!(matches!(
                core_unprotect_keyring(mismatched_json, "".into()).await.unwrap(),
                UnprotectKeyringOutcome::Corrupted { .. }
            ));
        });
    }
}
