// SQLite 存储层：账号、群组、离线队列、会话令牌
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

pub struct Store(pub Connection);

pub type QueuedDeliveryRow = (i64, String, String, Option<String>, String, String, String, i64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleMeta {
    pub generation: u32,
    pub hash: String,
    pub anchor: String,
    /// R2-P0-01: 核心密钥材料规范摘要（排除易变签名 sigs/pgpSig、createdAt 与可选 certs/revocations），
    /// 允许同代次同一密钥重新签名后正常 fresh auth，同时严格拦截同代次核心密钥冲突。
    pub material_hash: String,
    /// 同代次证书规范化集合（支持单调增量）
    pub certs: BTreeSet<String>,
    /// 同代次吊销声明规范化集合（严禁在同代次显式更新中丢弃已发布吊销）
    pub revocations: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleUpdateMode {
    Login,
    ExplicitUpdate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthCommitError {
    TooManyDevices,
    BadBundle(String),
    BadToken(String),
    UnknownAccount,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthCommitOutcome {
    pub discoverable: bool,
    pub device_id: String,
    pub device_count: usize,
    pub device_created: bool,
    pub bundle_meta: Option<BundleMeta>,
    pub queued: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSnapshotRow {
    pub group_id: String,
    pub name: String,
    pub creator: String,
    pub members: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantineQueueRow {
    pub id: i64,
    pub orig_queue_id: i64,
    pub to_fpr: String,
    pub to_device_id: String,
    pub from_fpr: String,
    pub from_device_id: String,
    pub group_id: Option<String>,
    pub msg_id: String,
    pub blocks: String,
    pub kind: String,
    pub notify_sender: i64,
    pub created_at: i64,
    pub expires_at: i64,
    pub quarantined_at: i64,
    pub reason: String,
}

fn sha256_hex_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn extract_canonical_string_set(val: Option<&serde_json::Value>) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(arr) = val.and_then(|v| v.as_array()) {
        for item in arr {
            if let Ok(canon) = pigeon_core::canonical_json::canonical_json_value(item) {
                set.insert(canon);
            }
        }
    }
    set
}

fn dearmor_single_public_key_bytes(armored: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let normalized = armored.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.trim().split('\n').collect();
    if lines.len() < 3 {
        return None;
    }
    if lines.first()?.trim() != "-----BEGIN PGP PUBLIC KEY BLOCK-----" {
        return None;
    }
    if lines.last()?.trim() != "-----END PGP PUBLIC KEY BLOCK-----" {
        return None;
    }
    let last_idx = lines.len() - 1;
    let mut i = 1usize;
    while i < last_idx && !lines[i].trim().is_empty() {
        if !lines[i].contains(':') {
            return None;
        }
        i += 1;
    }
    if i >= last_idx {
        return None;
    }
    i += 1; // 跳过空行
    let mut body = String::new();
    for &raw_line in &lines[i..last_idx] {
        let line = raw_line.trim();
        if line.is_empty() {
            return None;
        }
        if line.starts_with('=') {
            break;
        }
        body.push_str(line);
    }
    if body.is_empty() {
        return None;
    }
    base64::engine::general_purpose::STANDARD.decode(body).ok()
}

/// 从单块 OpenPGP 公钥 Armor 提取与排版/包头封装无关的规范公钥材料摘要（与 CF Workers auth.ts 100% 一致）
fn extract_canonical_openpgp_key_material_digest(armored: &str) -> Option<String> {
    let trimmed = armored.trim();
    if !trimmed.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
        return None;
    }
    let bytes = dearmor_single_public_key_bytes(trimmed)?;
    if bytes.is_empty() {
        return None;
    }
    let mut offset = 0usize;
    let mut packet_count = 0usize;
    let mut primary_digest: Option<String> = None;
    let mut subkey_digests: Vec<String> = Vec::new();

    while offset < bytes.len() {
        let header = bytes[offset];
        offset += 1;
        if (header & 0x80) == 0 {
            return None;
        }
        let (tag, body_len): (u8, usize) = if (header & 0x40) != 0 {
            let tag = header & 0x3f;
            if offset >= bytes.len() {
                return None;
            }
            let first = bytes[offset] as usize;
            offset += 1;
            let len = if first < 192 {
                first
            } else if first <= 223 {
                if offset >= bytes.len() {
                    return None;
                }
                let second = bytes[offset] as usize;
                offset += 1;
                ((first - 192) << 8) + second + 192
            } else if first == 255 {
                if offset + 4 > bytes.len() {
                    return None;
                }
                let n = u32::from_be_bytes([
                    bytes[offset],
                    bytes[offset + 1],
                    bytes[offset + 2],
                    bytes[offset + 3],
                ]) as usize;
                offset += 4;
                n
            } else {
                return None;
            };
            (tag, len)
        } else {
            let tag = (header >> 2) & 0x0f;
            let len_type = header & 0x03;
            let len = match len_type {
                0 => {
                    if offset + 1 > bytes.len() {
                        return None;
                    }
                    let n = bytes[offset] as usize;
                    offset += 1;
                    n
                }
                1 => {
                    if offset + 2 > bytes.len() {
                        return None;
                    }
                    let n = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]) as usize;
                    offset += 2;
                    n
                }
                2 => {
                    if offset + 4 > bytes.len() {
                        return None;
                    }
                    let n = u32::from_be_bytes([
                        bytes[offset],
                        bytes[offset + 1],
                        bytes[offset + 2],
                        bytes[offset + 3],
                    ]) as usize;
                    offset += 4;
                    n
                }
                _ => return None,
            };
            (tag, len)
        };

        if matches!(tag, 0 | 5 | 7) {
            return None;
        }
        if packet_count == 0 {
            if tag != 6 {
                return None;
            }
        } else if !matches!(tag, 2 | 13 | 14 | 17) {
            return None;
        }
        let end = offset.checked_add(body_len)?;
        if end > bytes.len() {
            return None;
        }
        let body = &bytes[offset..end];
        if tag == 6 {
            primary_digest = Some(sha256_hex_bytes(body));
        } else if tag == 14 {
            subkey_digests.push(sha256_hex_bytes(body));
        }
        offset = end;
        packet_count += 1;
    }

    if packet_count == 0 || offset != bytes.len() {
        return None;
    }
    let primary = primary_digest?;
    subkey_digests.sort();
    let payload = serde_json::json!({
        "primary": primary,
        "subkeys": subkey_digests,
    });
    let canon = pigeon_core::canonical_json::canonical_json_value(&payload)
        .unwrap_or_else(|_| payload.to_string());
    Some(format!("pgp-pk-v1:{}", sha256_hex_bytes(canon.as_bytes())))
}

fn compute_bundle_material_hash(obj: &serde_json::Map<String, serde_json::Value>) -> String {
    let mut core = serde_json::Map::new();
    let mut pgp_canonicalized = false;
    for (k, v) in obj {
        match k.as_str() {
            // 排除易变签名与非核心元数据字段
            "sigs" | "pgpSig" | "createdAt" | "certs" | "revocations" => continue,
            "pgpFpr" => {
                if let Some(s) = v.as_str() {
                    core.insert(
                        k.clone(),
                        serde_json::Value::String(pigeon_core::bundle::normalize_fpr(s)),
                    );
                } else {
                    core.insert(k.clone(), v.clone());
                }
            }
            "pgp" => {
                if let Some(s) = v.as_str() {
                    if let Some(digest) = extract_canonical_openpgp_key_material_digest(s) {
                        core.insert(k.clone(), serde_json::Value::String(digest));
                        pgp_canonicalized = true;
                    } else {
                        let norm = s.replace("\r\n", "\n").trim().to_string();
                        core.insert(k.clone(), serde_json::Value::String(norm));
                    }
                } else {
                    core.insert(k.clone(), v.clone());
                }
            }
            _ => {
                core.insert(k.clone(), v.clone());
            }
        }
    }
    if pgp_canonicalized {
        core.remove("pgpFpr");
    }
    if matches!(core.get("gen"), None | Some(serde_json::Value::Null)) {
        core.insert("gen".to_string(), serde_json::Value::from(1u64));
    }
    // 统一缺省可选前代封装公钥字段为 null，避免显式 null 与省略产生伪差异
    core.entry("kemPrevPk".to_string())
        .or_insert(serde_json::Value::Null);
    core.entry("xPrevPk".to_string())
        .or_insert(serde_json::Value::Null);
    let missing_anchor = match core.get("pqAnchor") {
        None | Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::String(s)) => s.is_empty(),
        _ => false,
    };
    if missing_anchor {
        if let (Some(ed), Some(mldsa)) = (
            core.get("edPk").and_then(|v| v.as_str()).filter(|s| !s.is_empty()),
            core.get("mldsaPk").and_then(|v| v.as_str()).filter(|s| !s.is_empty()),
        ) {
            core.insert(
                "pqAnchor".to_string(),
                serde_json::Value::String(pigeon_core::bundle::pq_identity_anchor(ed, mldsa)),
            );
        }
    }
    let core_val = serde_json::Value::Object(core);
    let canon = pigeon_core::canonical_json::canonical_json_value(&core_val)
        .unwrap_or_else(|_| core_val.to_string());
    sha256_hex_bytes(canon.as_bytes())
}

pub fn inspect_stored_bundle_meta(raw: &str) -> Option<BundleMeta> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val = serde_json::from_str::<serde_json::Value>(trimmed).ok()?;
    let obj = val.as_object()?;
    let material_hash = compute_bundle_material_hash(obj);
    let certs = extract_canonical_string_set(obj.get("certs"));
    let revocations = extract_canonical_string_set(obj.get("revocations"));
    if let pigeon_core::bundle::KeyMaterialInspection::BundleV2(b) =
        pigeon_core::bundle::inspect_key_material_structural(Some(trimmed))
    {
        let hash = pigeon_core::bundle::bundle_canonical_hash(&b).ok()?;
        let anchor = pigeon_core::bundle::pq_identity_anchor(&b.ed_pk, &b.mldsa_pk);
        return Some(BundleMeta {
            generation: b.gen.unwrap_or(1),
            hash,
            anchor,
            material_hash,
            certs,
            revocations,
        });
    }
    // 兼容 testing 模式下精简 JSON 夹具
    let generation = obj
        .get("gen")
        .and_then(|g| g.as_u64())
        .and_then(|g| u32::try_from(g).ok())
        .filter(|&g| g >= 1)
        .unwrap_or(1);
    let anchor = match (
        obj.get("edPk").and_then(|v| v.as_str()),
        obj.get("mldsaPk").and_then(|v| v.as_str()),
    ) {
        (Some(ed), Some(mldsa)) if !ed.is_empty() && !mldsa.is_empty() => {
            pigeon_core::bundle::pq_identity_anchor(ed, mldsa)
        }
        _ => String::new(),
    };
    let canonical = pigeon_core::canonical_json::canonical_json_value(&val)
        .unwrap_or_else(|_| trimmed.to_string());
    let hash = sha256_hex_bytes(canonical.as_bytes());
    Some(BundleMeta {
        generation,
        hash,
        anchor,
        material_hash,
        certs,
        revocations,
    })
}

enum MonotonicBundleDecision {
    KeepStored(Option<BundleMeta>),
    UpdateTo(String, BundleMeta),
    Reject(String),
}

fn evaluate_monotonic_bundle(
    stored: Option<&str>,
    incoming: Option<(&str, &BundleMeta)>,
    mode: BundleUpdateMode,
) -> MonotonicBundleDecision {
    let stored_trimmed = stored.map(str::trim).filter(|s| !s.is_empty());
    let stored_meta = stored_trimmed.and_then(inspect_stored_bundle_meta);
    let Some((inc_raw, inc_meta)) = incoming else {
        return MonotonicBundleDecision::KeepStored(stored_meta);
    };
    let inc_trimmed = inc_raw.trim();
    let Some(st_meta) = stored_meta else {
        return MonotonicBundleDecision::UpdateTo(inc_trimmed.to_string(), inc_meta.clone());
    };
    if !st_meta.anchor.is_empty()
        && !inc_meta.anchor.is_empty()
        && inc_meta.anchor != st_meta.anchor
    {
        return MonotonicBundleDecision::Reject(
            "密钥束长期 PQ 身份锚与已发布版本不一致，已拒绝替换".into(),
        );
    }
    if inc_meta.generation > st_meta.generation {
        // R3-P1-01: 密钥代次递增时同样强制保留既有已发布吊销声明，严禁借轮换清除自吊销/上级吊销
        if !st_meta.revocations.is_subset(&inc_meta.revocations) {
            return MonotonicBundleDecision::Reject(
                "新代次密钥束不能丢弃已发布的吊销声明".into(),
            );
        }
        return MonotonicBundleDecision::UpdateTo(inc_trimmed.to_string(), inc_meta.clone());
    }
    if inc_meta.generation == st_meta.generation {
        // R2-P0-01: 先校验核心密钥材料一致（不含易变签名 bytes）；核心密钥不同必属冲突
        if inc_meta.material_hash != st_meta.material_hash {
            return MonotonicBundleDecision::Reject("同代次密钥束核心材料与已发布版本冲突".into());
        }
        if inc_meta.hash == st_meta.hash {
            return MonotonicBundleDecision::KeepStored(Some(st_meta));
        }
        let certs_superset = st_meta.certs.is_subset(&inc_meta.certs);
        let revs_superset = st_meta.revocations.is_subset(&inc_meta.revocations);
        let certs_equal = st_meta.certs == inc_meta.certs;
        let revs_equal = st_meta.revocations == inc_meta.revocations;
        let strictly_grew =
            certs_superset && revs_superset && (!certs_equal || !revs_equal);
        match mode {
            BundleUpdateMode::Login => {
                // 正常重新签名登录：证书/吊销单调扩展时更新，否则保留已发布序列化与元数据（不报错）
                if strictly_grew {
                    MonotonicBundleDecision::UpdateTo(inc_trimmed.to_string(), inc_meta.clone())
                } else {
                    MonotonicBundleDecision::KeepStored(Some(st_meta))
                }
            }
            BundleUpdateMode::ExplicitUpdate => {
                // 显式 update_bundle：严禁丢失已发布证书或吊销声明；等价重签或单调增补则更新并返回新 hash
                if !certs_superset || !revs_superset {
                    MonotonicBundleDecision::Reject(
                        "同代次密钥束缺少已发布证书或吊销声明，已拒绝覆盖".into(),
                    )
                } else {
                    MonotonicBundleDecision::UpdateTo(inc_trimmed.to_string(), inc_meta.clone())
                }
            }
        }
    } else {
        match mode {
            BundleUpdateMode::ExplicitUpdate => {
                MonotonicBundleDecision::Reject("拒绝以旧代次密钥束回滚已发布版本".into())
            }
            BundleUpdateMode::Login => MonotonicBundleDecision::KeepStored(Some(st_meta)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobMetaRow {
    pub blob_id: String,
    pub uploader_fpr: String,
    pub size: u64,
    pub sha256: String,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRow {
    pub fingerprint: String,
    pub device_id: String,
    pub device_name: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub push_url: String,
    pub push_kind: String,
    pub last_push_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuePushItem {
    pub to_fpr: String,
    pub to_device_id: String,
    pub from_fpr: String,
    pub from_device_id: String,
    pub group_id: Option<String>,
    pub msg_id: String,
    pub blocks_json: String,
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueBatchPushed {
    pub to_fpr: String,
    pub to_device_id: String,
    pub id: i64,
    pub duplicate: bool,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceUpsertResult {
    Upserted { created: bool, device_count: usize },
    TooManyDevices,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoverableAccountRow {
    pub fingerprint: String,
    pub public_key: String,
    pub has_bundle: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveredReceipt {
    pub from_fpr: String,
    pub to: String,
    pub msg_id: String,
}

pub fn open(path: &Path) -> Result<Store, String> {
    let conn = Connection::open(path).map_err(|e| e.to_string())?;
    conn.execute_batch(
        r#"
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;

        CREATE TABLE IF NOT EXISTS accounts (
            fingerprint TEXT PRIMARY KEY,
            public_key TEXT NOT NULL,
            bundle TEXT,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS groups (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            creator TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS group_members (
            group_id TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            PRIMARY KEY (group_id, fingerprint)
        );
        CREATE INDEX IF NOT EXISTS idx_group_members_fpr ON group_members(fingerprint);

        CREATE TABLE IF NOT EXISTS queue (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            to_fpr TEXT NOT NULL,
            from_fpr TEXT NOT NULL,
            group_id TEXT,
            msg_id TEXT NOT NULL,
            blocks TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_queue_to ON queue(to_fpr);

        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            fingerprint TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        "#,
    )
    .map_err(|e| e.to_string())?;
    // 所有增量迁移与旧库队列去重/隔离均在单一事务内原子执行，避免半升级状态或因历史重复行阻断启动（P0-01）
    let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    let has_column = |table: &str, col: &str| -> Result<bool, String> {
        let pragma = format!("PRAGMA table_info({table})");
        let mut stmt = tx.prepare(&pragma).map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let mut found = false;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let name: String = row.get(1).map_err(|e| e.to_string())?;
            if name == col {
                found = true;
                break;
            }
        }
        Ok(found)
    };
    let ensure_column = |table: &str, col: &str, ddl: &str| -> Result<(), String> {
        if !has_column(table, col)? {
            tx.execute(ddl, []).map_err(|e| e.to_string())?;
        }
        Ok(())
    };

    ensure_column(
        "accounts",
        "discoverable",
        "ALTER TABLE accounts ADD COLUMN discoverable INTEGER NOT NULL DEFAULT 1",
    )?;
    // 幂等补齐旧版 queue 表的 notify_sender 列（默认 0，仅离线排队消息置 1）
    ensure_column(
        "queue",
        "notify_sender",
        "ALTER TABLE queue ADD COLUMN notify_sender INTEGER NOT NULL DEFAULT 0",
    )?;

    // 幂等迁移 v4/v5：devices 表、冲突隔离表、sessions.device_id、queue 多设备列与索引
    tx.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS devices (
            fingerprint TEXT NOT NULL,
            device_id TEXT NOT NULL,
            device_name TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL,
            last_seen_at INTEGER NOT NULL,
            PRIMARY KEY (fingerprint, device_id)
        );
        CREATE INDEX IF NOT EXISTS idx_devices_fpr ON devices(fingerprint);

        CREATE TABLE IF NOT EXISTS queue_migration_quarantine (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            orig_queue_id INTEGER NOT NULL,
            to_fpr TEXT NOT NULL,
            to_device_id TEXT NOT NULL,
            from_fpr TEXT NOT NULL,
            from_device_id TEXT NOT NULL,
            group_id TEXT,
            msg_id TEXT NOT NULL,
            blocks TEXT NOT NULL,
            kind TEXT NOT NULL,
            notify_sender INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            quarantined_at INTEGER NOT NULL,
            reason TEXT NOT NULL
        );
        "#,
    )
    .map_err(|e| e.to_string())?;

    ensure_column(
        "sessions",
        "device_id",
        "ALTER TABLE sessions ADD COLUMN device_id TEXT NOT NULL DEFAULT ''",
    )?;
    ensure_column(
        "queue",
        "to_device_id",
        "ALTER TABLE queue ADD COLUMN to_device_id TEXT NOT NULL DEFAULT ''",
    )?;
    ensure_column(
        "queue",
        "from_device_id",
        "ALTER TABLE queue ADD COLUMN from_device_id TEXT NOT NULL DEFAULT ''",
    )?;
    ensure_column(
        "queue",
        "kind",
        "ALTER TABLE queue ADD COLUMN kind TEXT NOT NULL DEFAULT 'msg'",
    )?;
    ensure_column(
        "devices",
        "push_url",
        "ALTER TABLE devices ADD COLUMN push_url TEXT NOT NULL DEFAULT ''",
    )?;
    ensure_column(
        "devices",
        "push_kind",
        "ALTER TABLE devices ADD COLUMN push_kind TEXT NOT NULL DEFAULT ''",
    )?;
    ensure_column(
        "devices",
        "last_push_at",
        "ALTER TABLE devices ADD COLUMN last_push_at INTEGER NOT NULL DEFAULT 0",
    )?;
    tx.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS blobs (
            blob_id TEXT PRIMARY KEY,
            uploader_fpr TEXT NOT NULL,
            size INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_blobs_expires ON blobs(expires_at);
        CREATE INDEX IF NOT EXISTS idx_blobs_uploader ON blobs(uploader_fpr);
        "#,
    )
    .map_err(|e| e.to_string())?;

    let has_v5_index: bool = tx
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_queue_dedup_v5'",
            [],
            |_| Ok(true),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .unwrap_or(false);

    if !has_v5_index {
        let now = now_ms();
        // 1. 先清理已过期队列行
        tx.execute("DELETE FROM queue WHERE expires_at < ?1", params![now])
            .map_err(|e| e.to_string())?;

        // 2. 收集所有按 (to_fpr, to_device_id, from_fpr, kind, msg_id) 重复的分组，按最早 id 保留主行：
        //    - 相同载荷（blocks 与 group_id 一致）：合并 MAX(notify_sender) 与 MAX(expires_at)，删除冗余重试行；
        //    - 冲突载荷：迁移至持久化 queue_migration_quarantine 表（绝不静默丢弃数据）。
        let dup_keys: Vec<(String, String, String, String, String)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT to_fpr, to_device_id, from_fpr, kind, msg_id
                     FROM queue
                     GROUP BY to_fpr, to_device_id, from_fpr, kind, msg_id
                     HAVING COUNT(*) > 1",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            let mut keys = Vec::new();
            for row in rows {
                keys.push(row.map_err(|e| e.to_string())?);
            }
            keys
        };

        for (to_fpr, to_device_id, from_fpr, kind, msg_id) in dup_keys {
            type LegacyRow = (i64, String, Option<String>, String, i64, i64, i64);
            let group_rows: Vec<LegacyRow> = {
                let mut stmt = tx
                    .prepare(
                        "SELECT id, from_device_id, group_id, blocks, notify_sender, created_at, expires_at
                         FROM queue
                         WHERE to_fpr = ?1 AND to_device_id = ?2 AND from_fpr = ?3 AND kind = ?4 AND msg_id = ?5
                         ORDER BY id ASC",
                    )
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(
                        params![to_fpr, to_device_id, from_fpr, kind, msg_id],
                        |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, Option<String>>(2)?,
                                r.get::<_, String>(3)?,
                                r.get::<_, i64>(4)?,
                                r.get::<_, i64>(5)?,
                                r.get::<_, i64>(6)?,
                            ))
                        },
                    )
                    .map_err(|e| e.to_string())?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r.map_err(|e| e.to_string())?);
                }
                out
            };

            if group_rows.len() <= 1 {
                continue;
            }
            let (keep_id, _, ref keep_group_id, ref keep_blocks, keep_notify, _, keep_expires) =
                group_rows[0];
            let mut max_notify = keep_notify;
            let mut max_expires = keep_expires;
            for (row_id, row_from_dev, row_group_id, row_blocks, row_notify, row_created, row_expires) in
                group_rows.iter().skip(1)
            {
                if row_blocks == keep_blocks && row_group_id == keep_group_id {
                    max_notify = max_notify.max(*row_notify);
                    max_expires = max_expires.max(*row_expires);
                } else {
                    tx.execute(
                        "INSERT INTO queue_migration_quarantine
                         (orig_queue_id, to_fpr, to_device_id, from_fpr, from_device_id, group_id, msg_id, blocks, kind, notify_sender, created_at, expires_at, quarantined_at, reason)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'conflicting_duplicate_payload')",
                        params![
                            row_id,
                            to_fpr,
                            to_device_id,
                            from_fpr,
                            row_from_dev,
                            row_group_id.as_deref(),
                            msg_id,
                            row_blocks,
                            kind,
                            row_notify,
                            row_created,
                            row_expires,
                            now
                        ],
                    )
                    .map_err(|e| e.to_string())?;
                }
                tx.execute("DELETE FROM queue WHERE id = ?1", params![row_id])
                    .map_err(|e| e.to_string())?;
            }
            if max_notify != keep_notify || max_expires != keep_expires {
                tx.execute(
                    "UPDATE queue SET notify_sender = ?1, expires_at = ?2 WHERE id = ?3",
                    params![max_notify, max_expires, keep_id],
                )
                .map_err(|e| e.to_string())?;
            }
        }

        // 3. 在完成历史去重与冲突隔离后再安装 v5 唯一索引
        tx.execute_batch(
            r#"
            DROP INDEX IF EXISTS idx_queue_dedup;
            DROP INDEX IF EXISTS idx_queue_dedup_v4;
            CREATE UNIQUE INDEX IF NOT EXISTS idx_queue_dedup_v5 ON queue(to_fpr, to_device_id, from_fpr, kind, msg_id);
            CREATE INDEX IF NOT EXISTS idx_queue_to_dev ON queue(to_fpr, to_device_id, id);
            "#,
        )
        .map_err(|e| e.to_string())?;
    } else {
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_queue_to_dev ON queue(to_fpr, to_device_id, id);",
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;

    Ok(Store(conn))
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 归一化指纹：去空白、小写
pub fn normalize_fpr(fpr: &str) -> String {
    fpr.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_lowercase()
}

impl Store {
    // ---------- 账号 ----------

    pub fn account_get(&self, fpr: &str) -> Result<Option<String>, String> {
        self.0
            .query_row(
                "SELECT public_key FROM accounts WHERE fingerprint = ?1",
                params![fpr],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    /// 返回 (public_key, bundle)
    pub fn account_get_full(&self, fpr: &str) -> Result<Option<(String, Option<String>)>, String> {
        self.0
            .query_row(
                "SELECT public_key, bundle FROM accounts WHERE fingerprint = ?1",
                params![fpr],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    pub fn account_upsert(
        &self,
        fpr: &str,
        public_key: &str,
        bundle: Option<&str>,
        discoverable: Option<bool>,
    ) -> Result<(), String> {
        let tx = self.0.unchecked_transaction().map_err(|e| e.to_string())?;
        let existing_key: Option<String> = tx
            .query_row(
                "SELECT public_key FROM accounts WHERE fingerprint = ?1",
                params![fpr],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let insert_disc: i64 = if discoverable == Some(false) { 0 } else { 1 };
        if discoverable.is_some() {
            tx.execute(
                "INSERT INTO accounts (fingerprint, public_key, bundle, discoverable, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(fingerprint) DO UPDATE SET public_key = ?2, bundle = ?3, discoverable = ?4",
                params![fpr, public_key, bundle, insert_disc, now_ms()],
            )
            .map_err(|e| e.to_string())?;
        } else {
            tx.execute(
                "INSERT INTO accounts (fingerprint, public_key, bundle, discoverable, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(fingerprint) DO UPDATE SET public_key = ?2, bundle = ?3",
                params![fpr, public_key, bundle, insert_disc, now_ms()],
            )
            .map_err(|e| e.to_string())?;
        }
        if existing_key.as_deref().is_some_and(|prev| prev != public_key) {
            tx.execute("DELETE FROM sessions WHERE fingerprint = ?1", params![fpr])
                .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())
    }

    pub fn account_set_discoverable(&self, fpr: &str, discoverable: bool) -> Result<bool, String> {
        let changed = self
            .0
            .execute(
                "UPDATE accounts SET discoverable = ?2 WHERE fingerprint = ?1",
                params![fpr, if discoverable { 1i64 } else { 0i64 }],
            )
            .map_err(|e| e.to_string())?;
        Ok(changed > 0)
    }

    pub fn account_get_discoverable(&self, fpr: &str) -> Result<Option<bool>, String> {
        self.0
            .query_row(
                "SELECT discoverable FROM accounts WHERE fingerprint = ?1",
                params![fpr],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map(|opt| opt.map(|v| v != 0))
            .map_err(|e| e.to_string())
    }

    pub fn account_list_discoverable(&self) -> Result<Vec<DiscoverableAccountRow>, String> {
        let mut stmt = self
            .0
            .prepare(
                "SELECT fingerprint, public_key, bundle FROM accounts WHERE discoverable = 1 ORDER BY fingerprint ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                let bundle: Option<String> = r.get(2)?;
                Ok(DiscoverableAccountRow {
                    fingerprint: r.get(0)?,
                    public_key: r.get(1)?,
                    has_bundle: bundle.as_deref().is_some_and(|b| !b.trim().is_empty()),
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn account_update_bundle(&self, fpr: &str, bundle: Option<&str>) -> Result<(), String> {
        self.0
            .execute(
                "UPDATE accounts SET bundle = ?2 WHERE fingerprint = ?1",
                params![fpr, bundle],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// 事务化单调密钥束更新（供 update_bundle 使用）：拒绝异常身份锚替换、同代次哈希冲突与低代次回滚（P1-05）
    pub fn account_update_bundle_monotonic(
        &self,
        fpr: &str,
        incoming_raw: &str,
        incoming_meta: &BundleMeta,
    ) -> Result<Result<BundleMeta, String>, String> {
        let tx = self.0.unchecked_transaction().map_err(|e| e.to_string())?;
        let existing: Option<Option<String>> = tx
            .query_row(
                "SELECT bundle FROM accounts WHERE fingerprint = ?1",
                params![fpr],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some(stored_bundle) = existing else {
            tx.commit().map_err(|e| e.to_string())?;
            return Ok(Err("账号不存在".into()));
        };
        match evaluate_monotonic_bundle(
            stored_bundle.as_deref(),
            Some((incoming_raw, incoming_meta)),
            BundleUpdateMode::ExplicitUpdate,
        ) {
            MonotonicBundleDecision::Reject(reason) => {
                tx.commit().map_err(|e| e.to_string())?;
                Ok(Err(reason))
            }
            MonotonicBundleDecision::KeepStored(Some(meta)) => {
                tx.commit().map_err(|e| e.to_string())?;
                Ok(Ok(meta))
            }
            MonotonicBundleDecision::KeepStored(None) => {
                tx.commit().map_err(|e| e.to_string())?;
                Ok(Ok(incoming_meta.clone()))
            }
            MonotonicBundleDecision::UpdateTo(next_raw, meta) => {
                tx.execute(
                    "UPDATE accounts SET bundle = ?2 WHERE fingerprint = ?1",
                    params![fpr, next_raw],
                )
                .map_err(|e| e.to_string())?;
                tx.commit().map_err(|e| e.to_string())?;
                Ok(Ok(meta))
            }
        }
    }

    fn device_upsert_in_tx(
        tx: &rusqlite::Transaction<'_>,
        fpr: &str,
        device_id: &str,
        device_name: &str,
        max_devices: usize,
        now: i64,
    ) -> Result<DeviceUpsertResult, String> {
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM devices WHERE fingerprint = ?1 AND device_id = ?2",
                params![fpr, device_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if exists.is_some() {
            if !device_name.is_empty() {
                tx.execute(
                    "UPDATE devices SET device_name = ?3, last_seen_at = ?4 WHERE fingerprint = ?1 AND device_id = ?2",
                    params![fpr, device_id, device_name, now],
                )
                .map_err(|e| e.to_string())?;
            } else {
                tx.execute(
                    "UPDATE devices SET last_seen_at = ?3 WHERE fingerprint = ?1 AND device_id = ?2",
                    params![fpr, device_id, now],
                )
                .map_err(|e| e.to_string())?;
            }
            let cnt: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM devices WHERE fingerprint = ?1",
                    params![fpr],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())?;
            return Ok(DeviceUpsertResult::Upserted {
                created: false,
                device_count: cnt.max(0) as usize,
            });
        }
        let cnt: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM devices WHERE fingerprint = ?1",
                params![fpr],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if (cnt.max(0) as usize) >= max_devices {
            return Ok(DeviceUpsertResult::TooManyDevices);
        }
        tx.execute(
            "INSERT INTO devices (fingerprint, device_id, device_name, created_at, last_seen_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![fpr, device_id, device_name, now, now],
        )
        .map_err(|e| e.to_string())?;
        // 升级迁移：账号首次登记设备时，将升级前遗留的 to_device_id='' 离线队列安全归并至首台设备
        if cnt == 0 {
            tx.execute(
                "UPDATE OR IGNORE queue SET to_device_id = ?1 WHERE to_fpr = ?2 AND to_device_id = ''",
                params![device_id, fpr],
            )
            .map_err(|e| e.to_string())?;
            tx.execute(
                "DELETE FROM queue
                 WHERE to_fpr = ?2 AND to_device_id = ''
                   AND EXISTS (
                       SELECT 1 FROM queue q2
                       WHERE q2.to_fpr = queue.to_fpr
                         AND q2.to_device_id = ?1
                         AND q2.from_fpr = queue.from_fpr
                         AND q2.kind = queue.kind
                         AND q2.msg_id = queue.msg_id
                   )",
                params![device_id, fpr],
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(DeviceUpsertResult::Upserted {
            created: true,
            device_count: (cnt.max(0) as usize) + 1,
        })
    }

    /// 单事务原子提交 Register：设备登记 + 首设备队列迁移 + 单调密钥束/账号更新 + 会话令牌落盘（P1-05, P2-01）
    #[allow(clippy::too_many_arguments)]
    pub fn register_commit_atomic(
        &self,
        fpr: &str,
        public_key: &str,
        incoming_bundle: Option<(&str, &BundleMeta)>,
        discoverable: Option<bool>,
        device_id: &str,
        device_name: &str,
        max_devices: usize,
        token_hash: &str,
    ) -> Result<Result<AuthCommitOutcome, AuthCommitError>, String> {
        let now = now_ms();
        let tx = self.0.unchecked_transaction().map_err(|e| e.to_string())?;
        let mut device_count: usize = tx
            .query_row(
                "SELECT COUNT(*) FROM devices WHERE fingerprint = ?1",
                params![fpr],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| e.to_string())?
            .max(0) as usize;
        let mut device_created = false;
        if !device_id.is_empty() {
            match Self::device_upsert_in_tx(&tx, fpr, device_id, device_name, max_devices, now)? {
                DeviceUpsertResult::Upserted { created, device_count: cnt } => {
                    device_created = created;
                    device_count = cnt;
                }
                DeviceUpsertResult::TooManyDevices => {
                    return Ok(Err(AuthCommitError::TooManyDevices));
                }
            }
        }
        let existing_account: Option<(String, Option<String>, i64)> = tx
            .query_row(
                "SELECT public_key, bundle, discoverable FROM accounts WHERE fingerprint = ?1",
                params![fpr],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let (existing_key, existing_bundle, existing_disc) = match existing_account {
            Some((k, b, d)) => (Some(k), b, Some(d != 0)),
            None => (None, None, None),
        };
        let (effective_bundle_raw, effective_bundle_meta) = match evaluate_monotonic_bundle(
            existing_bundle.as_deref(),
            incoming_bundle,
            BundleUpdateMode::Login,
        ) {
            MonotonicBundleDecision::Reject(reason) => {
                return Ok(Err(AuthCommitError::BadBundle(reason)));
            }
            MonotonicBundleDecision::KeepStored(meta) => (existing_bundle, meta),
            MonotonicBundleDecision::UpdateTo(next_raw, meta) => (Some(next_raw), Some(meta)),
        };
        let eff_disc_bool = discoverable.unwrap_or_else(|| existing_disc.unwrap_or(true));
        let eff_disc_i64 = if eff_disc_bool { 1i64 } else { 0i64 };
        tx.execute(
            "INSERT INTO accounts (fingerprint, public_key, bundle, discoverable, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(fingerprint) DO UPDATE SET public_key = ?2, bundle = ?3, discoverable = ?4",
            params![fpr, public_key, effective_bundle_raw.as_deref(), eff_disc_i64, now],
        )
        .map_err(|e| e.to_string())?;
        if existing_key.as_deref().is_some_and(|prev| prev != public_key) {
            tx.execute("DELETE FROM sessions WHERE fingerprint = ?1", params![fpr])
                .map_err(|e| e.to_string())?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO sessions (token_hash, fingerprint, device_id, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![token_hash, fpr, device_id, now],
        )
        .map_err(|e| e.to_string())?;
        let queued: usize = tx
            .query_row(
                "SELECT COUNT(*) FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2 AND expires_at >= ?3",
                params![fpr, device_id, now],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| e.to_string())?
            .max(0) as usize;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Ok(AuthCommitOutcome {
            discoverable: eff_disc_bool,
            device_id: device_id.to_string(),
            device_count,
            device_created,
            bundle_meta: effective_bundle_meta,
            queued,
        }))
    }

    /// 单事务原子提交 Auth：设备登记 + 首设备队列迁移 + 单调密钥束/可见性更新 + 会话令牌落盘（P1-05, P2-01）
    #[allow(clippy::too_many_arguments)]
    pub fn auth_commit_atomic(
        &self,
        fpr: &str,
        incoming_bundle: Option<(&str, &BundleMeta)>,
        discoverable: Option<bool>,
        device_id: &str,
        device_name: &str,
        max_devices: usize,
        token_hash: &str,
    ) -> Result<Result<AuthCommitOutcome, AuthCommitError>, String> {
        let now = now_ms();
        let tx = self.0.unchecked_transaction().map_err(|e| e.to_string())?;
        let existing_account: Option<(Option<String>, i64)> = tx
            .query_row(
                "SELECT bundle, discoverable FROM accounts WHERE fingerprint = ?1",
                params![fpr],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((existing_bundle, existing_disc_i64)) = existing_account else {
            return Ok(Err(AuthCommitError::UnknownAccount));
        };
        let mut device_count: usize = tx
            .query_row(
                "SELECT COUNT(*) FROM devices WHERE fingerprint = ?1",
                params![fpr],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| e.to_string())?
            .max(0) as usize;
        let mut device_created = false;
        if !device_id.is_empty() {
            match Self::device_upsert_in_tx(&tx, fpr, device_id, device_name, max_devices, now)? {
                DeviceUpsertResult::Upserted { created, device_count: cnt } => {
                    device_created = created;
                    device_count = cnt;
                }
                DeviceUpsertResult::TooManyDevices => {
                    return Ok(Err(AuthCommitError::TooManyDevices));
                }
            }
        }
        let effective_bundle_meta = match evaluate_monotonic_bundle(
            existing_bundle.as_deref(),
            incoming_bundle,
            BundleUpdateMode::Login,
        ) {
            MonotonicBundleDecision::Reject(reason) => {
                return Ok(Err(AuthCommitError::BadBundle(reason)));
            }
            MonotonicBundleDecision::KeepStored(meta) => meta,
            MonotonicBundleDecision::UpdateTo(next_raw, meta) => {
                tx.execute(
                    "UPDATE accounts SET bundle = ?2 WHERE fingerprint = ?1",
                    params![fpr, next_raw],
                )
                .map_err(|e| e.to_string())?;
                Some(meta)
            }
        };
        let eff_disc_bool = if let Some(d) = discoverable {
            tx.execute(
                "UPDATE accounts SET discoverable = ?2 WHERE fingerprint = ?1",
                params![fpr, if d { 1i64 } else { 0i64 }],
            )
            .map_err(|e| e.to_string())?;
            d
        } else {
            existing_disc_i64 != 0
        };
        tx.execute(
            "INSERT OR REPLACE INTO sessions (token_hash, fingerprint, device_id, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![token_hash, fpr, device_id, now],
        )
        .map_err(|e| e.to_string())?;
        let queued: usize = tx
            .query_row(
                "SELECT COUNT(*) FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2 AND expires_at >= ?3",
                params![fpr, device_id, now],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| e.to_string())?
            .max(0) as usize;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Ok(AuthCommitOutcome {
            discoverable: eff_disc_bool,
            device_id: device_id.to_string(),
            device_count,
            device_created,
            bundle_meta: effective_bundle_meta,
            queued,
        }))
    }

    /// 单事务原子提交 Resume：校验绑定设备 + 更新设备活跃时间/可见性 + 返回实际存储密钥束元数据（P1-05, P2-01）
    #[allow(clippy::too_many_arguments)]
    pub fn resume_commit_atomic(
        &self,
        token_hash: &str,
        fpr: &str,
        sess_dev_id: &str,
        requested_dev_id: &str,
        device_name: &str,
        discoverable: Option<bool>,
        max_devices: usize,
    ) -> Result<Result<AuthCommitOutcome, AuthCommitError>, String> {
        let now = now_ms();
        let tx = self.0.unchecked_transaction().map_err(|e| e.to_string())?;
        let existing_account: Option<(Option<String>, i64)> = tx
            .query_row(
                "SELECT bundle, discoverable FROM accounts WHERE fingerprint = ?1",
                params![fpr],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((existing_bundle, existing_disc_i64)) = existing_account else {
            return Ok(Err(AuthCommitError::BadToken(
                "会话关联账号不存在，请重新认证".into(),
            )));
        };
        let mut eff_dev = String::new();
        let mut device_count: usize = tx
            .query_row(
                "SELECT COUNT(*) FROM devices WHERE fingerprint = ?1",
                params![fpr],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| e.to_string())?
            .max(0) as usize;
        let mut device_created = false;
        if !sess_dev_id.is_empty() {
            if !requested_dev_id.is_empty() && sess_dev_id != requested_dev_id {
                return Ok(Err(AuthCommitError::BadToken(
                    "会话令牌与设备不匹配，请重新认证".into(),
                )));
            }
            let dev_exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM devices WHERE fingerprint = ?1 AND device_id = ?2",
                    params![fpr, sess_dev_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if dev_exists.is_none() {
                tx.execute(
                    "DELETE FROM sessions WHERE token_hash = ?1",
                    params![token_hash],
                )
                .map_err(|e| e.to_string())?;
                tx.commit().map_err(|e| e.to_string())?;
                return Ok(Err(AuthCommitError::BadToken(
                    "会话关联设备已被移除，请重新认证".into(),
                )));
            }
            eff_dev = sess_dev_id.to_string();
            if let DeviceUpsertResult::Upserted { device_count: cnt, .. } =
                Self::device_upsert_in_tx(&tx, fpr, &eff_dev, device_name, max_devices, now)?
            {
                device_count = cnt;
            }
        } else if !requested_dev_id.is_empty() {
            match Self::device_upsert_in_tx(&tx, fpr, requested_dev_id, device_name, max_devices, now)? {
                DeviceUpsertResult::Upserted { created, device_count: cnt } => {
                    device_created = created;
                    device_count = cnt;
                    eff_dev = requested_dev_id.to_string();
                }
                DeviceUpsertResult::TooManyDevices => {
                    return Ok(Err(AuthCommitError::TooManyDevices));
                }
            }
            tx.execute(
                "UPDATE sessions SET device_id = ?2 WHERE token_hash = ?1",
                params![token_hash, eff_dev],
            )
            .map_err(|e| e.to_string())?;
        }
        let eff_disc_bool = if let Some(d) = discoverable {
            tx.execute(
                "UPDATE accounts SET discoverable = ?2 WHERE fingerprint = ?1",
                params![fpr, if d { 1i64 } else { 0i64 }],
            )
            .map_err(|e| e.to_string())?;
            d
        } else {
            existing_disc_i64 != 0
        };
        let bundle_meta = existing_bundle.as_deref().and_then(inspect_stored_bundle_meta);
        let queued: usize = tx
            .query_row(
                "SELECT COUNT(*) FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2 AND expires_at >= ?3",
                params![fpr, eff_dev, now],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| e.to_string())?
            .max(0) as usize;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Ok(AuthCommitOutcome {
            discoverable: eff_disc_bool,
            device_id: eff_dev,
            device_count,
            device_created,
            bundle_meta,
            queued,
        }))
    }

    pub fn quarantine_list(&self) -> Result<Vec<QuarantineQueueRow>, String> {
        let mut stmt = self
            .0
            .prepare(
                "SELECT id, orig_queue_id, to_fpr, to_device_id, from_fpr, from_device_id, group_id, msg_id, blocks, kind, notify_sender, created_at, expires_at, quarantined_at, reason
                 FROM queue_migration_quarantine
                 ORDER BY id ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(QuarantineQueueRow {
                    id: r.get(0)?,
                    orig_queue_id: r.get(1)?,
                    to_fpr: r.get(2)?,
                    to_device_id: r.get(3)?,
                    from_fpr: r.get(4)?,
                    from_device_id: r.get(5)?,
                    group_id: r.get(6)?,
                    msg_id: r.get(7)?,
                    blocks: r.get(8)?,
                    kind: r.get(9)?,
                    notify_sender: r.get(10)?,
                    created_at: r.get(11)?,
                    expires_at: r.get(12)?,
                    quarantined_at: r.get(13)?,
                    reason: r.get(14)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    // ---------- 设备登记 ----------

    pub fn device_list(&self, fpr: &str) -> Result<Vec<DeviceRow>, String> {
        let mut stmt = self
            .0
            .prepare(
                "SELECT fingerprint, device_id, device_name, created_at, last_seen_at, push_url, push_kind, last_push_at
                 FROM devices
                 WHERE fingerprint = ?1
                 ORDER BY last_seen_at DESC, device_id ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![fpr], |r| {
                Ok(DeviceRow {
                    fingerprint: r.get(0)?,
                    device_id: r.get(1)?,
                    device_name: r.get(2)?,
                    created_at: r.get(3)?,
                    last_seen_at: r.get(4)?,
                    push_url: r.get(5)?,
                    push_kind: r.get(6)?,
                    last_push_at: r.get(7)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn device_get(&self, fpr: &str, device_id: &str) -> Result<Option<DeviceRow>, String> {
        self.0
            .query_row(
                "SELECT fingerprint, device_id, device_name, created_at, last_seen_at, push_url, push_kind, last_push_at
                 FROM devices
                 WHERE fingerprint = ?1 AND device_id = ?2",
                params![fpr, device_id],
                |r| {
                    Ok(DeviceRow {
                        fingerprint: r.get(0)?,
                        device_id: r.get(1)?,
                        device_name: r.get(2)?,
                        created_at: r.get(3)?,
                        last_seen_at: r.get(4)?,
                        push_url: r.get(5)?,
                        push_kind: r.get(6)?,
                        last_push_at: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    pub fn device_set_push_webhook(
        &self,
        fpr: &str,
        device_id: &str,
        push_url: &str,
        push_kind: &str,
    ) -> Result<bool, String> {
        let changed = if push_url.is_empty() {
            self.0
                .execute(
                    "UPDATE devices SET push_url = '', push_kind = '', last_push_at = 0 WHERE fingerprint = ?1 AND device_id = ?2",
                    params![fpr, device_id],
                )
                .map_err(|e| e.to_string())?
        } else {
            self.0
                .execute(
                    "UPDATE devices SET push_url = ?3, push_kind = ?4 WHERE fingerprint = ?1 AND device_id = ?2",
                    params![fpr, device_id, push_url, push_kind],
                )
                .map_err(|e| e.to_string())?
        };
        Ok(changed > 0)
    }

    /// 仅当设备当前登记的 push_url 与 push_kind 均与失效配置一致时清理推送配置（RFC 8030 §5.2 404/410 失效订阅清理）
    pub fn device_clear_push_if_url_matches(
        &self,
        fpr: &str,
        device_id: &str,
        push_url: &str,
        push_kind: Option<&str>,
    ) -> Result<bool, String> {
        if device_id.is_empty() || push_url.is_empty() {
            return Ok(false);
        }
        let kind_filter = push_kind.unwrap_or("");
        let changed = self
            .0
            .execute(
                "UPDATE devices SET push_url = '', push_kind = '', last_push_at = 0 WHERE fingerprint = ?1 AND device_id = ?2 AND push_url = ?3 AND (?4 = '' OR push_kind = ?4)",
                params![fpr, device_id, push_url, kind_filter],
            )
            .map_err(|e| e.to_string())?;
        Ok(changed > 0)
    }

    /// 原子占位离线唤醒推送冷却窗口（最小 cooldown_ms 毫秒），仅在允许触发时返回目标配置
    pub fn device_claim_push_wakeup(
        &self,
        fpr: &str,
        device_id: &str,
        cooldown_ms: i64,
    ) -> Result<Option<(String, String)>, String> {
        if device_id.is_empty() {
            return Ok(None);
        }
        let now = now_ms();
        let tx = self.0.unchecked_transaction().map_err(|e| e.to_string())?;
        let current: Option<(String, String, i64)> = tx
            .query_row(
                "SELECT push_url, push_kind, last_push_at FROM devices WHERE fingerprint = ?1 AND device_id = ?2",
                params![fpr, device_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let result = match current {
            Some((url, kind, last_push_at))
                if !url.is_empty() && (last_push_at <= 0 || now.saturating_sub(last_push_at) >= cooldown_ms) =>
            {
                tx.execute(
                    "UPDATE devices SET last_push_at = ?3 WHERE fingerprint = ?1 AND device_id = ?2",
                    params![fpr, device_id, now],
                )
                .map_err(|e| e.to_string())?;
                Some((url, if kind.is_empty() { "webhook".to_string() } else { kind }))
            }
            _ => None,
        };
        tx.commit().map_err(|e| e.to_string())?;
        Ok(result)
    }

    pub fn device_count(&self, fpr: &str) -> Result<usize, String> {
        self.0
            .query_row(
                "SELECT COUNT(*) FROM devices WHERE fingerprint = ?1",
                params![fpr],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n.max(0) as usize)
            .map_err(|e| e.to_string())
    }

    pub fn device_upsert(
        &self,
        fpr: &str,
        device_id: &str,
        device_name: &str,
        max_devices: usize,
    ) -> Result<DeviceUpsertResult, String> {
        let now = now_ms();
        let tx = self.0.unchecked_transaction().map_err(|e| e.to_string())?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM devices WHERE fingerprint = ?1 AND device_id = ?2",
                params![fpr, device_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if exists.is_some() {
            if !device_name.is_empty() {
                tx.execute(
                    "UPDATE devices SET device_name = ?3, last_seen_at = ?4 WHERE fingerprint = ?1 AND device_id = ?2",
                    params![fpr, device_id, device_name, now],
                )
                .map_err(|e| e.to_string())?;
            } else {
                tx.execute(
                    "UPDATE devices SET last_seen_at = ?3 WHERE fingerprint = ?1 AND device_id = ?2",
                    params![fpr, device_id, now],
                )
                .map_err(|e| e.to_string())?;
            }
            let cnt: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM devices WHERE fingerprint = ?1",
                    params![fpr],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())?;
            tx.commit().map_err(|e| e.to_string())?;
            return Ok(DeviceUpsertResult::Upserted {
                created: false,
                device_count: cnt.max(0) as usize,
            });
        }
        let cnt: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM devices WHERE fingerprint = ?1",
                params![fpr],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if (cnt.max(0) as usize) >= max_devices {
            tx.commit().map_err(|e| e.to_string())?;
            return Ok(DeviceUpsertResult::TooManyDevices);
        }
        tx.execute(
            "INSERT INTO devices (fingerprint, device_id, device_name, created_at, last_seen_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![fpr, device_id, device_name, now, now],
        )
        .map_err(|e| e.to_string())?;
        // 升级迁移：账号首次登记设备时，将升级前遗留的 to_device_id='' 离线队列安全归并至首台设备
        if cnt == 0 {
            tx.execute(
                "UPDATE OR IGNORE queue SET to_device_id = ?1 WHERE to_fpr = ?2 AND to_device_id = ''",
                params![device_id, fpr],
            )
            .map_err(|e| e.to_string())?;
            tx.execute(
                "DELETE FROM queue
                 WHERE to_fpr = ?2 AND to_device_id = ''
                   AND EXISTS (
                       SELECT 1 FROM queue q2
                       WHERE q2.to_fpr = queue.to_fpr
                         AND q2.to_device_id = ?1
                         AND q2.from_fpr = queue.from_fpr
                         AND q2.kind = queue.kind
                         AND q2.msg_id = queue.msg_id
                   )",
                params![device_id, fpr],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(DeviceUpsertResult::Upserted {
            created: true,
            device_count: (cnt.max(0) as usize) + 1,
        })
    }

    pub fn device_rename(&self, fpr: &str, device_id: &str, device_name: &str) -> Result<bool, String> {
        let changed = self
            .0
            .execute(
                "UPDATE devices SET device_name = ?3, last_seen_at = ?4 WHERE fingerprint = ?1 AND device_id = ?2",
                params![fpr, device_id, device_name, now_ms()],
            )
            .map_err(|e| e.to_string())?;
        Ok(changed > 0)
    }

    pub fn device_revoke_atomic(&self, fpr: &str, device_id: &str) -> Result<(bool, usize), String> {
        let tx = self.0.unchecked_transaction().map_err(|e| e.to_string())?;
        let _ = tx.execute(
            "UPDATE devices SET push_url = '', push_kind = '', last_push_at = 0 WHERE fingerprint = ?1 AND device_id = ?2",
            params![fpr, device_id],
        );
        let deleted = tx
            .execute(
                "DELETE FROM devices WHERE fingerprint = ?1 AND device_id = ?2",
                params![fpr, device_id],
            )
            .map_err(|e| e.to_string())?;
        if deleted > 0 {
            tx.execute(
                "DELETE FROM sessions WHERE fingerprint = ?1 AND device_id = ?2",
                params![fpr, device_id],
            )
            .map_err(|e| e.to_string())?;
            tx.execute(
                "DELETE FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2",
                params![fpr, device_id],
            )
            .map_err(|e| e.to_string())?;
        }
        let cnt: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM devices WHERE fingerprint = ?1",
                params![fpr],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok((deleted > 0, cnt.max(0) as usize))
    }

    // ---------- 群组 ----------

    pub fn group_create(&self, id: &str, name: &str, creator: &str, members: &[String]) -> Result<(), String> {
        let tx = self.0.unchecked_transaction().map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO groups (id, name, creator, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![id, name, creator, now_ms()],
        )
        .map_err(|e| e.to_string())?;
        for m in members {
            tx.execute(
                "INSERT OR IGNORE INTO group_members (group_id, fingerprint) VALUES (?1, ?2)",
                params![id, m],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())
    }

    pub fn group_get(&self, id: &str) -> Result<Option<(String, String)>, String> {
        self.0
            .query_row(
                "SELECT name, creator FROM groups WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    pub fn group_members(&self, id: &str) -> Result<Vec<String>, String> {
        let mut stmt = self
            .0
            .prepare("SELECT fingerprint FROM group_members WHERE group_id = ?1")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![id], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn group_member_add(&self, id: &str, fpr: &str) -> Result<(), String> {
        self.0
            .execute(
                "INSERT OR IGNORE INTO group_members (group_id, fingerprint) VALUES (?1, ?2)",
                params![id, fpr],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// 原子检查去重成员数与群成员上限后添加成员（P2-8）
    pub fn group_member_add_bounded(
        &self,
        id: &str,
        fpr: &str,
        max_members: usize,
    ) -> Result<Result<Vec<String>, &'static str>, String> {
        let tx = self.0.unchecked_transaction().map_err(|e| e.to_string())?;
        let existing: Vec<String> = {
            let mut stmt = tx
                .prepare("SELECT fingerprint FROM group_members WHERE group_id = ?1 ORDER BY fingerprint ASC")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![id], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| e.to_string())?);
            }
            out
        };
        if existing.iter().any(|m| m == fpr) {
            tx.commit().map_err(|e| e.to_string())?;
            return Ok(Ok(existing));
        }
        if existing.len() >= max_members {
            tx.commit().map_err(|e| e.to_string())?;
            return Ok(Err("too_many_members"));
        }
        tx.execute(
            "INSERT INTO group_members (group_id, fingerprint) VALUES (?1, ?2)",
            params![id, fpr],
        )
        .map_err(|e| e.to_string())?;
        let mut next = existing;
        next.push(fpr.to_string());
        next.sort();
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Ok(next))
    }

    pub fn group_member_remove(&self, id: &str, fpr: &str) -> Result<(), String> {
        self.0
            .execute(
                "DELETE FROM group_members WHERE group_id = ?1 AND fingerprint = ?2",
                params![id, fpr],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// 查询用户所属的全部群组权威快照（用于登录/重连时在首次 flush 之前推送 GroupState，P1-12）
    pub fn groups_for_member(&self, fpr: &str) -> Result<Vec<GroupSnapshotRow>, String> {
        let mut stmt = self
            .0
            .prepare(
                "SELECT g.id, g.name, g.creator
                 FROM groups g
                 INNER JOIN group_members gm ON gm.group_id = g.id
                 WHERE gm.fingerprint = ?1
                 ORDER BY g.created_at ASC, g.id ASC",
            )
            .map_err(|e| e.to_string())?;
        let base_rows = stmt
            .query_map(params![fpr], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut groups = Vec::new();
        for row in base_rows {
            let (group_id, name, creator) = row.map_err(|e| e.to_string())?;
            let mut members = self.group_members(&group_id)?;
            members.sort();
            groups.push(GroupSnapshotRow {
                group_id,
                name,
                creator,
                members,
            });
        }
        Ok(groups)
    }

    /// 查询给定队列 ID 集合中当前仍存在且未过期的记录，用于回收在途窗口中已过期/被删槽位（P1-11）
    pub fn queue_existing_ids_dev(
        &self,
        fpr: &str,
        to_device_id: &str,
        ids: &[i64],
    ) -> Result<HashSet<i64>, String> {
        let mut live = HashSet::new();
        let valid: Vec<i64> = ids
            .iter()
            .copied()
            .filter(|&id| id > 0)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if valid.is_empty() {
            return Ok(live);
        }
        let now = now_ms();
        for chunk in valid.chunks(64) {
            let placeholders = (0..chunk.len())
                .map(|i| format!("?{}", i + 4))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "SELECT id FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2 AND expires_at >= ?3 AND id IN ({placeholders})"
            );
            let mut stmt = self.0.prepare(&sql).map_err(|e| e.to_string())?;
            let mut bind_vals: Vec<rusqlite::types::Value> = Vec::with_capacity(chunk.len() + 3);
            bind_vals.push(rusqlite::types::Value::Text(fpr.to_string()));
            bind_vals.push(rusqlite::types::Value::Text(to_device_id.to_string()));
            bind_vals.push(rusqlite::types::Value::Integer(now));
            for &id in chunk {
                bind_vals.push(rusqlite::types::Value::Integer(id));
            }
            let rows = stmt
                .query_map(rusqlite::params_from_iter(bind_vals), |r| r.get::<_, i64>(0))
                .map_err(|e| e.to_string())?;
            for r in rows {
                live.insert(r.map_err(|e| e.to_string())?);
            }
        }
        Ok(live)
    }

    // ---------- 离线队列 ----------

    pub fn queue_count_dev(&self, fpr: &str, to_device_id: &str) -> Result<i64, String> {
        self.0
            .query_row(
                "SELECT COUNT(*) FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2 AND expires_at >= ?3",
                params![fpr, to_device_id, now_ms()],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())
    }

    pub fn queue_count(&self, fpr: &str) -> Result<i64, String> {
        self.queue_count_dev(fpr, "")
    }

    pub fn queue_has_between_dev(
        &self,
        fpr: &str,
        to_device_id: &str,
        after_id: i64,
        before_id: i64,
    ) -> Result<bool, String> {
        if before_id <= after_id + 1 {
            return Ok(false);
        }
        let found: Option<i64> = self
            .0
            .query_row(
                "SELECT 1 FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2 AND expires_at >= ?3 AND id > ?4 AND id < ?5 LIMIT 1",
                params![fpr, to_device_id, now_ms(), after_id, before_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        Ok(found.is_some())
    }

    pub fn queue_push_batch_atomic(
        &self,
        items: &[QueuePushItem],
        queue_max: i64,
        max_queue_bytes: usize,
        ttl_secs: i64,
        allow_partial_per_recipient: bool,
    ) -> Result<Result<Vec<QueueBatchPushed>, (String, String)>, String> {
        if items.is_empty() {
            return Ok(Ok(Vec::new()));
        }
        let now = now_ms();
        let expires_at = now + ttl_secs * 1000;
        let tx = self.0.unchecked_transaction().map_err(|e| e.to_string())?;

        // 去重目标 (to_fpr, to_device_id)
        let mut seen_targets = std::collections::HashSet::new();
        let mut unique_items: Vec<&QueuePushItem> = Vec::with_capacity(items.len());
        for item in items {
            if seen_targets.insert((item.to_fpr.as_str(), item.to_device_id.as_str())) {
                unique_items.push(item);
            }
        }

        enum Plan<'a> {
            Dup { to_fpr: String, to_device_id: String, id: i64, created_at: i64 },
            Insert(&'a QueuePushItem),
        }
        let mut plans = Vec::with_capacity(unique_items.len());
        let mut accepted_by_recipient: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        let mut first_full_device: std::collections::HashMap<&str, String> = std::collections::HashMap::new();
        let mut recipient_order: Vec<&str> = Vec::new();
        for item in unique_items {
            if !accepted_by_recipient.contains_key(item.to_fpr.as_str()) {
                accepted_by_recipient.insert(item.to_fpr.as_str(), 0);
                recipient_order.push(item.to_fpr.as_str());
            }
            tx.execute(
                "DELETE FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2 AND expires_at < ?3",
                params![item.to_fpr, item.to_device_id, now],
            )
            .map_err(|e| e.to_string())?;
            let existing: Option<(i64, i64)> = tx
                .query_row(
                    "SELECT id, created_at FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2 AND from_fpr = ?3 AND kind = ?4 AND msg_id = ?5",
                    params![item.to_fpr, item.to_device_id, item.from_fpr, item.kind, item.msg_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some((id, created_at)) = existing {
                plans.push(Plan::Dup {
                    to_fpr: item.to_fpr.clone(),
                    to_device_id: item.to_device_id.clone(),
                    id,
                    created_at,
                });
                *accepted_by_recipient.entry(item.to_fpr.as_str()).or_insert(0) += 1;
                continue;
            }
            let (cnt, used_bytes): (i64, i64) = tx
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(blocks AS BLOB))), 0) FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2 AND expires_at >= ?3",
                    params![item.to_fpr, item.to_device_id, now],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| e.to_string())?;
            let item_bytes = item.blocks_json.len() as i64;
            let bytes_exceeded = max_queue_bytes > 0
                && used_bytes.saturating_add(item_bytes) > max_queue_bytes as i64;
            if cnt >= queue_max || bytes_exceeded {
                if !allow_partial_per_recipient {
                    tx.commit().map_err(|e| e.to_string())?;
                    return Ok(Err((item.to_fpr.clone(), item.to_device_id.clone())));
                }
                first_full_device
                    .entry(item.to_fpr.as_str())
                    .or_insert_with(|| item.to_device_id.clone());
                continue;
            }
            plans.push(Plan::Insert(item));
            *accepted_by_recipient.entry(item.to_fpr.as_str()).or_insert(0) += 1;
        }

        if allow_partial_per_recipient {
            for recipient in recipient_order {
                if accepted_by_recipient.get(recipient).copied().unwrap_or(0) == 0 {
                    let full_dev = first_full_device.remove(recipient).unwrap_or_default();
                    tx.commit().map_err(|e| e.to_string())?;
                    return Ok(Err((recipient.to_string(), full_dev)));
                }
            }
        }

        let mut results = Vec::with_capacity(plans.len());
        for plan in plans {
            match plan {
                Plan::Dup { to_fpr, to_device_id, id, created_at } => {
                    results.push(QueueBatchPushed {
                        to_fpr,
                        to_device_id,
                        id,
                        duplicate: true,
                        created_at,
                    });
                }
                Plan::Insert(item) => {
                    tx.execute(
                        "INSERT INTO queue (to_fpr, to_device_id, from_fpr, from_device_id, group_id, msg_id, blocks, kind, created_at, expires_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                        params![
                            item.to_fpr,
                            item.to_device_id,
                            item.from_fpr,
                            item.from_device_id,
                            item.group_id.as_deref(),
                            item.msg_id,
                            item.blocks_json,
                            item.kind,
                            now,
                            expires_at
                        ],
                    )
                    .map_err(|e| e.to_string())?;
                    let id = tx.last_insert_rowid();
                    results.push(QueueBatchPushed {
                        to_fpr: item.to_fpr.clone(),
                        to_device_id: item.to_device_id.clone(),
                        id,
                        duplicate: false,
                        created_at: now,
                    });
                }
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Ok(results))
    }

    pub fn queue_push(
        &self,
        to_fpr: &str,
        from_fpr: &str,
        group_id: Option<&str>,
        msg_id: &str,
        blocks_json: &str,
        ttl_secs: i64,
    ) -> Result<i64, String> {
        let now = now_ms();
        // 惰性清理过期
        self.0
            .execute("DELETE FROM queue WHERE expires_at < ?1", params![now])
            .map_err(|e| e.to_string())?;
        self.0
            .execute(
                "INSERT INTO queue (to_fpr, to_device_id, from_fpr, from_device_id, group_id, msg_id, blocks, kind, created_at, expires_at)
                 VALUES (?1, '', ?2, '', ?3, ?4, ?5, 'msg', ?6, ?7)",
                params![to_fpr, from_fpr, group_id, msg_id, blocks_json, now, now + ttl_secs * 1000],
            )
            .map_err(|e| e.to_string())?;
        Ok(self.0.last_insert_rowid())
    }

    /// P0-11 & NEW-P1-01: 按目标设备与游标分页查看尚未进入本连接在途窗口的待投递消息（不删除，等待客户端显式 ACK）
    pub fn queue_peek_after_dev(
        &self,
        fpr: &str,
        to_device_id: &str,
        after_id: i64,
        limit: usize,
    ) -> Result<Vec<QueuedDeliveryRow>, String> {
        let cap = limit.clamp(1, 256) as i64;
        let mut stmt = self
            .0
            .prepare(
                "SELECT id, from_fpr, from_device_id, group_id, msg_id, blocks, kind, created_at
                 FROM queue
                 WHERE to_fpr = ?1 AND to_device_id = ?2 AND expires_at >= ?3 AND id > ?4
                 ORDER BY id ASC
                 LIMIT ?5",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![fpr, to_device_id, now_ms(), after_id, cap], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, i64>(7)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn queue_peek_after(
        &self,
        fpr: &str,
        after_id: i64,
        limit: usize,
    ) -> Result<Vec<QueuedDeliveryRow>, String> {
        self.queue_peek_after_dev(fpr, "", after_id, limit)
    }

    pub fn queue_peek(
        &self,
        fpr: &str,
        limit: usize,
    ) -> Result<Vec<QueuedDeliveryRow>, String> {
        self.queue_peek_after_dev(fpr, "", 0, limit)
    }

    /// P0-11: 仅删除属于该接收者且被客户端显式确认（ACK）的队列项
    pub fn queue_ack(&self, fpr: &str, ids: &[i64]) -> Result<usize, String> {
        self.queue_ack_with_receipts_dev(fpr, "", ids).map(|(deleted, _)| deleted)
    }

    /// 标记返回 queued=true 的队列行在接收方 ACK 后向在线发送方回推 delivered 回执
    pub fn queue_mark_notify_sender(&self, ids: &[i64]) -> Result<(), String> {
        if ids.is_empty() {
            return Ok(());
        }
        let tx = self.0.unchecked_transaction().map_err(|e| e.to_string())?;
        for &id in ids {
            if id <= 0 {
                continue;
            }
            tx.execute(
                "UPDATE queue SET notify_sender = 1 WHERE id = ?1",
                params![id],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn queue_ack_with_receipts(
        &self,
        fpr: &str,
        ids: &[i64],
    ) -> Result<(usize, Vec<DeliveredReceipt>), String> {
        self.queue_ack_with_receipts_dev(fpr, "", ids)
    }

    /// 删除已确认队列项（严格按 to_fpr + to_device_id 隔离）并在同一事务内返回可回推给发送方的送达回执
    pub fn queue_ack_with_receipts_dev(
        &self,
        fpr: &str,
        to_device_id: &str,
        ids: &[i64],
    ) -> Result<(usize, Vec<DeliveredReceipt>), String> {
        if ids.is_empty() {
            return Ok((0, Vec::new()));
        }
        let now = now_ms();
        let tx = self.0.unchecked_transaction().map_err(|e| e.to_string())?;
        let mut seen = std::collections::HashSet::new();
        let mut deleted = 0usize;
        let mut acked_rows: Vec<(String, Option<String>, String, bool, String)> = Vec::new();
        for &id in ids {
            if id <= 0 || !seen.insert(id) {
                continue;
            }
            let row: Option<(String, Option<String>, String, i64, String)> = tx
                .query_row(
                    "SELECT from_fpr, group_id, msg_id, notify_sender, kind FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2 AND id = ?3",
                    params![fpr, to_device_id, id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some((from_fpr, group_id, msg_id, notify, kind)) = row {
                let n = tx
                    .execute(
                        "DELETE FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2 AND id = ?3",
                        params![fpr, to_device_id, id],
                    )
                    .map_err(|e| e.to_string())?;
                if n > 0 {
                    deleted += n;
                    acked_rows.push((from_fpr, group_id, msg_id, notify != 0, kind));
                }
            }
        }
        let mut receipts = Vec::new();
        let mut emitted = std::collections::HashSet::new();
        for (from_fpr, group_id, msg_id, notify_sender, kind) in acked_rows {
            if kind != "msg" || !notify_sender {
                continue;
            }
            // 清除同收件人所有兄弟设备上的 notify_sender，确保只回推一次 delivered
            if let Some(ref gid) = group_id {
                tx.execute(
                    "UPDATE queue SET notify_sender = 0 WHERE from_fpr = ?1 AND to_fpr = ?2 AND group_id = ?3 AND msg_id = ?4 AND kind = 'msg'",
                    params![from_fpr, fpr, gid, msg_id],
                )
                .map_err(|e| e.to_string())?;
            } else {
                tx.execute(
                    "UPDATE queue SET notify_sender = 0 WHERE from_fpr = ?1 AND to_fpr = ?2 AND group_id IS NULL AND msg_id = ?3 AND kind = 'msg'",
                    params![from_fpr, fpr, msg_id],
                )
                .map_err(|e| e.to_string())?;
            }
            let to = group_id.clone().unwrap_or_else(|| fpr.to_string());
            let key = (from_fpr.clone(), to.clone(), msg_id.clone());
            if !emitted.insert(key) {
                continue;
            }
            if let Some(ref gid) = group_id {
                let has_remaining: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM queue WHERE from_fpr = ?1 AND group_id = ?2 AND msg_id = ?3 AND kind = 'msg' AND notify_sender = 1 AND expires_at >= ?4 LIMIT 1",
                        params![from_fpr, gid, msg_id, now],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| e.to_string())?;
                if has_remaining.is_some() {
                    continue;
                }
            }
            receipts.push(DeliveredReceipt {
                from_fpr,
                to,
                msg_id,
            });
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok((deleted, receipts))
    }

    // ---------- 会话令牌 ----------

    pub fn session_put_device(&self, token_hash: &str, fpr: &str, device_id: &str) -> Result<(), String> {
        self.0
            .execute(
                "INSERT OR REPLACE INTO sessions (token_hash, fingerprint, device_id, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![token_hash, fpr, device_id, now_ms()],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn session_put(&self, token_hash: &str, fpr: &str) -> Result<(), String> {
        self.session_put_device(token_hash, fpr, "")
    }

    pub fn session_get(&self, token_hash: &str) -> Result<Option<(String, String)>, String> {
        self.0
            .query_row(
                "SELECT fingerprint, device_id FROM sessions WHERE token_hash = ?1",
                params![token_hash],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    pub fn session_update_device(&self, token_hash: &str, device_id: &str) -> Result<(), String> {
        self.0
            .execute(
                "UPDATE sessions SET device_id = ?2 WHERE token_hash = ?1",
                params![token_hash, device_id],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn session_fpr(&self, token_hash: &str) -> Result<Option<String>, String> {
        self.session_get(token_hash).map(|opt| opt.map(|(fpr, _)| fpr))
    }

    pub fn session_delete(&self, token_hash: &str) -> Result<usize, String> {
        self.0
            .execute("DELETE FROM sessions WHERE token_hash = ?1", params![token_hash])
            .map_err(|e| e.to_string())
    }

    pub fn session_delete_for_fpr(&self, fpr: &str) -> Result<usize, String> {
        self.0
            .execute("DELETE FROM sessions WHERE fingerprint = ?1", params![fpr])
            .map_err(|e| e.to_string())
    }

    // ---------- 离线队列水位与加密大对象元数据 ----------

    pub fn queue_usage(&self, fpr: &str, device_id: &str) -> Result<(usize, usize), String> {
        let now = now_ms();
        self.0
            .execute(
                "DELETE FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2 AND expires_at < ?3",
                params![fpr, device_id, now],
            )
            .map_err(|e| e.to_string())?;
        self.0
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(blocks AS BLOB))), 0) FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2 AND expires_at >= ?3",
                params![fpr, device_id, now],
                |r| Ok((r.get::<_, i64>(0)? as usize, r.get::<_, i64>(1)? as usize)),
            )
            .map_err(|e| e.to_string())
    }

    pub fn blob_put(&self, meta: &BlobMetaRow) -> Result<(), String> {
        self.0
            .execute(
                "INSERT OR REPLACE INTO blobs (blob_id, uploader_fpr, size, sha256, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    meta.blob_id,
                    meta.uploader_fpr,
                    meta.size as i64,
                    meta.sha256,
                    meta.created_at,
                    meta.expires_at
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// 原子预占单账号与全局大对象配额（在写盘前入库占位，杜绝并发上传 TOCTOU 绕过）
    #[allow(clippy::too_many_arguments)]
    pub fn blob_reserve_quota(
        &self,
        blob_id: &str,
        uploader_fpr: &str,
        requested_size: Option<u64>,
        max_single_bytes: u64,
        max_blobs_per_uploader: usize,
        max_bytes_per_uploader: u64,
        max_total_bytes: u64,
        reservation_ttl_ms: i64,
    ) -> Result<Option<u64>, String> {
        let now = now_ms();
        let tx = self.0.unchecked_transaction().map_err(|e| e.to_string())?;
        let (up_cnt, up_bytes): (usize, u64) = tx
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM blobs WHERE uploader_fpr = ?1 AND expires_at > ?2",
                params![uploader_fpr, now],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?.max(0) as usize,
                        r.get::<_, i64>(1)?.max(0) as u64,
                    ))
                },
            )
            .map_err(|e| e.to_string())?;
        if up_cnt >= max_blobs_per_uploader || up_bytes >= max_bytes_per_uploader {
            tx.rollback().ok();
            return Ok(None);
        }
        let total_bytes: u64 = tx
            .query_row(
                "SELECT COALESCE(SUM(size), 0) FROM blobs WHERE expires_at > ?1",
                params![now],
                |r| Ok(r.get::<_, i64>(0)?.max(0) as u64),
            )
            .map_err(|e| e.to_string())?;
        if total_bytes >= max_total_bytes {
            tx.rollback().ok();
            return Ok(None);
        }
        let rem_up = max_bytes_per_uploader.saturating_sub(up_bytes);
        let rem_total = max_total_bytes.saturating_sub(total_bytes);
        let allowed_max = max_single_bytes.min(rem_up).min(rem_total);
        if allowed_max == 0 {
            tx.rollback().ok();
            return Ok(None);
        }
        let reserve_bytes = match requested_size {
            Some(req) if req > 0 && req <= allowed_max => req,
            Some(_) => {
                tx.rollback().ok();
                return Ok(None);
            }
            None => allowed_max,
        };
        tx.execute(
            "INSERT INTO blobs (blob_id, uploader_fpr, size, sha256, created_at, expires_at) VALUES (?1, ?2, ?3, '', ?4, ?5)",
            params![
                blob_id,
                uploader_fpr,
                reserve_bytes as i64,
                now,
                now.saturating_add(reservation_ttl_ms),
            ],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Some(reserve_bytes))
    }

    pub fn blob_touch_reservation(&self, blob_id: &str, expires_at: i64) -> Result<(), String> {
        self.0
            .execute(
                "UPDATE blobs SET expires_at = ?1 WHERE blob_id = ?2 AND sha256 = ''",
                params![expires_at, blob_id],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn blob_finalize(
        &self,
        blob_id: &str,
        size: u64,
        sha256: &str,
        expires_at: i64,
    ) -> Result<bool, String> {
        let changed = self
            .0
            .execute(
                "UPDATE blobs SET size = ?1, sha256 = ?2, expires_at = ?3 WHERE blob_id = ?4",
                params![size as i64, sha256, expires_at, blob_id],
            )
            .map_err(|e| e.to_string())?;
        Ok(changed > 0)
    }

    pub fn blob_get(&self, blob_id: &str) -> Result<Option<BlobMetaRow>, String> {
        self.0
            .query_row(
                "SELECT blob_id, uploader_fpr, size, sha256, created_at, expires_at FROM blobs WHERE blob_id = ?1",
                params![blob_id],
                |r| {
                    Ok(BlobMetaRow {
                        blob_id: r.get(0)?,
                        uploader_fpr: r.get(1)?,
                        size: r.get::<_, i64>(2)?.max(0) as u64,
                        sha256: r.get(3)?,
                        created_at: r.get(4)?,
                        expires_at: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    pub fn blob_delete(&self, blob_id: &str) -> Result<(), String> {
        self.0
            .execute("DELETE FROM blobs WHERE blob_id = ?1", params![blob_id])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn blob_usage_by_uploader(&self, uploader_fpr: &str) -> Result<(usize, u64), String> {
        let now = now_ms();
        self.0
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM blobs WHERE uploader_fpr = ?1 AND expires_at > ?2",
                params![uploader_fpr, now],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?.max(0) as usize,
                        r.get::<_, i64>(1)?.max(0) as u64,
                    ))
                },
            )
            .map_err(|e| e.to_string())
    }

    pub fn blob_total_bytes(&self) -> Result<u64, String> {
        let now = now_ms();
        self.0
            .query_row(
                "SELECT COALESCE(SUM(size), 0) FROM blobs WHERE expires_at > ?1",
                params![now],
                |r| Ok(r.get::<_, i64>(0)?.max(0) as u64),
            )
            .map_err(|e| e.to_string())
    }

    pub fn blob_list_expired(&self, limit: usize) -> Result<Vec<String>, String> {
        let now = now_ms();
        let mut stmt = self
            .0
            .prepare("SELECT blob_id FROM blobs WHERE expires_at <= ?1 ORDER BY expires_at ASC LIMIT ?2")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![now, limit as i64], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem_store() -> Store {
        open(Path::new(":memory:")).unwrap()
    }

    #[test]
    fn account_roundtrip() {
        let s = mem_store();
        assert!(s.account_get("ab").unwrap().is_none());
        s.account_upsert("ab", "PUB", Some("BUNDLE1"), None).unwrap();
        assert_eq!(s.account_get_discoverable("ab").unwrap(), Some(true));
        assert!(s.account_set_discoverable("ab", false).unwrap());
        assert_eq!(s.account_get_discoverable("ab").unwrap(), Some(false));
        // 省略 discoverable 时保留已有设置
        s.account_upsert("ab", "PUB2", None, None).unwrap();
        assert_eq!(s.account_get_discoverable("ab").unwrap(), Some(false));
        assert_eq!(s.account_get("ab").unwrap().unwrap(), "PUB2");
        let (pk, bundle) = s.account_get_full("ab").unwrap().unwrap();
        assert_eq!(pk, "PUB2");
        assert_eq!(bundle, None);
        s.account_upsert("ab", "PUB2", Some("BUNDLE2"), Some(true)).unwrap();
        assert_eq!(s.account_get_discoverable("ab").unwrap(), Some(true));
        assert_eq!(s.account_get_full("ab").unwrap().unwrap().1.unwrap(), "BUNDLE2");
        let list = s.account_list_discoverable().unwrap();
        assert_eq!(list.len(), 1);
        assert!(list[0].has_bundle);
    }

    #[test]
    fn migrate_legacy_accounts_adds_discoverable_default_true() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE accounts (
                    fingerprint TEXT PRIMARY KEY,
                    public_key TEXT NOT NULL,
                    bundle TEXT,
                    created_at INTEGER NOT NULL
                );
                INSERT INTO accounts (fingerprint, public_key, bundle, created_at)
                VALUES ('aa', 'PUB_AA', NULL, 123);",
            )
            .unwrap();
        }
        let s = open(&db_path).unwrap();
        assert_eq!(s.account_get_discoverable("aa").unwrap(), Some(true));
        assert_eq!(s.account_list_discoverable().unwrap().len(), 1);
    }

    #[test]
    fn normalize_fingerprint() {
        assert_eq!(normalize_fpr(" AB12 cd34 "), "ab12cd34");
        assert_eq!(normalize_fpr("ABCD EF12"), "abcdef12");
    }

    #[test]
    fn group_lifecycle() {
        let s = mem_store();
        s.group_create("g_1", "项目群", "aa", &["aa".into(), "bb".into()]).unwrap();
        let (name, creator) = s.group_get("g_1").unwrap().unwrap();
        assert_eq!((name.as_str(), creator.as_str()), ("项目群", "aa"));
        assert_eq!(s.group_members("g_1").unwrap(), vec!["aa", "bb"]);
        s.group_member_add("g_1", "cc").unwrap();
        s.group_member_remove("g_1", "bb").unwrap();
        assert_eq!(s.group_members("g_1").unwrap(), vec!["aa", "cc"]);
    }

    #[test]
    fn queue_push_peek_and_ack() {
        let s = mem_store();
        s.queue_push("bb", "aa", None, "M1", r#"["b1"]"#, 86400).unwrap();
        s.queue_push("bb", "aa", Some("g_1"), "M2", r#"["b2","b3"]"#, 86400).unwrap();
        assert_eq!(s.queue_count("bb").unwrap(), 2);

        // peek 不删除
        let peeked = s.queue_peek("bb", 10).unwrap();
        assert_eq!(peeked.len(), 2);
        assert_eq!(peeked[0].3, None); // group_id
        assert_eq!(peeked[1].3, Some("g_1".into()));
        assert_eq!(s.queue_count("bb").unwrap(), 2);

        // 他人不能 ACK 删除 bb 的队列
        assert_eq!(s.queue_ack("aa", &[peeked[0].0]).unwrap(), 0);
        assert_eq!(s.queue_count("bb").unwrap(), 2);

        // bb 显式 ACK 逐条删除
        assert_eq!(s.queue_ack("bb", &[peeked[0].0]).unwrap(), 1);
        assert_eq!(s.queue_count("bb").unwrap(), 1);
        assert_eq!(s.queue_ack("bb", &[peeked[1].0]).unwrap(), 1);
        assert_eq!(s.queue_count("bb").unwrap(), 0);

        // TTL 过期即被清理
        s.queue_push("bb", "aa", None, "M3", "[]", -1).unwrap();
        assert_eq!(s.queue_count("bb").unwrap(), 0);
    }

    #[test]
    fn sessions() {
        let s = mem_store();
        s.session_put("hash1", "aa").unwrap();
        s.session_put("hash2", "aa").unwrap();
        s.session_put("hash3", "bb").unwrap();
        assert_eq!(s.session_fpr("hash1").unwrap().unwrap(), "aa");
        assert!(s.session_fpr("nope").unwrap().is_none());
        assert_eq!(s.session_delete("hash1").unwrap(), 1);
        assert!(s.session_fpr("hash1").unwrap().is_none());
        assert_eq!(s.session_delete_for_fpr("aa").unwrap(), 1);
        assert!(s.session_fpr("hash2").unwrap().is_none());
        assert_eq!(s.session_fpr("hash3").unwrap().unwrap(), "bb");
    }

    #[test]
    fn p0_01_v22_legacy_queue_migration_dedup_quarantine_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("v22_legacy.db");
        let now = now_ms();
        let future_early = now + 100_000;
        let future_late = now + 500_000;
        let expired = now - 60_000;
        {
            // 精确复现 dca4e4a (v26.12.22) 建表结构：无唯一索引、无 to_device_id/from_device_id/kind/notify_sender、无 devices
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE accounts (
                    fingerprint TEXT PRIMARY KEY,
                    public_key TEXT NOT NULL,
                    bundle TEXT,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE groups (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    creator TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE group_members (
                    group_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    PRIMARY KEY (group_id, fingerprint)
                );
                CREATE TABLE queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    to_fpr TEXT NOT NULL,
                    from_fpr TEXT NOT NULL,
                    group_id TEXT,
                    msg_id TEXT NOT NULL,
                    blocks TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE INDEX idx_queue_to ON queue(to_fpr);
                CREATE TABLE sessions (
                    token_hash TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                "#,
            )
            .unwrap();

            // 1. 相同载荷重复重试（id=1 与 id=2），应保留 id=1 且 expires_at 取较大值
            conn.execute(
                "INSERT INTO queue (to_fpr, from_fpr, group_id, msg_id, blocks, created_at, expires_at)
                 VALUES ('bob', 'alice', NULL, 'RETRY001', '[\"blk1\"]', ?1, ?2)",
                params![now - 5000, future_early],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO queue (to_fpr, from_fpr, group_id, msg_id, blocks, created_at, expires_at)
                 VALUES ('bob', 'alice', NULL, 'RETRY001', '[\"blk1\"]', ?1, ?2)",
                params![now - 4000, future_late],
            )
            .unwrap();

            // 2. 冲突载荷重复（id=3 与 id=4 blocks 不同），应保留 id=3 并将 id=4 隔离至 queue_migration_quarantine
            conn.execute(
                "INSERT INTO queue (to_fpr, from_fpr, group_id, msg_id, blocks, created_at, expires_at)
                 VALUES ('bob', 'alice', NULL, 'CONFLICT01', '[\"orig\"]', ?1, ?2)",
                params![now - 3000, future_early],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO queue (to_fpr, from_fpr, group_id, msg_id, blocks, created_at, expires_at)
                 VALUES ('bob', 'alice', NULL, 'CONFLICT01', '[\"different\"]', ?1, ?2)",
                params![now - 2000, future_late],
            )
            .unwrap();

            // 3. 两条都已过期的重复行，应全部在建索引前删除
            conn.execute(
                "INSERT INTO queue (to_fpr, from_fpr, group_id, msg_id, blocks, created_at, expires_at)
                 VALUES ('bob', 'alice', NULL, 'EXPIRED01', '[\"exp\"]', ?1, ?2)",
                params![now - 90_000, expired],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO queue (to_fpr, from_fpr, group_id, msg_id, blocks, created_at, expires_at)
                 VALUES ('bob', 'alice', NULL, 'EXPIRED01', '[\"exp\"]', ?1, ?2)",
                params![now - 80_000, expired],
            )
            .unwrap();
        }

        // 首次打开：必须成功，且保留原队列顺序、合并最大有效期、隔离冲突行
        {
            let s = open(&db_path).unwrap();
            let rows = s.queue_peek("bob", 10).unwrap();
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0].0, 1);
            assert_eq!(rows[0].4, "RETRY001");
            assert_eq!(rows[0].5, r#"["blk1"]"#);
            assert_eq!(rows[1].0, 3);
            assert_eq!(rows[1].4, "CONFLICT01");
            assert_eq!(rows[1].5, r#"["orig"]"#);

            let retry_exp: i64 = s
                .0
                .query_row("SELECT expires_at FROM queue WHERE id = 1", [], |r| r.get(0))
                .unwrap();
            assert_eq!(retry_exp, future_late);

            let quarantined = s.quarantine_list().unwrap();
            assert_eq!(quarantined.len(), 1);
            assert_eq!(quarantined[0].orig_queue_id, 4);
            assert_eq!(quarantined[0].msg_id, "CONFLICT01");
            assert_eq!(quarantined[0].blocks, r#"["different"]"#);
            assert_eq!(quarantined[0].reason, "conflicting_duplicate_payload");
        }

        // 二次重开：必须幂等成功，数据与隔离表保持不变
        {
            let s2 = open(&db_path).unwrap();
            assert_eq!(s2.queue_count("bob").unwrap(), 2);
            assert_eq!(s2.quarantine_list().unwrap().len(), 1);
        }
    }

    #[test]
    fn p0_01_partially_upgraded_db_preserves_notify_sender_and_reconciles() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("partial.db");
        let now = now_ms();
        let exp1 = now + 100_000;
        let exp2 = now + 200_000;
        {
            // 模拟已补列但未创建 idx_queue_dedup_v5 的半升级库，且含 notify_sender=0 与 1 的相同重试
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE accounts (fingerprint TEXT PRIMARY KEY, public_key TEXT NOT NULL, bundle TEXT, created_at INTEGER NOT NULL, discoverable INTEGER NOT NULL DEFAULT 1);
                CREATE TABLE groups (id TEXT PRIMARY KEY, name TEXT NOT NULL, creator TEXT NOT NULL, created_at INTEGER NOT NULL);
                CREATE TABLE group_members (group_id TEXT NOT NULL, fingerprint TEXT NOT NULL, PRIMARY KEY (group_id, fingerprint));
                CREATE TABLE queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    to_fpr TEXT NOT NULL,
                    to_device_id TEXT NOT NULL DEFAULT '',
                    from_fpr TEXT NOT NULL,
                    from_device_id TEXT NOT NULL DEFAULT '',
                    group_id TEXT,
                    msg_id TEXT NOT NULL,
                    blocks TEXT NOT NULL,
                    kind TEXT NOT NULL DEFAULT 'msg',
                    notify_sender INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, device_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
                "#,
            )
            .unwrap();
            conn.execute(
                "INSERT INTO queue (to_fpr, to_device_id, from_fpr, group_id, msg_id, blocks, kind, notify_sender, created_at, expires_at)
                 VALUES ('bob', '', 'alice', NULL, 'N1', '[\"b\"]', 'msg', 0, ?1, ?2)",
                params![now - 2000, exp1],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO queue (to_fpr, to_device_id, from_fpr, group_id, msg_id, blocks, kind, notify_sender, created_at, expires_at)
                 VALUES ('bob', '', 'alice', NULL, 'N1', '[\"b\"]', 'msg', 1, ?1, ?2)",
                params![now - 1000, exp2],
            )
            .unwrap();
        }
        let s = open(&db_path).unwrap();
        let (id, notify, exp): (i64, i64, i64) = s
            .0
            .query_row(
                "SELECT id, notify_sender, expires_at FROM queue WHERE msg_id = 'N1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(id, 1);
        assert_eq!(notify, 1);
        assert_eq!(exp, exp2);
    }

    #[test]
    fn p2_01_session_insert_failure_rolls_back_device_account_and_discoverable() {
        let s = mem_store();
        // 注入 sessions 写入失败触发器，模拟会话落盘故障
        s.0.execute_batch(
            "CREATE TRIGGER fail_sessions_insert BEFORE INSERT ON sessions
             BEGIN SELECT RAISE(ABORT, 'injected_session_write_error'); END;",
        )
        .unwrap();

        let err_reg = s
            .register_commit_atomic(
                "aa",
                "PUB_AA",
                None,
                Some(false),
                "dev_000001",
                "Laptop",
                16,
                "tok_hash_1",
            )
            .unwrap_err();
        assert!(err_reg.contains("injected_session_write_error"));
        assert!(s.account_get("aa").unwrap().is_none(), "account must roll back");
        assert_eq!(s.device_count("aa").unwrap(), 0, "device must roll back");
        assert!(s.session_get("tok_hash_1").unwrap().is_none());

        // 先移除触发器创建账号，再恢复触发器验证 auth_commit_atomic 同样完整回滚
        s.0.execute_batch("DROP TRIGGER fail_sessions_insert;").unwrap();
        s.account_upsert("bb", "PUB_BB", None, Some(true)).unwrap();
        s.0.execute_batch(
            "CREATE TRIGGER fail_sessions_insert BEFORE INSERT ON sessions
             BEGIN SELECT RAISE(ABORT, 'injected_auth_session_error'); END;",
        )
        .unwrap();
        let err_auth = s
            .auth_commit_atomic(
                "bb",
                None,
                Some(false),
                "dev_000002",
                "Phone",
                16,
                "tok_hash_2",
            )
            .unwrap_err();
        assert!(err_auth.contains("injected_auth_session_error"));
        assert_eq!(s.device_count("bb").unwrap(), 0, "auth device must roll back");
        assert_eq!(s.account_get_discoverable("bb").unwrap(), Some(true), "discoverable must roll back");
        assert!(s.session_get("tok_hash_2").unwrap().is_none());
    }
}
