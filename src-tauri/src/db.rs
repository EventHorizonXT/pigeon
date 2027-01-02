use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};

pub fn open(path: &std::path::Path) -> Result<Connection, String> {
    let conn = Connection::open(path).map_err(|e| e.to_string())?;
    conn.execute_batch(
        r#"
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS identity (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            name TEXT NOT NULL,
            email TEXT NOT NULL DEFAULT '',
            public_key TEXT NOT NULL,
            private_key TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            curve TEXT NOT NULL DEFAULT 'curve25519',
            has_passphrase INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS contacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            public_key TEXT,
            fingerprint TEXT,
            verified INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            contact_id INTEGER,
            direction TEXT NOT NULL,
            body TEXT NOT NULL,
            msg_id TEXT NOT NULL DEFAULT '',
            blocks TEXT NOT NULL DEFAULT '[]',
            signature_ok INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_messages_contact ON messages(contact_id, created_at);

        CREATE TABLE IF NOT EXISTS partial_messages (
            msg_id TEXT PRIMARY KEY,
            total INTEGER NOT NULL,
            received TEXT NOT NULL,
            context_contact_id INTEGER,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        "#,
    )
    .map_err(|e| e.to_string())?;
    migrate(&conn)?;
    Ok(conn)
}

/// 旧库增量迁移：按需补充列与表
fn migrate(conn: &Connection) -> Result<(), String> {
    // groups 表
    let has_groups: bool = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'groups'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|n| n > 0)
        .map_err(|e| e.to_string())?;
    if !has_groups {
        conn.execute_batch(
            r#"
            CREATE TABLE groups (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                creator TEXT NOT NULL,
                members TEXT NOT NULL,
                membership_unverified INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );
            "#,
        )
        .map_err(|e| e.to_string())?;
    } else {
        let g_cols: Vec<String> = {
            let mut stmt = conn.prepare("PRAGMA table_info(groups)").map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| e.to_string())?;
            rows.filter_map(|r| r.ok()).collect()
        };
        if !g_cols.iter().any(|c| c == "membership_unverified") {
            conn.execute_batch(
                "ALTER TABLE groups ADD COLUMN membership_unverified INTEGER NOT NULL DEFAULT 0;",
            )
            .map_err(|e| e.to_string())?;
        }
    }

    // identity.pq_keys 列（抗量子密钥环，口令保护的 JSON）
    let id_cols: Vec<String> = {
        let mut stmt = conn.prepare("PRAGMA table_info(identity)").map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| e.to_string())?;
        rows.filter_map(|r| r.ok()).collect()
    };
    if !id_cols.iter().any(|c| c == "pq_keys") {
        conn.execute_batch("ALTER TABLE identity ADD COLUMN pq_keys TEXT;")
            .map_err(|e| e.to_string())?;
    }
    if !id_cols.iter().any(|c| c == "revoked_at") {
        conn.execute_batch("ALTER TABLE identity ADD COLUMN revoked_at INTEGER;")
            .map_err(|e| e.to_string())?;
    }

    // messages 列
    let mut stmt = conn.prepare("PRAGMA table_info(messages)").map_err(|e| e.to_string())?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| e.to_string())?
        .filter_map(|r| r.ok())
        .collect();
    drop(stmt);
    if !cols.iter().any(|c| c == "group_id") {
        conn.execute_batch("ALTER TABLE messages ADD COLUMN group_id TEXT;")
            .map_err(|e| e.to_string())?;
    }
    if !cols.iter().any(|c| c == "status") {
        conn.execute_batch("ALTER TABLE messages ADD COLUMN status TEXT NOT NULL DEFAULT 'local';")
            .map_err(|e| e.to_string())?;
    }
    if !cols.iter().any(|c| c == "sender_fpr") {
        conn.execute_batch("ALTER TABLE messages ADD COLUMN sender_fpr TEXT;")
            .map_err(|e| e.to_string())?;
    }
    if !cols.iter().any(|c| c == "channel") {
        conn.execute_batch("ALTER TABLE messages ADD COLUMN channel TEXT;")
            .map_err(|e| e.to_string())?;
    }
    if !cols.iter().any(|c| c == "endpoint_id") {
        conn.execute_batch("ALTER TABLE messages ADD COLUMN endpoint_id TEXT;")
            .map_err(|e| e.to_string())?;
    }
    // 消息分页游标索引（按会话 + 自增 id 升序及未归属部分索引，避免每页全表扫描）
    conn.execute_batch(
        r#"
        CREATE INDEX IF NOT EXISTS idx_messages_contact_id ON messages(contact_id, id);
        CREATE INDEX IF NOT EXISTS idx_messages_group_id ON messages(group_id, id);
        CREATE INDEX IF NOT EXISTS idx_messages_unassigned_id ON messages(contact_id, group_id, id)
            WHERE contact_id IS NULL AND group_id IS NULL;
        "#,
    )
    .map_err(|e| e.to_string())?;

    // file_transfers 表（持久化加密文件传输状态，支持锁屏/重启断点恢复）
    // 以及升级冲突隔离表（R2-P1-01 / R2-P1-02：保留冲突联系人与非等价重复消息，绝不静默丢弃）
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS file_transfers (
            storage_id TEXT PRIMARY KEY,
            file_id TEXT NOT NULL,
            sender_fpr TEXT NOT NULL DEFAULT '',
            direction TEXT NOT NULL,
            contact_id INTEGER,
            group_id TEXT,
            status TEXT NOT NULL,
            verified INTEGER NOT NULL DEFAULT 0,
            payload TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS contacts_migration_conflicts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            orig_id INTEGER NOT NULL,
            surviving_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            public_key TEXT,
            fingerprint TEXT,
            verified INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            migrated_at INTEGER NOT NULL,
            reason TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS messages_migration_conflicts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            orig_id INTEGER NOT NULL,
            orig_contact_id INTEGER,
            contact_id INTEGER,
            group_id TEXT,
            direction TEXT NOT NULL,
            body TEXT NOT NULL,
            msg_id TEXT NOT NULL,
            blocks TEXT NOT NULL,
            signature_ok INTEGER NOT NULL,
            status TEXT NOT NULL,
            sender_fpr TEXT,
            channel TEXT,
            created_at INTEGER NOT NULL,
            migrated_at INTEGER NOT NULL,
            reason TEXT NOT NULL
        );
        "#,
    )
    .map_err(|e| e.to_string())?;
    let mc_cols: Vec<String> = {
        let mut stmt = conn
            .prepare("PRAGMA table_info(messages_migration_conflicts)")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| e.to_string())?;
        rows.filter_map(|r| r.ok()).collect()
    };
    if !mc_cols.iter().any(|c| c == "orig_contact_id") {
        conn.execute_batch("ALTER TABLE messages_migration_conflicts ADD COLUMN orig_contact_id INTEGER;")
            .map_err(|e| e.to_string())?;
    }

    // P1-09, P1-10, R2-P1-01, R2-P1-02: 单事务原子清理历史重复联系人与重复消息、保留冲突记录并安装唯一约束索引
    let has_contacts_idx: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_contacts_fpr_unique'",
            [],
            |_| Ok(true),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .unwrap_or(false);
    let has_messages_idx: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_messages_dedup_v1'",
            [],
            |_| Ok(true),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .unwrap_or(false);

    if !has_contacts_idx || !has_messages_idx {
        let migrated_at_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| e.to_string())?;
        let mig_res = (|| -> Result<(), String> {
            // R2-P1-02: 在联系人重映射修改 messages.contact_id 之前，先快照每条消息的真实原始 orig_contact_id
            let mut orig_msg_contact_ids: std::collections::HashMap<i64, Option<i64>> =
                std::collections::HashMap::new();
            {
                let mut stmt = conn
                    .prepare("SELECT id, contact_id FROM messages")
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?)))
                    .map_err(|e| e.to_string())?;
                for r in rows {
                    let (mid, cid) = r.map_err(|e| e.to_string())?;
                    orig_msg_contact_ids.insert(mid, cid);
                }
            }

            if !has_contacts_idx {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, name, public_key, fingerprint, verified, created_at FROM contacts ORDER BY id ASC",
                    )
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map([], row_contact)
                    .map_err(|e| e.to_string())?;
                let mut all_contacts = Vec::new();
                for r in rows {
                    all_contacts.push(r.map_err(|e| e.to_string())?);
                }
                drop(stmt);

                let mut by_fpr: std::collections::BTreeMap<String, Vec<Contact>> =
                    std::collections::BTreeMap::new();
                for c in all_contacts {
                    match normalize_fpr_db(c.fingerprint.as_deref()) {
                        Some(norm) => by_fpr.entry(norm).or_default().push(c),
                        None => {
                            if c.fingerprint.is_some() {
                                conn.execute(
                                    "UPDATE contacts SET fingerprint = NULL WHERE id = ?1",
                                    params![c.id],
                                )
                                .map_err(|e| e.to_string())?;
                            }
                        }
                    }
                }
                let mut id_remap: std::collections::BTreeMap<String, i64> =
                    std::collections::BTreeMap::new();
                for (norm_fpr, group) in by_fpr {
                    let keep = &group[0];
                    if group.len() == 1 {
                        if keep.fingerprint.as_deref() != Some(norm_fpr.as_str()) {
                            conn.execute(
                                "UPDATE contacts SET fingerprint = ?1 WHERE id = ?2",
                                params![norm_fpr, keep.id],
                            )
                            .map_err(|e| e.to_string())?;
                        }
                        continue;
                    }

                    let classified: Vec<ClassifiedContactKey> = group
                        .iter()
                        .map(|c| classify_contact_key_for_migration(c.public_key.as_deref(), &norm_fpr))
                        .collect();

                    let mut bundle_indices: Vec<(usize, &str, u32, &str)> = Vec::new();
                    let mut distinct_anchors: std::collections::BTreeSet<&str> =
                        std::collections::BTreeSet::new();
                    let mut pgp_indices: Vec<(usize, &str)> = Vec::new();
                    let mut distinct_pgp_armors: std::collections::BTreeSet<&str> =
                        std::collections::BTreeSet::new();
                    for (idx, ck) in classified.iter().enumerate() {
                        match ck {
                            ClassifiedContactKey::Bundle {
                                anchor,
                                gen,
                                material_key,
                            } => {
                                distinct_anchors.insert(anchor.as_str());
                                bundle_indices.push((idx, anchor.as_str(), *gen, material_key.as_str()));
                            }
                            ClassifiedContactKey::PgpV1 { normalized_armor } => {
                                distinct_pgp_armors.insert(normalized_armor.as_str());
                                pgp_indices.push((idx, normalized_armor.as_str()));
                            }
                            ClassifiedContactKey::InvalidOrEmpty => {}
                        }
                    }

                    let best_pub;
                    let best_verified;
                    let mut best_name = keep.name.clone();
                    for c in &group {
                        if best_name.trim().is_empty() && !c.name.trim().is_empty() {
                            best_name = c.name.clone();
                        }
                    }

                    let conflict_reason: Option<&str>;
                    let winner_idx: usize;

                    if distinct_anchors.len() > 1 {
                        // R2-P1-01: 同一指纹下出现不同 PQ 身份锚点冲突 -> 强制重置 verified=false 并隔离全部非保留行供核查
                        winner_idx = 0;
                        best_pub = group[0].public_key.clone();
                        best_verified = false;
                        conflict_reason = Some("pq_anchor_conflict");
                    } else if !bundle_indices.is_empty() {
                        // 检查相同代次是否存在不同核心密钥材料冲突
                        let mut gen_to_mat: std::collections::BTreeMap<u32, &str> =
                            std::collections::BTreeMap::new();
                        let mut same_gen_conflict = false;
                        for &(_, _, gen, mat) in &bundle_indices {
                            if let Some(&prev_mat) = gen_to_mat.get(&gen) {
                                if prev_mat != mat {
                                    same_gen_conflict = true;
                                }
                            } else {
                                gen_to_mat.insert(gen, mat);
                            }
                        }
                        if same_gen_conflict {
                            winner_idx = 0;
                            best_pub = group[0].public_key.clone();
                            best_verified = false;
                            conflict_reason = Some("same_gen_bundle_conflict");
                        } else {
                            // 单一可信 PQ 锚点且无同代冲突：选择最高代次的有效 BundleV2（同代优先已验证，再优先最早 id）
                            let &(w_idx, _, _, w_mat) = bundle_indices
                                .iter()
                                .max_by(|a, b| {
                                    a.2.cmp(&b.2)
                                        .then_with(|| group[a.0].verified.cmp(&group[b.0].verified))
                                        .then_with(|| group[b.0].id.cmp(&group[a.0].id))
                                })
                                .unwrap();
                            winner_idx = w_idx;
                            best_pub = group[w_idx].public_key.clone();
                            // R2-P1-01: 仅当被选中的同一有效 BundleV2 密钥材料自身曾被验证时才继承 verified=true，
                            // 绝不将经典 PGP 的 verified=true 迁移至未验证的 BundleV2！
                            best_verified = group.iter().enumerate().any(|(i, c)| {
                                c.verified
                                    && matches!(
                                        &classified[i],
                                        ClassifiedContactKey::Bundle { material_key, .. } if material_key == w_mat
                                    )
                            });
                            conflict_reason = None;
                        }
                    } else if !pgp_indices.is_empty() {
                        if distinct_pgp_armors.len() > 1 {
                            winner_idx = 0;
                            best_pub = group[0].public_key.clone();
                            best_verified = false;
                            conflict_reason = Some("pgp_key_conflict");
                        } else {
                            let &(w_idx, w_armor) = pgp_indices
                                .iter()
                                .find(|&&(i, _)| group[i].verified)
                                .unwrap_or(&pgp_indices[0]);
                            winner_idx = w_idx;
                            best_pub = group[w_idx].public_key.clone();
                            best_verified = group.iter().enumerate().any(|(i, c)| {
                                c.verified
                                    && matches!(
                                        &classified[i],
                                        ClassifiedContactKey::PgpV1 { normalized_armor } if normalized_armor == w_armor
                                    )
                            });
                            conflict_reason = None;
                        }
                    } else {
                        winner_idx = 0;
                        best_pub = group[0].public_key.clone();
                        best_verified = false;
                        conflict_reason = None;
                    }

                    let winner_class = &classified[winner_idx];
                    for (idx, dup) in group.iter().enumerate() {
                        if idx == 0 {
                            // 若第 0 行的密钥被其他更优/有效记录替换且内容不同，保留其原始快照供审查
                            if winner_idx != 0
                                && classified[0] != *winner_class
                                && dup.public_key.as_deref().is_some_and(|s| !s.trim().is_empty())
                            {
                                conn.execute(
                                    "INSERT INTO contacts_migration_conflicts
                                     (orig_id, surviving_id, name, public_key, fingerprint, verified, created_at, migrated_at, reason)
                                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                                    params![
                                        dup.id,
                                        keep.id,
                                        dup.name,
                                        dup.public_key,
                                        dup.fingerprint,
                                        dup.verified as i64,
                                        dup.created_at,
                                        migrated_at_ms,
                                        conflict_reason.unwrap_or("displaced_key_material"),
                                    ],
                                )
                                .map_err(|e| e.to_string())?;
                            }
                            continue;
                        }
                        let should_quarantine = conflict_reason.is_some()
                            || (classified[idx] != *winner_class
                                && dup.public_key.as_deref().is_some_and(|s| !s.trim().is_empty()));
                        if should_quarantine {
                            conn.execute(
                                "INSERT INTO contacts_migration_conflicts
                                 (orig_id, surviving_id, name, public_key, fingerprint, verified, created_at, migrated_at, reason)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                                params![
                                    dup.id,
                                    keep.id,
                                    dup.name,
                                    dup.public_key,
                                    dup.fingerprint,
                                    dup.verified as i64,
                                    dup.created_at,
                                    migrated_at_ms,
                                    conflict_reason.unwrap_or("displaced_key_material"),
                                ],
                            )
                            .map_err(|e| e.to_string())?;
                        }
                        id_remap.insert(dup.id.to_string(), keep.id);
                        conn.execute(
                            "UPDATE messages SET contact_id = ?1 WHERE contact_id = ?2",
                            params![keep.id, dup.id],
                        )
                        .map_err(|e| e.to_string())?;
                        conn.execute(
                            "UPDATE file_transfers SET contact_id = ?1 WHERE contact_id = ?2",
                            params![keep.id, dup.id],
                        )
                        .map_err(|e| e.to_string())?;
                        conn.execute(
                            "UPDATE partial_messages SET context_contact_id = ?1 WHERE context_contact_id = ?2",
                            params![keep.id, dup.id],
                        )
                        .map_err(|e| e.to_string())?;
                        conn.execute("DELETE FROM contacts WHERE id = ?1", params![dup.id])
                            .map_err(|e| e.to_string())?;
                    }
                    conn.execute(
                        "UPDATE contacts SET name = ?1, public_key = ?2, fingerprint = ?3, verified = ?4 WHERE id = ?5",
                        params![best_name, best_pub, norm_fpr, best_verified as i64, keep.id],
                    )
                    .map_err(|e| e.to_string())?;
                }
                if !id_remap.is_empty() {
                    let mut merged_remap: std::collections::BTreeMap<String, i64> =
                        settings_get(conn, CONTACT_ID_REMAP_KEY)?
                            .and_then(|raw| serde_json::from_str(&raw).ok())
                            .unwrap_or_default();
                    for (old_k, new_id) in &id_remap {
                        merged_remap.insert(old_k.clone(), *new_id);
                    }
                    // 归并传递映射（a -> b, b -> c => a -> c）
                    let keys: Vec<String> = merged_remap.keys().cloned().collect();
                    for k in keys {
                        let mut target = merged_remap[&k];
                        let mut hops = 0;
                        while let Some(&next) = merged_remap.get(&target.to_string()) {
                            if next == target || hops > 16 {
                                break;
                            }
                            target = next;
                            hops += 1;
                        }
                        merged_remap.insert(k, target);
                    }
                    let remap_json =
                        serde_json::to_string(&merged_remap).map_err(|e| e.to_string())?;
                    settings_set(conn, CONTACT_ID_REMAP_KEY, &remap_json)?;
                }
                conn.execute_batch(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_contacts_fpr_unique ON contacts(fingerprint) WHERE fingerprint IS NOT NULL AND fingerprint != '';",
                )
                .map_err(|e| e.to_string())?;
            }

            if !has_messages_idx {
                // R2-P1-02: 仅当全部持久化字段（含 status、created_at、orig_contact_id）完全一致时才折叠；
                // 同正文不同投递进度/时间戳优先保留更优状态与最新时间，其余所有非等价行均携带 orig_contact_id 完整归档至 messages_migration_conflicts
                let mut stmt = conn
                    .prepare(
                        "SELECT id, contact_id, group_id, direction, body, msg_id, blocks, signature_ok, status, sender_fpr, channel, created_at
                         FROM messages
                         WHERE msg_id != ''
                         ORDER BY id ASC",
                    )
                    .map_err(|e| e.to_string())?;
                #[allow(clippy::type_complexity)]
                let rows = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, Option<i64>>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, String>(6)?,
                            r.get::<_, i64>(7)?,
                            r.get::<_, String>(8)?,
                            r.get::<_, Option<String>>(9)?,
                            r.get::<_, Option<String>>(10)?,
                            r.get::<_, i64>(11)?,
                        ))
                    })
                    .map_err(|e| e.to_string())?;
                let mut all_msgs = Vec::new();
                for r in rows {
                    all_msgs.push(r.map_err(|e| e.to_string())?);
                }
                drop(stmt);

                type DedupKey = (i64, String, String, String, String);
                let mut by_tuple: std::collections::BTreeMap<DedupKey, Vec<usize>> =
                    std::collections::BTreeMap::new();
                for (idx, m) in all_msgs.iter().enumerate() {
                    let group_sender_key = if m.2.is_some() && m.3 == "in" {
                        m.9.as_deref().unwrap_or("").to_lowercase()
                    } else {
                        String::new()
                    };
                    let key: DedupKey = (
                        m.1.unwrap_or(-1),
                        m.2.clone().unwrap_or_default(),
                        m.3.clone(),
                        m.5.clone(),
                        group_sender_key,
                    );
                    by_tuple.entry(key).or_default().push(idx);
                }
                for indices in by_tuple.values() {
                    if indices.len() <= 1 {
                        continue;
                    }
                    // 在同正文候选行中优先选择投递进度更高、时间戳更新的活跃行（并保留其原始 id 顺序作平局决胜）
                    let first_body = &all_msgs[indices[0]].4;
                    let survivor_pos = indices
                        .iter()
                        .copied()
                        .filter(|&i| &all_msgs[i].4 == first_body)
                        .max_by(|&a, &b| {
                            let ma = &all_msgs[a];
                            let mb = &all_msgs[b];
                            message_status_rank(&ma.8)
                                .cmp(&message_status_rank(&mb.8))
                                .then_with(|| ma.11.cmp(&mb.11))
                                .then_with(|| mb.0.cmp(&ma.0))
                        })
                        .unwrap_or(indices[0]);
                    let survivor = &all_msgs[survivor_pos];
                    let survivor_orig_cid = orig_msg_contact_ids
                        .get(&survivor.0)
                        .copied()
                        .flatten()
                        .or(survivor.1);

                    for &dup_idx in indices {
                        if dup_idx == survivor_pos {
                            continue;
                        }
                        let dup = &all_msgs[dup_idx];
                        let dup_orig_cid = orig_msg_contact_ids
                            .get(&dup.0)
                            .copied()
                            .flatten()
                            .or(dup.1);
                        let same_sender = dup.9.as_deref().map(|s| s.to_lowercase())
                            == survivor.9.as_deref().map(|s| s.to_lowercase());
                        let is_strictly_identical = dup.4 == survivor.4
                            && dup.6 == survivor.6
                            && dup.7 == survivor.7
                            && dup.8 == survivor.8
                            && dup.10 == survivor.10
                            && dup.11 == survivor.11
                            && same_sender
                            && dup_orig_cid == survivor_orig_cid;
                        if !is_strictly_identical {
                            conn.execute(
                                "INSERT INTO messages_migration_conflicts
                                 (orig_id, orig_contact_id, contact_id, group_id, direction, body, msg_id, blocks, signature_ok, status, sender_fpr, channel, created_at, migrated_at, reason)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                                params![
                                    dup.0,
                                    dup_orig_cid,
                                    dup.1,
                                    dup.2,
                                    dup.3,
                                    dup.4,
                                    dup.5,
                                    dup.6,
                                    dup.7,
                                    dup.8,
                                    dup.9,
                                    dup.10,
                                    dup.11,
                                    migrated_at_ms,
                                    "divergent_dedup_tuple",
                                ],
                            )
                            .map_err(|e| e.to_string())?;
                        }
                        conn.execute("DELETE FROM messages WHERE id = ?1", params![dup.0])
                            .map_err(|e| e.to_string())?;
                    }
                }
                conn.execute_batch(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_dedup_v1 ON messages(
                        COALESCE(contact_id, -1),
                        COALESCE(group_id, ''),
                        direction,
                        msg_id,
                        CASE WHEN group_id IS NOT NULL AND direction = 'in' THEN LOWER(COALESCE(sender_fpr, '')) ELSE '' END
                    ) WHERE msg_id != '';",
                )
                .map_err(|e| e.to_string())?;
            }
            Ok(())
        })();
        match mig_res {
            Ok(()) => {
                conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(e);
            }
        }
    }

    // P0-02：旧库（v26.12.15）若已存在身份但尚未写入 workspace_epoch_v1，则立即补齐非空初始代次
    let has_identity: i64 = conn
        .query_row("SELECT COUNT(*) FROM identity", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    if has_identity > 0 {
        let cur_epoch = read_workspace_epoch(conn)?;
        if cur_epoch.is_empty() {
            let init_epoch = next_epoch_token(None);
            settings_set(conn, WORKSPACE_EPOCH_KEY, &init_epoch)?;
        }
    }
    Ok(())
}

// ---------- 模型 ----------

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Identity {
    pub name: String,
    pub email: String,
    pub public_key: String,
    pub private_key: String,
    pub fingerprint: String,
    pub curve: String,
    pub has_passphrase: bool,
    #[serde(default)]
    pub pq_keys: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Contact {
    pub id: i64,
    pub name: String,
    pub public_key: Option<String>,
    pub fingerprint: Option<String>,
    pub verified: bool,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    pub id: i64,
    pub contact_id: Option<i64>,
    pub group_id: Option<String>,
    pub direction: String,
    pub body: String,
    pub msg_id: String,
    pub blocks: Vec<String>,
    pub signature_ok: bool,
    /// local（仅本地）| sent（已网络投递）| queued（服务端排队等待对方上线）
    pub status: String,
    pub sender_fpr: Option<String>,
    /// 持久化传输通道来源："relay" | "room" | "offline" | None（历史遗留）
    #[serde(default)]
    pub channel: Option<String>,
    /// 持久化独立房间端点 ID（用于多端点私聊锁屏/重启后精确路由）
    #[serde(default)]
    pub endpoint_id: Option<String>,
    pub created_at: i64,
}

pub const DEFAULT_MESSAGE_PAGE_SIZE: u32 = 200;
pub const MAX_MESSAGE_PAGE_SIZE: u32 = 1000;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MessagePageResult {
    pub items: Vec<Message>,
    pub next_after_id: Option<i64>,
    pub has_more: bool,
    pub max_id: i64,
    pub workspace_epoch: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MessageInsertResult {
    pub message: Message,
    pub inserted: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MessageReplaceResult {
    pub replaced: bool,
    pub message: Option<Message>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MessageStatusUpdateResult {
    pub updated: bool,
    #[serde(default)]
    pub current_status: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MessageDeleteResult {
    pub deleted: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ContactDeleteResult {
    pub deleted: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub id: String,
    pub name: String,
    pub creator: String,
    /// JSON: ["fpr", ...]
    pub members: Vec<String>,
    /// 历史导入尚未获得中继权威 group_state 确认的群组标记（P1-03：与群记录同事务原子持久化）
    #[serde(default)]
    pub membership_unverified: bool,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PartialMessage {
    pub msg_id: String,
    pub total: i64,
    pub received: String,
    pub context_contact_id: Option<i64>,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct IdentityGateStatus {
    pub exists: bool,
    pub has_passphrase: bool,
    pub workspace_epoch: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct IdentityGuardResult {
    pub identity: Identity,
    pub workspace_epoch: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FailedUnlockResult {
    pub count: i64,
    pub reached_limit: bool,
    pub workspace_epoch: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SettingEntry {
    pub key: String,
    pub value: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SettingsGuardResult {
    pub workspace_epoch: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentVerifiedMeta {
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub plain_size: Option<u64>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub total_chunks: Option<u32>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PersistedFileTransfer {
    pub storage_id: String,
    pub file_id: String,
    pub sender_fpr: String,
    pub direction: String,
    pub contact_id: Option<i64>,
    pub group_id: Option<String>,
    pub status: String,
    pub verified: bool,
    pub payload: String,
    pub updated_at: i64,
}

// ---------- 内部读取辅助 ----------

fn row_identity(row: &Row) -> rusqlite::Result<Identity> {
    Ok(Identity {
        name: row.get(0)?,
        email: row.get(1)?,
        public_key: row.get(2)?,
        private_key: row.get(3)?,
        fingerprint: row.get(4)?,
        curve: row.get(5)?,
        has_passphrase: row.get::<_, i64>(6)? != 0,
        pq_keys: row.get(8)?,
        revoked_at: row.get(9)?,
        created_at: row.get(7)?,
    })
}

fn row_contact(row: &Row) -> rusqlite::Result<Contact> {
    Ok(Contact {
        id: row.get(0)?,
        name: row.get(1)?,
        public_key: row.get(2)?,
        fingerprint: row.get(3)?,
        verified: row.get::<_, i64>(4)? != 0,
        created_at: row.get(5)?,
    })
}

fn row_message(row: &Row) -> rusqlite::Result<Message> {
    let blocks_json: String = row.get(6)?;
    Ok(Message {
        id: row.get(0)?,
        contact_id: row.get(1)?,
        group_id: row.get(2)?,
        direction: row.get(3)?,
        body: row.get(4)?,
        msg_id: row.get(5)?,
        blocks: serde_json::from_str(&blocks_json).unwrap_or_default(),
        signature_ok: row.get::<_, i64>(7)? != 0,
        status: row.get(8)?,
        sender_fpr: row.get(9)?,
        channel: row.get(10)?,
        endpoint_id: row.get(11)?,
        created_at: row.get(12)?,
    })
}

const MSG_COLS: &str =
    "id, contact_id, group_id, direction, body, msg_id, blocks, signature_ok, status, sender_fpr, channel, endpoint_id, created_at";

const CONTACT_ID_REMAP_KEY: &str = "pigeon_contact_id_remap_v1";

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClassifiedContactKey {
    Bundle {
        anchor: String,
        gen: u32,
        material_key: String,
    },
    PgpV1 {
        normalized_armor: String,
    },
    InvalidOrEmpty,
}

fn classify_contact_key_for_migration(raw: Option<&str>, norm_fpr: &str) -> ClassifiedContactKey {
    match pigeon_core::bundle::inspect_key_material_structural(raw) {
        pigeon_core::bundle::KeyMaterialInspection::BundleV2(b) => {
            if let Some(ref declared) = b.pgp_fpr {
                if normalize_fpr_db(Some(declared)).as_deref() != Some(norm_fpr) {
                    return ClassifiedContactKey::InvalidOrEmpty;
                }
            }
            let inspected_pgp = pigeon_core::pgp::inspect_public_key(&b.pgp).ok();
            if let Some(ref info) = inspected_pgp {
                if normalize_fpr_db(Some(&info.fingerprint)).as_deref() != Some(norm_fpr) {
                    return ClassifiedContactKey::InvalidOrEmpty;
                }
            } else if b.pgp_fpr.is_none() {
                return ClassifiedContactKey::InvalidOrEmpty;
            }
            let gen = b.gen.unwrap_or(1);
            if let (Some(ref sig), Some(_)) = (&b.pgp_sig, &inspected_pgp) {
                let Ok(payload) = pigeon_core::bundle::bundle_pgp_binding_payload(
                    b.v,
                    norm_fpr,
                    &b.ed_pk,
                    &b.mldsa_pk,
                    &b.kem_pk,
                    &b.x_pk,
                    gen,
                ) else {
                    return ClassifiedContactKey::InvalidOrEmpty;
                };
                if !pigeon_core::pgp::verify_detached_b64(&payload, sig, &b.pgp) {
                    return ClassifiedContactKey::InvalidOrEmpty;
                }
            }
            let anchor = pigeon_core::bundle::pq_identity_anchor(&b.ed_pk, &b.mldsa_pk);
            let material_key = format!(
                "{}|{}|{}|{}|{}",
                anchor,
                gen,
                b.kem_pk.trim(),
                b.x_pk.trim(),
                norm_fpr
            );
            ClassifiedContactKey::Bundle {
                anchor,
                gen,
                material_key,
            }
        }
        pigeon_core::bundle::KeyMaterialInspection::PgpV1 { pgp_armor } => {
            if let Ok(info) = pigeon_core::pgp::inspect_public_key(&pgp_armor) {
                if normalize_fpr_db(Some(&info.fingerprint)).as_deref() != Some(norm_fpr) {
                    return ClassifiedContactKey::InvalidOrEmpty;
                }
            }
            let normalized_armor = pgp_armor.replace("\r\n", "\n").trim().to_string();
            ClassifiedContactKey::PgpV1 { normalized_armor }
        }
        pigeon_core::bundle::KeyMaterialInspection::Empty
        | pigeon_core::bundle::KeyMaterialInspection::Invalid { .. } => {
            ClassifiedContactKey::InvalidOrEmpty
        }
    }
}

fn message_status_rank(status: &str) -> u8 {
    match status {
        "read" => 7,
        "sent" => 6,
        "queued" => 5,
        "sending" => 4,
        "local" => 3,
        "partial" => 2,
        "failed" => 1,
        _ => 0,
    }
}

fn normalize_fpr_db(raw: Option<&str>) -> Option<String> {
    let s = raw?;
    let norm: String = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_lowercase();
    if norm.is_empty() {
        None
    } else {
        Some(norm)
    }
}

// ---------- 命令实现 ----------

const WORKSPACE_EPOCH_KEY: &str = "workspace_epoch_v1";
const FAILED_UNLOCK_COUNT_KEY: &str = "failed_unlock_count";
const FAILED_WIPE_LIMIT_KEY: &str = "failed_wipe_limit";

fn next_epoch_token(prev: Option<&str>) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = prev
        .and_then(|s| s.split('-').next())
        .and_then(|n| n.parse::<u64>().ok())
        .unwrap_or(0)
        .wrapping_add(1);
    format!("{seq}-{nanos:x}")
}

fn read_workspace_epoch(conn: &Connection) -> Result<String, String> {
    Ok(settings_get(conn, WORKSPACE_EPOCH_KEY)?.unwrap_or_default())
}

fn check_expected_epoch(conn: &Connection, expected_epoch: Option<&str>) -> Result<String, String> {
    let cur = read_workspace_epoch(conn)?;
    if let Some(exp) = expected_epoch {
        if !exp.is_empty() && cur != exp {
            return Err("[WORKSPACE_EPOCH_MISMATCH] 身份状态已在其他会话中发生变更，本次写入已中止".into());
        }
    }
    Ok(cur)
}

fn parse_wipe_limit_str(raw: &str) -> i64 {
    match raw.trim().parse::<i64>() {
        Ok(n) if n > 0 => n.clamp(3, 20),
        _ => 0,
    }
}

pub fn identity_gate_status(conn: &Connection) -> Result<IdentityGateStatus, String> {
    let row: Option<i64> = conn
        .query_row("SELECT has_passphrase FROM identity WHERE id = 1", [], |r| r.get(0))
        .optional()
        .map_err(|e| e.to_string())?;
    let epoch = read_workspace_epoch(conn)?;
    match row {
        Some(hp) => Ok(IdentityGateStatus {
            exists: true,
            has_passphrase: hp != 0,
            workspace_epoch: epoch,
        }),
        None => Ok(IdentityGateStatus {
            exists: false,
            has_passphrase: false,
            workspace_epoch: epoch,
        }),
    }
}

pub fn identity_get(conn: &Connection) -> Result<Option<Identity>, String> {
    conn.query_row(
        "SELECT name, email, public_key, private_key, fingerprint, curve, has_passphrase, created_at, pq_keys, revoked_at FROM identity WHERE id = 1",
        [],
        row_identity,
    )
    .optional()
    .map_err(|e| e.to_string())
}

pub fn identity_save(
    conn: &Connection,
    identity: &Identity,
    expected_epoch: Option<&str>,
) -> Result<Identity, String> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    let res = (|| -> Result<Identity, String> {
        let cur_epoch = check_expected_epoch(conn, expected_epoch)?;
        // 防御性保护：拒绝静默覆盖另一份不同指纹的非空密钥环，也绝不允许清除已有 PQ 密钥环（P0-05）
        let prev_row: Option<(String, Option<String>)> = conn
            .query_row("SELECT fingerprint, pq_keys FROM identity WHERE id = 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some((existing_fpr, existing_pq)) = prev_row {
            if existing_fpr != identity.fingerprint {
                return Err("本机已存在其他身份，拒绝覆盖不同密钥环（请先显式清空原数据）".into());
            }
            if existing_pq.as_deref().map(|s| !s.is_empty()).unwrap_or(false)
                && identity.pq_keys.as_deref().unwrap_or("").is_empty()
            {
                return Err("拒绝清除已有抗量子密钥环（pqKeys 不能为空）".into());
            }
        }
        conn.execute(
            "INSERT OR REPLACE INTO identity (id, name, email, public_key, private_key, fingerprint, curve, has_passphrase, created_at, pq_keys, revoked_at)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                identity.name,
                identity.email,
                identity.public_key,
                identity.private_key,
                identity.fingerprint,
                identity.curve,
                identity.has_passphrase as i64,
                identity.created_at,
                identity.pq_keys,
                identity.revoked_at
            ],
        )
        .map_err(|e| e.to_string())?;
        let next_epoch = next_epoch_token(if cur_epoch.is_empty() { None } else { Some(&cur_epoch) });
        settings_set(conn, WORKSPACE_EPOCH_KEY, &next_epoch)?;
        Ok(identity.clone())
    })();
    match res {
        Ok(saved) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(saved)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

pub fn identity_create_if_empty(conn: &Connection, identity: &Identity) -> Result<IdentityGuardResult, String> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    let res = (|| -> Result<IdentityGuardResult, String> {
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM identity", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if count > 0 {
            return Err("本机已存在身份，已阻止覆盖。如需替换请先显式清空原数据。".into());
        }
        conn.execute(
            "INSERT INTO identity (id, name, email, public_key, private_key, fingerprint, curve, has_passphrase, created_at, pq_keys, revoked_at)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                identity.name,
                identity.email,
                identity.public_key,
                identity.private_key,
                identity.fingerprint,
                identity.curve,
                identity.has_passphrase as i64,
                identity.created_at,
                identity.pq_keys,
                identity.revoked_at
            ],
        )
        .map_err(|e| e.to_string())?;
        let prev_epoch = read_workspace_epoch(conn)?;
        let next_epoch = next_epoch_token(if prev_epoch.is_empty() { None } else { Some(&prev_epoch) });
        settings_set(conn, WORKSPACE_EPOCH_KEY, &next_epoch)?;
        Ok(IdentityGuardResult {
            identity: identity.clone(),
            workspace_epoch: next_epoch,
        })
    })();
    match res {
        Ok(out) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(out)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

pub fn identity_update_guarded(
    conn: &Connection,
    identity: &Identity,
    expected_epoch: &str,
) -> Result<IdentityGuardResult, String> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    let res = (|| -> Result<IdentityGuardResult, String> {
        let current_epoch = read_workspace_epoch(conn)?;
        // P0-02：强制要求非空且精确匹配持久代次，杜绝旧库空代次跳过检查
        if expected_epoch.is_empty() || current_epoch != expected_epoch {
            return Err("[WORKSPACE_EPOCH_MISMATCH] 身份状态已在其他会话中发生变更，本次写入已中止".into());
        }
        let prev_row: Option<(String, Option<String>)> = conn
            .query_row("SELECT fingerprint, pq_keys FROM identity WHERE id = 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((existing_fpr, existing_pq)) = prev_row else {
            return Err("当前身份不存在或已被清理，无法更新".into());
        };
        if !existing_fpr.eq_ignore_ascii_case(&identity.fingerprint) {
            return Err("拒绝以不同指纹覆盖既有身份".into());
        }
        if existing_pq.as_deref().map(|s| !s.is_empty()).unwrap_or(false)
            && identity.pq_keys.as_deref().unwrap_or("").is_empty()
        {
            return Err("拒绝清除已有抗量子密钥环（pqKeys 不能为空）".into());
        }
        conn.execute(
            "UPDATE identity SET name = ?1, email = ?2, public_key = ?3, private_key = ?4, fingerprint = ?5,
             curve = ?6, has_passphrase = ?7, created_at = ?8, pq_keys = ?9, revoked_at = ?10 WHERE id = 1",
            params![
                identity.name,
                identity.email,
                identity.public_key,
                identity.private_key,
                identity.fingerprint,
                identity.curve,
                identity.has_passphrase as i64,
                identity.created_at,
                identity.pq_keys,
                identity.revoked_at
            ],
        )
        .map_err(|e| e.to_string())?;
        let next_epoch = next_epoch_token(if current_epoch.is_empty() { None } else { Some(&current_epoch) });
        settings_set(conn, WORKSPACE_EPOCH_KEY, &next_epoch)?;
        Ok(IdentityGuardResult {
            identity: identity.clone(),
            workspace_epoch: next_epoch,
        })
    })();
    match res {
        Ok(out) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(out)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// 原子替换工作区时单条联系人初始消息输入（R2-P1-01）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplacementMessageInput {
    pub direction: String,
    pub body: String,
    pub msg_id: String,
    pub blocks: Vec<String>,
    pub signature_ok: bool,
    pub status: String,
    pub sender_fpr: String,
    pub created_at: i64,
}

/// 原子替换工作区时单个联系人及关联消息输入（R2-P1-01）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplacementContactInput {
    pub name: String,
    pub public_key: String,
    pub fingerprint: String,
    pub verified: bool,
    pub created_at: i64,
    pub messages: Vec<ReplacementMessageInput>,
}

/// 单事务原子提交完整替换工作区（新身份 + 校验设置 + 全部模板联系人与消息），
/// 任何校验失败或写入异常均全事务回滚，杜绝留下半成品记录（R2-P1-01）。
pub fn commit_replacement_workspace_atomic(
    conn: &Connection,
    identity: &Identity,
    settings_entries: &[SettingEntry],
    contacts: &[ReplacementContactInput],
    expected_epoch: Option<&str>,
) -> Result<IdentityGuardResult, String> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    let res = (|| -> Result<IdentityGuardResult, String> {
        // R3-P1-02: 同一事务内强制校验全部工作区数据表均为空，杜绝旧联系人/消息/群组等残留数据带入新替换工作区
        for (sql, label) in [
            ("SELECT COUNT(*) FROM identity", "身份"),
            ("SELECT COUNT(*) FROM contacts", "联系人"),
            ("SELECT COUNT(*) FROM messages", "消息"),
            ("SELECT COUNT(*) FROM groups", "群组"),
            ("SELECT COUNT(*) FROM partial_messages", "分片缓存"),
            ("SELECT COUNT(*) FROM file_transfers", "文件传输日志"),
        ] {
            let count: i64 = conn
                .query_row(sql, [], |r| r.get(0))
                .map_err(|e| e.to_string())?;
            if count > 0 {
                return Err(format!(
                    "工作区非空（存在残留{label}数据），拒绝原子写入替换工作区"
                ));
            }
        }
        if let Some(exp) = expected_epoch.filter(|e| !e.is_empty() && *e != "__EMPTY__") {
            let cur_epoch = read_workspace_epoch(conn)?;
            if cur_epoch != exp {
                return Err("[WORKSPACE_EPOCH_MISMATCH] 工作区代次已变更，替换工作区提交已中止".into());
            }
        }
        conn.execute(
            "INSERT INTO identity (id, name, email, public_key, private_key, fingerprint, curve, has_passphrase, created_at, pq_keys, revoked_at)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                identity.name,
                identity.email,
                identity.public_key,
                identity.private_key,
                identity.fingerprint,
                identity.curve,
                identity.has_passphrase as i64,
                identity.created_at,
                identity.pq_keys,
                identity.revoked_at
            ],
        )
        .map_err(|e| e.to_string())?;
        for entry in settings_entries {
            settings_set(conn, &entry.key, &entry.value)?;
        }
        settings_set(conn, FAILED_UNLOCK_COUNT_KEY, "0")?;
        for contact in contacts {
            conn.execute(
                "INSERT INTO contacts (name, public_key, fingerprint, verified, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    contact.name,
                    contact.public_key,
                    contact.fingerprint,
                    contact.verified as i64,
                    contact.created_at
                ],
            )
            .map_err(|e| e.to_string())?;
            let contact_id = conn.last_insert_rowid();
            for m in &contact.messages {
                let blocks_json = serde_json::to_string(&m.blocks).map_err(|e| e.to_string())?;
                conn.execute(
                    "INSERT INTO messages (contact_id, group_id, direction, body, msg_id, blocks, signature_ok, status, sender_fpr, created_at)
                     VALUES (?1, NULL, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        contact_id,
                        m.direction,
                        m.body,
                        m.msg_id,
                        blocks_json,
                        m.signature_ok as i64,
                        m.status,
                        m.sender_fpr,
                        m.created_at
                    ],
                )
                .map_err(|e| e.to_string())?;
            }
        }
        let prev_epoch = read_workspace_epoch(conn)?;
        let next_epoch = next_epoch_token(if prev_epoch.is_empty() { None } else { Some(&prev_epoch) });
        settings_set(conn, WORKSPACE_EPOCH_KEY, &next_epoch)?;
        Ok(IdentityGuardResult {
            identity: identity.clone(),
            workspace_epoch: next_epoch,
        })
    })();
    match res {
        Ok(out) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(out)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// 单事务原子恢复完整身份备份（身份 + 证书 + 吊销记录），拒绝覆盖非空身份，任意失败全事务回滚（P0-05）
pub fn restore_full_backup_atomic(
    conn: &Connection,
    identity: &Identity,
    settings_entries: &[SettingEntry],
) -> Result<IdentityGuardResult, String> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    let res = (|| -> Result<IdentityGuardResult, String> {
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM identity", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if count > 0 {
            return Err("本机已存在身份，无法覆盖恢复完整备份。请先显式清空原数据。".into());
        }
        conn.execute(
            "INSERT INTO identity (id, name, email, public_key, private_key, fingerprint, curve, has_passphrase, created_at, pq_keys, revoked_at)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                identity.name,
                identity.email,
                identity.public_key,
                identity.private_key,
                identity.fingerprint,
                identity.curve,
                identity.has_passphrase as i64,
                identity.created_at,
                identity.pq_keys,
                identity.revoked_at
            ],
        )
        .map_err(|e| e.to_string())?;
        for entry in settings_entries {
            settings_set(conn, &entry.key, &entry.value)?;
        }
        settings_set(conn, FAILED_UNLOCK_COUNT_KEY, "0")?;
        let prev_epoch = read_workspace_epoch(conn)?;
        let next_epoch = next_epoch_token(if prev_epoch.is_empty() { None } else { Some(&prev_epoch) });
        settings_set(conn, WORKSPACE_EPOCH_KEY, &next_epoch)?;
        Ok(IdentityGuardResult {
            identity: identity.clone(),
            workspace_epoch: next_epoch,
        })
    })();
    match res {
        Ok(out) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(out)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

pub fn failed_unlock_increment(
    conn: &Connection,
    fallback_limit: i64,
    expected_epoch: Option<&str>,
) -> Result<FailedUnlockResult, String> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    let res = (|| -> Result<FailedUnlockResult, String> {
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM identity", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if count == 0 {
            return Err("身份已不存在，停止递增失败次数".into());
        }
        let cur_epoch = check_expected_epoch(conn, expected_epoch)?;
        let effective_limit = match settings_get(conn, FAILED_WIPE_LIMIT_KEY)? {
            Some(raw) => parse_wipe_limit_str(&raw),
            None => fallback_limit,
        };
        let cur: i64 = settings_get(conn, FAILED_UNLOCK_COUNT_KEY)?
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|&n| n >= 0)
            .unwrap_or(0);
        let next = cur.saturating_add(1);
        settings_set(conn, FAILED_UNLOCK_COUNT_KEY, &next.to_string())?;
        Ok(FailedUnlockResult {
            count: next,
            reached_limit: effective_limit > 0 && next >= effective_limit,
            workspace_epoch: cur_epoch,
        })
    })();
    match res {
        Ok(out) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(out)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

pub fn failed_unlock_reset(
    conn: &Connection,
    expected_epoch: Option<&str>,
) -> Result<SettingsGuardResult, String> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    let res = (|| -> Result<SettingsGuardResult, String> {
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM identity", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if count == 0 {
            return Err("身份已不存在，跳过重置失败次数".into());
        }
        let cur_epoch = check_expected_epoch(conn, expected_epoch)?;
        settings_set(conn, FAILED_UNLOCK_COUNT_KEY, "0")?;
        // P0-08: 解锁清零失败计数时同步推进工作区代次，使同代次之前挂起的旧抹除决定立即失效
        let next_epoch = next_epoch_token(if cur_epoch.is_empty() { None } else { Some(&cur_epoch) });
        settings_set(conn, WORKSPACE_EPOCH_KEY, &next_epoch)?;
        Ok(SettingsGuardResult {
            workspace_epoch: next_epoch,
        })
    })();
    match res {
        Ok(out) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(out)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// 原子批量更新受保护配置并校验持久代次（用于备用抹除口令、阈值+计数同事务更新，P0-03, P0-08, P2-06）
pub fn settings_batch_set_guarded(
    conn: &Connection,
    entries: &[SettingEntry],
    expected_epoch: &str,
    advance_epoch: bool,
) -> Result<SettingsGuardResult, String> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    let res = (|| -> Result<SettingsGuardResult, String> {
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM identity", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if count == 0 {
            return Err("当前身份不存在，无法更新安全配置".into());
        }
        let current_epoch = read_workspace_epoch(conn)?;
        if expected_epoch.is_empty() || current_epoch != expected_epoch {
            return Err("[WORKSPACE_EPOCH_MISMATCH] 身份状态已在其他会话中发生变更，本次写入已中止".into());
        }
        for entry in entries {
            settings_set(conn, &entry.key, &entry.value)?;
        }
        let out_epoch = if advance_epoch {
            let next = next_epoch_token(if current_epoch.is_empty() { None } else { Some(&current_epoch) });
            settings_set(conn, WORKSPACE_EPOCH_KEY, &next)?;
            next
        } else {
            current_epoch
        };
        Ok(SettingsGuardResult {
            workspace_epoch: out_epoch,
        })
    })();
    match res {
        Ok(out) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(out)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

pub fn contacts_list(conn: &Connection) -> Result<Vec<Contact>, String> {
    let mut stmt = conn
        .prepare("SELECT id, name, public_key, fingerprint, verified, created_at FROM contacts ORDER BY name")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], row_contact)
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

#[cfg(test)]
pub fn contact_add(conn: &Connection, c: &Contact) -> Result<Contact, String> {
    contact_add_guarded(conn, c, None, None)
}

pub fn contact_add_guarded(
    conn: &Connection,
    c: &Contact,
    clock_entry: Option<&SettingEntry>,
    expected_epoch: Option<&str>,
) -> Result<Contact, String> {
    let norm_fpr = normalize_fpr_db(c.fingerprint.as_deref());
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    let res = (|| -> Result<Contact, String> {
        let _ = check_expected_epoch(conn, expected_epoch)?;
        if let Some(ref fpr) = norm_fpr {
            let existing: Option<Contact> = conn
                .query_row(
                    "SELECT id, name, public_key, fingerprint, verified, created_at FROM contacts WHERE fingerprint = ?1",
                    params![fpr],
                    row_contact,
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some(found) = existing {
                return Ok(found);
            }
        }
        conn.execute(
            "INSERT INTO contacts (name, public_key, fingerprint, verified, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![c.name, c.public_key, norm_fpr, c.verified as i64, c.created_at],
        )
        .map_err(|e| e.to_string())?;
        let id = conn.last_insert_rowid();
        // P1-06: 与联系人新增在同一 SQLite 事务内原子提交加密同步时钟，任一失败整体回滚
        if let Some(entry) = clock_entry {
            settings_set(conn, &entry.key, &entry.value)?;
        }
        Ok(Contact {
            id,
            fingerprint: norm_fpr,
            ..c.clone()
        })
    })();
    match res {
        Ok(out) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(out)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

pub fn contact_update_guarded(
    conn: &Connection,
    c: &Contact,
    clock_entry: Option<&SettingEntry>,
    expected_epoch: Option<&str>,
) -> Result<Contact, String> {
    let norm_fpr = normalize_fpr_db(c.fingerprint.as_deref());
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    let res = (|| -> Result<Contact, String> {
        let _ = check_expected_epoch(conn, expected_epoch)?;
        conn.execute(
            "UPDATE contacts SET name = ?1, public_key = ?2, fingerprint = ?3, verified = ?4 WHERE id = ?5",
            params![c.name, c.public_key, norm_fpr, c.verified as i64, c.id],
        )
        .map_err(|e| e.to_string())?;
        // P1-06: 与联系人修改/改名/核验在同一 SQLite 事务内原子提交加密同步时钟，任一失败整体回滚
        if let Some(entry) = clock_entry {
            settings_set(conn, &entry.key, &entry.value)?;
        }
        Ok(Contact {
            fingerprint: norm_fpr,
            ..c.clone()
        })
    })();
    match res {
        Ok(out) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(out)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

#[cfg(test)]
pub fn contact_delete(conn: &Connection, id: i64) -> Result<(), String> {
    contact_delete_guarded(conn, id, None)
}

pub fn contact_delete_guarded(
    conn: &Connection,
    id: i64,
    expected_epoch: Option<&str>,
) -> Result<(), String> {
    let _ = contact_delete_conditional(conn, id, None, None, None, expected_epoch)?;
    Ok(())
}

/// P1-06 & R2-P1-02 & R3-P2-01: 单事务原子执行联系人条件删除（校验 expected_epoch + 覆盖活跃 messages 与迁移归档 messages_migration_conflicts 的最新消息时间戳前提 + 可选同步时钟墓碑与同步图片删除墓碑同事务提交）
pub fn contact_delete_conditional(
    conn: &Connection,
    id: i64,
    max_message_created_at: Option<i64>,
    clock_entry: Option<&SettingEntry>,
    tombstone_entry: Option<&SettingEntry>,
    expected_epoch: Option<&str>,
) -> Result<ContactDeleteResult, String> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    let res = (|| -> Result<ContactDeleteResult, String> {
        let _ = check_expected_epoch(conn, expected_epoch)?;
        let exists: bool = conn
            .query_row("SELECT 1 FROM contacts WHERE id = ?1", params![id], |_| Ok(true))
            .optional()
            .map_err(|e| e.to_string())?
            .unwrap_or(false);
        if !exists {
            if let Some(entry) = clock_entry {
                settings_set(conn, &entry.key, &entry.value)?;
            }
            if let Some(entry) = tombstone_entry {
                settings_set(conn, &entry.key, &entry.value)?;
            }
            return Ok(ContactDeleteResult {
                deleted: false,
                reason: Some("not_found".into()),
            });
        }
        if let Some(max_ts) = max_message_created_at {
            let latest_ts: Option<i64> = conn
                .query_row(
                    "SELECT MAX(ts) FROM (
                        SELECT created_at AS ts FROM messages WHERE contact_id = ?1
                        UNION ALL
                        SELECT created_at AS ts FROM messages_migration_conflicts WHERE contact_id = ?1 OR orig_contact_id = ?1
                    )",
                    params![id],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())?;
            if let Some(ts) = latest_ts {
                if ts > max_ts {
                    return Ok(ContactDeleteResult {
                        deleted: false,
                        reason: Some("newer_message".into()),
                    });
                }
            }
        }
        conn.execute("DELETE FROM messages WHERE contact_id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        conn.execute(
            "DELETE FROM messages_migration_conflicts WHERE contact_id = ?1 OR orig_contact_id = ?1",
            params![id],
        )
        .map_err(|e| e.to_string())?;
        conn.execute("DELETE FROM contacts WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        if let Some(entry) = clock_entry {
            settings_set(conn, &entry.key, &entry.value)?;
        }
        if let Some(entry) = tombstone_entry {
            settings_set(conn, &entry.key, &entry.value)?;
        }
        Ok(ContactDeleteResult {
            deleted: true,
            reason: None,
        })
    })();
    match res {
        Ok(out) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(out)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

pub fn messages_list(conn: &Connection, contact_id: Option<i64>) -> Result<Vec<Message>, String> {
    let collect = |rows: rusqlite::MappedRows<'_, fn(&Row) -> rusqlite::Result<Message>>| -> Result<Vec<Message>, String> {
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    };
    match contact_id {
        Some(cid) => {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT {MSG_COLS} FROM messages WHERE contact_id = ?1 ORDER BY created_at ASC, id ASC"
                ))
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![cid], row_message as fn(&Row) -> rusqlite::Result<Message>)
                .map_err(|e| e.to_string())?;
            collect(rows)
        }
        None => {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT {MSG_COLS} FROM messages WHERE contact_id IS NULL AND group_id IS NULL ORDER BY created_at ASC, id ASC"
                ))
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], row_message as fn(&Row) -> rusqlite::Result<Message>)
                .map_err(|e| e.to_string())?;
            collect(rows)
        }
    }
}

pub fn messages_list_by_group(conn: &Connection, group_id: &str) -> Result<Vec<Message>, String> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {MSG_COLS} FROM messages WHERE group_id = ?1 ORDER BY created_at ASC, id ASC"
        ))
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![group_id], row_message as fn(&Row) -> rusqlite::Result<Message>)
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

enum MessagePageScope<'a> {
    Contact(i64),
    Group(&'a str),
    Unassigned,
}

fn read_message_page(
    conn: &Connection,
    scope: MessagePageScope<'_>,
    after_id: Option<i64>,
    max_id: Option<i64>,
    limit: Option<u32>,
    expected_epoch: Option<&str>,
) -> Result<MessagePageResult, String> {
    let page_limit = limit
        .unwrap_or(DEFAULT_MESSAGE_PAGE_SIZE)
        .clamp(1, MAX_MESSAGE_PAGE_SIZE) as usize;
    let fetch_limit = (page_limit as i64) + 1;
    let started_tx = conn.is_autocommit();
    if started_tx {
        conn.execute_batch("BEGIN;").map_err(|e| e.to_string())?;
    }
    let res = (|| -> Result<MessagePageResult, String> {
        let workspace_epoch = check_expected_epoch(conn, expected_epoch)?;
        let effective_max_id = match max_id {
            Some(m) => m,
            None => conn
                .query_row("SELECT COALESCE(MAX(id), 0) FROM messages", [], |r| {
                    r.get::<_, i64>(0)
                })
                .map_err(|e| e.to_string())?,
        };
        if effective_max_id < 0 || after_id.is_some_and(|a| a >= effective_max_id) {
            return Ok(MessagePageResult {
                items: Vec::new(),
                next_after_id: None,
                has_more: false,
                max_id: effective_max_id,
                workspace_epoch,
            });
        }
        let collect = |rows: rusqlite::MappedRows<'_, fn(&Row) -> rusqlite::Result<Message>>| -> Result<Vec<Message>, String> {
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| e.to_string())?);
            }
            Ok(out)
        };
        let mut items = match (scope, after_id) {
            (MessagePageScope::Contact(cid), Some(after)) => {
                let mut stmt = conn
                    .prepare(&format!(
                        "SELECT {MSG_COLS} FROM messages WHERE contact_id = ?1 AND id > ?2 AND id <= ?3 ORDER BY id ASC LIMIT ?4"
                    ))
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(
                        params![cid, after, effective_max_id, fetch_limit],
                        row_message as fn(&Row) -> rusqlite::Result<Message>,
                    )
                    .map_err(|e| e.to_string())?;
                collect(rows)?
            }
            (MessagePageScope::Contact(cid), None) => {
                let mut stmt = conn
                    .prepare(&format!(
                        "SELECT {MSG_COLS} FROM messages WHERE contact_id = ?1 AND id <= ?2 ORDER BY id ASC LIMIT ?3"
                    ))
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(
                        params![cid, effective_max_id, fetch_limit],
                        row_message as fn(&Row) -> rusqlite::Result<Message>,
                    )
                    .map_err(|e| e.to_string())?;
                collect(rows)?
            }
            (MessagePageScope::Group(gid), Some(after)) => {
                let mut stmt = conn
                    .prepare(&format!(
                        "SELECT {MSG_COLS} FROM messages WHERE group_id = ?1 AND id > ?2 AND id <= ?3 ORDER BY id ASC LIMIT ?4"
                    ))
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(
                        params![gid, after, effective_max_id, fetch_limit],
                        row_message as fn(&Row) -> rusqlite::Result<Message>,
                    )
                    .map_err(|e| e.to_string())?;
                collect(rows)?
            }
            (MessagePageScope::Group(gid), None) => {
                let mut stmt = conn
                    .prepare(&format!(
                        "SELECT {MSG_COLS} FROM messages WHERE group_id = ?1 AND id <= ?2 ORDER BY id ASC LIMIT ?3"
                    ))
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(
                        params![gid, effective_max_id, fetch_limit],
                        row_message as fn(&Row) -> rusqlite::Result<Message>,
                    )
                    .map_err(|e| e.to_string())?;
                collect(rows)?
            }
            (MessagePageScope::Unassigned, Some(after)) => {
                let mut stmt = conn
                    .prepare(&format!(
                        "SELECT {MSG_COLS} FROM messages WHERE contact_id IS NULL AND group_id IS NULL AND id > ?1 AND id <= ?2 ORDER BY id ASC LIMIT ?3"
                    ))
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(
                        params![after, effective_max_id, fetch_limit],
                        row_message as fn(&Row) -> rusqlite::Result<Message>,
                    )
                    .map_err(|e| e.to_string())?;
                collect(rows)?
            }
            (MessagePageScope::Unassigned, None) => {
                let mut stmt = conn
                    .prepare(&format!(
                        "SELECT {MSG_COLS} FROM messages WHERE contact_id IS NULL AND group_id IS NULL AND id <= ?1 ORDER BY id ASC LIMIT ?2"
                    ))
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(
                        params![effective_max_id, fetch_limit],
                        row_message as fn(&Row) -> rusqlite::Result<Message>,
                    )
                    .map_err(|e| e.to_string())?;
                collect(rows)?
            }
        };
        let has_more = items.len() > page_limit;
        if has_more {
            items.truncate(page_limit);
        }
        let next_after_id = if has_more {
            items.last().map(|m| m.id)
        } else {
            None
        };
        Ok(MessagePageResult {
            items,
            next_after_id,
            has_more,
            max_id: effective_max_id,
            workspace_epoch,
        })
    })();
    if started_tx {
        match &res {
            Ok(_) => {
                conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            }
            Err(_) => {
                let _ = conn.execute_batch("ROLLBACK;");
            }
        }
    }
    res
}

pub fn messages_list_page(
    conn: &Connection,
    contact_id: Option<i64>,
    after_id: Option<i64>,
    max_id: Option<i64>,
    limit: Option<u32>,
    expected_epoch: Option<&str>,
) -> Result<MessagePageResult, String> {
    let scope = match contact_id {
        Some(cid) => MessagePageScope::Contact(cid),
        None => MessagePageScope::Unassigned,
    };
    read_message_page(conn, scope, after_id, max_id, limit, expected_epoch)
}

pub fn messages_list_by_group_page(
    conn: &Connection,
    group_id: &str,
    after_id: Option<i64>,
    max_id: Option<i64>,
    limit: Option<u32>,
    expected_epoch: Option<&str>,
) -> Result<MessagePageResult, String> {
    read_message_page(
        conn,
        MessagePageScope::Group(group_id),
        after_id,
        max_id,
        limit,
        expected_epoch,
    )
}

#[cfg(test)]
pub fn message_add(conn: &Connection, m: &Message) -> Result<Message, String> {
    message_add_if_absent_guarded(conn, m, None).map(|r| r.message)
}

pub fn message_add_guarded(
    conn: &Connection,
    m: &Message,
    expected_epoch: Option<&str>,
) -> Result<Message, String> {
    message_add_if_absent_guarded(conn, m, expected_epoch).map(|r| r.message)
}

pub fn message_add_if_absent_guarded(
    conn: &Connection,
    m: &Message,
    expected_epoch: Option<&str>,
) -> Result<MessageInsertResult, String> {
    message_add_if_absent_guarded_with_opts(conn, m, expected_epoch, false)
}

/// P1-10, P1-07 & Round-21 Important: 持久化层原子去重写入（按会话 contact_id/group_id + direction + 非空 msg_id + 群聊入站 sender_fpr 去重），
/// 当 require_owner_exists=true 时在同一 BEGIN IMMEDIATE 事务内强校验所属联系人/群组仍存在，杜绝删会话并发窗口插入孤儿消息。
fn normalize_opt_nonempty(v: Option<&str>) -> Option<String> {
    v.and_then(|s| {
        let t = s.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    })
}

/// R4-5: SQLite RAII 事务守卫——确保任意路径（含 DELETE 后 INSERT 失败或 COMMIT 自身返回错误）
/// 只要连接仍处于未结束事务中，Drop 必定回滚，绝不污染复用连接。
struct SqliteTxGuard<'a> {
    conn: &'a Connection,
}

impl<'a> SqliteTxGuard<'a> {
    fn begin_immediate(conn: &'a Connection) -> Result<Self, String> {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| e.to_string())?;
        Ok(Self { conn })
    }

    fn commit(self) -> Result<(), String> {
        let res = self.conn.execute_batch("COMMIT;").map_err(|e| e.to_string());
        if res.is_ok() {
            std::mem::forget(self);
        }
        res
    }

    fn commit_with_rollback_status(self) -> Result<(), (String, bool)> {
        let conn = self.conn;
        let res = conn.execute_batch("COMMIT;").map_err(|e| e.to_string());
        if res.is_ok() {
            std::mem::forget(self);
            return Ok(());
        }
        let err = res.unwrap_err();
        if !conn.is_autocommit() {
            let _ = conn.execute_batch("ROLLBACK;");
        }
        let rolled_back = conn.is_autocommit();
        std::mem::forget(self);
        Err((err, rolled_back))
    }

    fn rollback(self) {
        if !self.conn.is_autocommit() {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
        std::mem::forget(self);
    }

    fn rollback_checked(self) -> bool {
        let conn = self.conn;
        if !conn.is_autocommit() {
            let _ = conn.execute_batch("ROLLBACK;");
        }
        let rolled_back = conn.is_autocommit();
        std::mem::forget(self);
        rolled_back
    }
}

impl Drop for SqliteTxGuard<'_> {
    fn drop(&mut self) {
        if !self.conn.is_autocommit() {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
    }
}

pub fn message_add_if_absent_guarded_with_opts(
    conn: &Connection,
    m: &Message,
    expected_epoch: Option<&str>,
    require_owner_exists: bool,
) -> Result<MessageInsertResult, String> {
    let blocks_json = serde_json::to_string(&m.blocks).map_err(|e| e.to_string())?;
    let trimmed_msg_id = m.msg_id.trim();
    let (norm_channel, norm_endpoint_id) = validate_message_add_contract(
        &m.direction,
        m.channel.as_deref(),
        &m.status,
        m.endpoint_id.as_deref(),
    )?;
    let tx = SqliteTxGuard::begin_immediate(conn)?;
    let res = (|| -> Result<MessageInsertResult, String> {
        let _ = check_expected_epoch(conn, expected_epoch)?;
        if require_owner_exists {
            if let Some(cid) = m.contact_id {
                let exists: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM contacts WHERE id = ?1",
                        params![cid],
                        |r| r.get(0),
                    )
                    .map_err(|e| e.to_string())?;
                if exists == 0 {
                    return Err("目标联系人已不存在，已拒绝写入孤儿消息".into());
                }
            }
            if let Some(ref gid) = m.group_id {
                let exists: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM groups WHERE id = ?1",
                        params![gid],
                        |r| r.get(0),
                    )
                    .map_err(|e| e.to_string())?;
                if exists == 0 {
                    return Err("目标群组已不存在，已拒绝写入孤儿消息".into());
                }
            }
        }
        if !trimmed_msg_id.is_empty() {
            let group_sender_key = if m.group_id.is_some() && m.direction == "in" {
                m.sender_fpr
                    .as_deref()
                    .map(|s| s.to_lowercase())
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let existing: Option<Message> = conn
                .query_row(
                    &format!(
                        "SELECT {MSG_COLS} FROM messages
                         WHERE COALESCE(contact_id, -1) = COALESCE(?1, -1)
                           AND COALESCE(group_id, '') = COALESCE(?2, '')
                           AND direction = ?3
                           AND msg_id = ?4
                           AND (CASE WHEN group_id IS NOT NULL AND direction = 'in' THEN LOWER(COALESCE(sender_fpr, '')) ELSE '' END) = ?5
                         LIMIT 1"
                    ),
                    params![
                        m.contact_id,
                        m.group_id,
                        m.direction,
                        trimmed_msg_id,
                        group_sender_key
                    ],
                    row_message,
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some(found) = existing {
                return Ok(MessageInsertResult {
                    message: found,
                    inserted: false,
                });
            }
        }
        conn.execute(
            "INSERT INTO messages (contact_id, group_id, direction, body, msg_id, blocks, signature_ok, status, sender_fpr, channel, endpoint_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                m.contact_id,
                m.group_id,
                m.direction,
                m.body,
                trimmed_msg_id,
                blocks_json,
                m.signature_ok as i64,
                m.status,
                m.sender_fpr,
                norm_channel,
                norm_endpoint_id,
                m.created_at
            ],
        )
        .map_err(|e| e.to_string())?;
        let id = conn.last_insert_rowid();
        Ok(MessageInsertResult {
            message: Message {
                id,
                msg_id: trimmed_msg_id.to_string(),
                channel: norm_channel,
                endpoint_id: norm_endpoint_id,
                ..m.clone()
            },
            inserted: true,
        })
    })();
    match res {
        Ok(out) => {
            tx.commit()?;
            Ok(out)
        }
        Err(e) => {
            tx.rollback();
            Err(e)
        }
    }
}

/// 更新消息投递状态（网络发送确认）
#[cfg(test)]
pub fn message_set_status(conn: &Connection, id: i64, status: &str) -> Result<MessageStatusUpdateResult, String> {
    message_set_status_guarded(conn, id, status, None)
}

/// R6-10: 集中式消息状态、通道与替换配对契约校验（与 TS messageDbContract.ts 100% 对称）
fn is_valid_message_status(status: &str) -> bool {
    matches!(
        status,
        "local" | "sending" | "sent" | "queued" | "read" | "partial" | "failed"
    )
}

fn validate_channel_enum(raw: Option<&str>) -> Result<Option<String>, &'static str> {
    let norm = normalize_opt_nonempty(raw);
    if let Some(ref ch) = norm {
        if !matches!(ch.as_str(), "relay" | "room" | "offline") {
            return Err("invalid_channel");
        }
    }
    Ok(norm)
}

fn validate_allowed_old_statuses(allowed_statuses: &[String]) -> Result<(), &'static str> {
    if allowed_statuses.is_empty()
        || allowed_statuses
            .iter()
            .any(|s| !matches!(s.as_str(), "failed" | "local" | "partial"))
    {
        return Err("invalid_allowed_statuses");
    }
    Ok(())
}

fn validate_replacement_channel_status_pair(
    channel: Option<&str>,
    status: &str,
) -> Result<(), &'static str> {
    let ok = match status {
        "sending" => matches!(channel, Some("relay") | Some("room")),
        "local" => matches!(channel, None | Some("offline")),
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err("invalid_channel_status_pair")
    }
}

/// R6-10: 与前端 messageDbContract.validateMessageAddContract 对称的显式 message_add 契约校验；
/// 保留合法入站 local+relay/room/offline/null，拒绝非法枚举、非 room 带 endpointId、非法入站状态与非法出站 (channel, status) 配对。
fn validate_message_add_contract(
    direction: &str,
    raw_channel: Option<&str>,
    status: &str,
    raw_endpoint_id: Option<&str>,
) -> Result<(Option<String>, Option<String>), String> {
    if direction != "in" && direction != "out" {
        return Err(format!("无效的消息方向: {direction}"));
    }
    let norm_channel = validate_channel_enum(raw_channel)
        .map_err(|_| format!("无效的消息通道: {}", raw_channel.unwrap_or("")))?;
    if !is_valid_message_status(status) {
        return Err(format!("无效的消息状态: {status}"));
    }
    let norm_endpoint_id = normalize_opt_nonempty(raw_endpoint_id);
    if norm_channel.as_deref() != Some("room") && norm_endpoint_id.is_some() {
        return Err(format!(
            "非 room 通道禁止写入非空 endpointId: channel={}",
            norm_channel.as_deref().unwrap_or("null")
        ));
    }
    if direction == "out" {
        if matches!(norm_channel.as_deref(), None | Some("offline"))
            && matches!(status, "sending" | "queued")
        {
            return Err(format!(
                "非法的出站通道与状态配对: channel={}, status={status}",
                norm_channel.as_deref().unwrap_or("null")
            ));
        }
    } else if !matches!(status, "local" | "sent" | "read") {
        return Err(format!("入站消息不允许状态: {status}"));
    }
    Ok((norm_channel, norm_endpoint_id))
}

fn is_outgoing_status_downgrade(current_status: &str, next_status: &str) -> bool {
    (current_status == "read" && next_status != "read")
        || (current_status == "sent"
            && matches!(
                next_status,
                "sending" | "queued" | "partial" | "failed" | "local"
            ))
        || (current_status == "queued"
            && matches!(next_status, "sending" | "partial" | "failed" | "local"))
}

pub fn message_set_status_guarded(
    conn: &Connection,
    id: i64,
    status: &str,
    expected_epoch: Option<&str>,
) -> Result<MessageStatusUpdateResult, String> {
    if !is_valid_message_status(status) {
        return Err(format!("无效的消息状态: {status}"));
    }
    let tx = SqliteTxGuard::begin_immediate(conn)?;
    let res = (|| -> Result<MessageStatusUpdateResult, String> {
        let _ = check_expected_epoch(conn, expected_epoch)?;
        let current: Option<(String, String)> = conn
            .query_row(
                "SELECT direction, status FROM messages WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((direction, current_status)) = current else {
            return Ok(MessageStatusUpdateResult {
                updated: false,
                current_status: None,
                reason: Some("not_found".into()),
            });
        };
        if direction == "out" && is_outgoing_status_downgrade(&current_status, status) {
            return Ok(MessageStatusUpdateResult {
                updated: false,
                current_status: Some(current_status),
                reason: Some("monotonic_rejected".into()),
            });
        }
        if current_status == status {
            return Ok(MessageStatusUpdateResult {
                updated: true,
                current_status: Some(current_status),
                reason: None,
            });
        }
        let changed = conn
            .execute(
                "UPDATE messages SET status = ?1 WHERE id = ?2",
                params![status, id],
            )
            .map_err(|e| e.to_string())?;
        if changed != 1 {
            return Ok(MessageStatusUpdateResult {
                updated: false,
                current_status: None,
                reason: Some("not_found".into()),
            });
        }
        Ok(MessageStatusUpdateResult {
            updated: true,
            current_status: Some(status.to_string()),
            reason: None,
        })
    })();
    match res {
        Ok(out) => {
            tx.commit()?;
            Ok(out)
        }
        Err(e) => {
            tx.rollback();
            Err(e)
        }
    }
}

/// 原子更新消息正文（用于历史明文消息迁移为静态加密，P1-05）
pub fn message_update_body(
    conn: &Connection,
    id: i64,
    body: &str,
    expected_epoch: Option<&str>,
) -> Result<(), String> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    let res = (|| -> Result<(), String> {
        let _ = check_expected_epoch(conn, expected_epoch)?;
        conn.execute("UPDATE messages SET body = ?1 WHERE id = ?2", params![body, id])
            .map_err(|e| e.to_string())?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Round-4/5 (R3-1 & R4-5): 单事务原子替换未送达出站消息
/// - 在同一 BEGIN IMMEDIATE 事务（RAII SqliteTxGuard，COMMIT 失败亦自动 ROLLBACK）内强校验旧行 A 与新行 B 完整契约；
/// - 强制旧行与新行均含非空且一致（大小写不敏感）的 sender_fpr；
/// - 仅允许 B.status ∈ {'sending', 'local'}，B.msg_id 非空且不得复用 old.msg_id 或同会话已有 msg_id；
/// - 归一化空白 endpoint_id 为 None，保留已知旧通道/端点，非 room 禁止携带 endpoint_id；
/// - 无条件强制校验所属联系人/群组存在（禁止绕过）。
#[allow(clippy::too_many_arguments)]
pub fn message_replace_guarded(
    conn: &Connection,
    old_id: i64,
    expected_msg_id: &str,
    expected_sender_fpr: Option<&str>,
    allowed_statuses: &[String],
    replacement: &Message,
    expected_epoch: Option<&str>,
    _require_owner_exists: bool,
) -> Result<MessageReplaceResult, String> {
    if allowed_statuses.is_empty()
        || allowed_statuses
            .iter()
            .any(|s| s != "failed" && s != "local" && s != "partial")
    {
        return Err("无效的替换允许状态".into());
    }
    if replacement.direction != "out" {
        return Err("仅允许替换本机出站消息".into());
    }
    if replacement.status != "sending" && replacement.status != "local" {
        return Err("替换目标状态仅允许 sending 或 local".into());
    }
    let trimmed_expected_msg_id = expected_msg_id.trim();
    if trimmed_expected_msg_id.is_empty() {
        return Err("缺少原消息 msgId 校验条件".into());
    }
    let norm_expected_sender = expected_sender_fpr
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if norm_expected_sender.is_empty() {
        return Err("缺少原消息发件人校验条件".into());
    }
    let trimmed_new_msg_id = replacement.msg_id.trim();
    if trimmed_new_msg_id.is_empty() {
        return Err("替换消息缺少有效的 msgId".into());
    }
    if trimmed_new_msg_id == trimmed_expected_msg_id {
        return Err("替换消息不得复用原 msgId".into());
    }
    let norm_new_sender = replacement
        .sender_fpr
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if norm_new_sender.is_empty() {
        return Err("替换消息缺少发件人指纹".into());
    }
    let norm_new_channel = match validate_channel_enum(replacement.channel.as_deref()) {
        Ok(ch) => ch,
        Err(reason) => {
            return Ok(MessageReplaceResult {
                replaced: false,
                message: None,
                reason: Some(reason.into()),
            });
        }
    };
    let norm_new_endpoint_id = normalize_opt_nonempty(replacement.endpoint_id.as_deref());
    if norm_new_channel.as_deref() != Some("room") && norm_new_endpoint_id.is_some() {
        return Err("非独立房间消息不得携带 endpointId".into());
    }
    if let Err(reason) =
        validate_replacement_channel_status_pair(norm_new_channel.as_deref(), replacement.status.as_str())
    {
        return Ok(MessageReplaceResult {
            replaced: false,
            message: None,
            reason: Some(reason.into()),
        });
    }
    let blocks_json = serde_json::to_string(&replacement.blocks).map_err(|e| e.to_string())?;

    let tx = SqliteTxGuard::begin_immediate(conn)?;
    let res = (|| -> Result<MessageReplaceResult, String> {
        let _ = check_expected_epoch(conn, expected_epoch)?;
        let existing: Option<Message> = conn
            .query_row(
                &format!("SELECT {MSG_COLS} FROM messages WHERE id = ?1"),
                params![old_id],
                row_message,
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some(existing) = existing else {
            return Ok(MessageReplaceResult {
                replaced: false,
                message: None,
                reason: Some("not_found".into()),
            });
        };
        if existing.direction != "out"
            || existing.contact_id != replacement.contact_id
            || existing.group_id != replacement.group_id
        {
            return Ok(MessageReplaceResult {
                replaced: false,
                message: None,
                reason: Some("conv_mismatch".into()),
            });
        }
        if existing.msg_id.trim() != trimmed_expected_msg_id {
            return Ok(MessageReplaceResult {
                replaced: false,
                message: None,
                reason: Some("msg_id_mismatch".into()),
            });
        }
        if existing.msg_id.trim() == trimmed_new_msg_id {
            return Ok(MessageReplaceResult {
                replaced: false,
                message: None,
                reason: Some("same_msg_id".into()),
            });
        }
        let existing_sender = existing
            .sender_fpr
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_lowercase();
        if existing_sender.is_empty() {
            return Ok(MessageReplaceResult {
                replaced: false,
                message: None,
                reason: Some("old_sender_missing".into()),
            });
        }
        if existing_sender != norm_expected_sender {
            return Ok(MessageReplaceResult {
                replaced: false,
                message: None,
                reason: Some("sender_mismatch".into()),
            });
        }
        if norm_new_sender != existing_sender {
            return Ok(MessageReplaceResult {
                replaced: false,
                message: None,
                reason: Some("replacement_sender_mismatch".into()),
            });
        }
        if !allowed_statuses.iter().any(|s| s == &existing.status) {
            return Ok(MessageReplaceResult {
                replaced: false,
                message: None,
                reason: Some("status_mismatch".into()),
            });
        }
        let existing_channel = normalize_opt_nonempty(existing.channel.as_deref());
        let existing_endpoint_id = normalize_opt_nonempty(existing.endpoint_id.as_deref());
        if existing_channel.is_some() && norm_new_channel != existing_channel {
            return Ok(MessageReplaceResult {
                replaced: false,
                message: None,
                reason: Some("channel_mismatch".into()),
            });
        }
        if existing_endpoint_id.is_some() {
            if norm_new_channel.as_deref() != Some("room") {
                return Ok(MessageReplaceResult {
                    replaced: false,
                    message: None,
                    reason: Some("channel_mismatch".into()),
                });
            }
            if norm_new_endpoint_id != existing_endpoint_id {
                return Ok(MessageReplaceResult {
                    replaced: false,
                    message: None,
                    reason: Some("endpoint_mismatch".into()),
                });
            }
        }
        if replacement.contact_id.is_none() && replacement.group_id.is_none() {
            return Ok(MessageReplaceResult {
                replaced: false,
                message: None,
                reason: Some("owner_missing".into()),
            });
        }
        if let Some(cid) = replacement.contact_id {
            let exists: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM contacts WHERE id = ?1",
                    params![cid],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())?;
            if exists == 0 {
                return Ok(MessageReplaceResult {
                    replaced: false,
                    message: None,
                    reason: Some("owner_missing".into()),
                });
            }
        }
        if let Some(ref gid) = replacement.group_id {
            let exists: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM groups WHERE id = ?1",
                    params![gid],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())?;
            if exists == 0 {
                return Ok(MessageReplaceResult {
                    replaced: false,
                    message: None,
                    reason: Some("owner_missing".into()),
                });
            }
        }
        let dup: Option<i64> = conn
            .query_row(
                "SELECT id FROM messages
                 WHERE id != ?1
                   AND COALESCE(contact_id, -1) = COALESCE(?2, -1)
                   AND COALESCE(group_id, '') = COALESCE(?3, '')
                   AND direction = 'out'
                   AND TRIM(msg_id) = ?4
                 LIMIT 1",
                params![
                    old_id,
                    replacement.contact_id,
                    replacement.group_id,
                    trimmed_new_msg_id
                ],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if dup.is_some() {
            return Ok(MessageReplaceResult {
                replaced: false,
                message: None,
                reason: Some("duplicate_msg_id".into()),
            });
        }
        let deleted = conn
            .execute("DELETE FROM messages WHERE id = ?1", params![old_id])
            .map_err(|e| e.to_string())?;
        if deleted != 1 {
            return Ok(MessageReplaceResult {
                replaced: false,
                message: None,
                reason: Some("not_found".into()),
            });
        }
        conn.execute(
            "INSERT INTO messages (contact_id, group_id, direction, body, msg_id, blocks, signature_ok, status, sender_fpr, channel, endpoint_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                replacement.contact_id,
                replacement.group_id,
                replacement.direction,
                replacement.body,
                trimmed_new_msg_id,
                blocks_json,
                replacement.signature_ok as i64,
                replacement.status,
                replacement.sender_fpr,
                norm_new_channel,
                norm_new_endpoint_id,
                replacement.created_at
            ],
        )
        .map_err(|e| e.to_string())?;
        let new_id = conn.last_insert_rowid();
        Ok(MessageReplaceResult {
            replaced: true,
            message: Some(Message {
                id: new_id,
                msg_id: trimmed_new_msg_id.to_string(),
                channel: norm_new_channel,
                endpoint_id: norm_new_endpoint_id,
                ..replacement.clone()
            }),
            reason: None,
        })
    })();
    match res {
        Ok(out) if out.replaced => match tx.commit_with_rollback_status() {
            Ok(()) => Ok(out),
            Err((e, true)) => Err(format!("[REPLACE_ROLLED_BACK] {e}")),
            Err((e, false)) => Err(format!("[REPLACE_OUTCOME_UNKNOWN] {e}")),
        },
        Ok(out) => {
            tx.rollback();
            Ok(out)
        }
        Err(e) => {
            let rolled_back = tx.rollback_checked();
            if e.contains("WORKSPACE_EPOCH_MISMATCH") {
                Err(e)
            } else if rolled_back {
                Err(format!("[REPLACE_ROLLED_BACK] {e}"))
            } else {
                Err(format!("[REPLACE_OUTCOME_UNKNOWN] {e}"))
            }
        }
    }
}

pub fn message_delete_guarded(
    conn: &Connection,
    id: i64,
    expected_epoch: Option<&str>,
) -> Result<(), String> {
    let tx = SqliteTxGuard::begin_immediate(conn)?;
    let res = (|| -> Result<(), String> {
        let _ = check_expected_epoch(conn, expected_epoch)?;
        conn.execute("DELETE FROM messages WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            tx.commit()?;
            Ok(())
        }
        Err(e) => {
            tx.rollback();
            Err(e)
        }
    }
}

/// R5-2: 附件重试成功后的条件原子删除——核验旧行 id、msgId、方向、会话、senderFpr、允许状态、通道与端点均一致后再删
#[allow(clippy::too_many_arguments)]
pub fn message_delete_conditional_guarded(
    conn: &Connection,
    id: i64,
    expected_msg_id: &str,
    expected_sender_fpr: &str,
    allowed_statuses: &[String],
    expected_contact_id: Option<i64>,
    expected_group_id: Option<&str>,
    expected_channel: Option<&str>,
    expected_endpoint_id: Option<&str>,
    expected_epoch: Option<&str>,
) -> Result<MessageDeleteResult, String> {
    let trimmed_expected_msg_id = expected_msg_id.trim();
    if trimmed_expected_msg_id.is_empty() {
        return Err("缺少原消息 msgId 校验条件".into());
    }
    let norm_expected_sender = expected_sender_fpr.trim().to_lowercase();
    if norm_expected_sender.is_empty() {
        return Err("缺少原消息发件人校验条件".into());
    }
    if validate_allowed_old_statuses(allowed_statuses).is_err() {
        return Err("无效的条件删除允许状态".into());
    }
    let norm_expected_channel = match validate_channel_enum(expected_channel) {
        Ok(ch) => ch,
        Err(reason) => {
            return Ok(MessageDeleteResult {
                deleted: false,
                reason: Some(reason.into()),
            });
        }
    };
    let norm_expected_endpoint = normalize_opt_nonempty(expected_endpoint_id);
    let tx = SqliteTxGuard::begin_immediate(conn)?;
    let res = (|| -> Result<MessageDeleteResult, String> {
        let _ = check_expected_epoch(conn, expected_epoch)?;
        let existing: Option<Message> = conn
            .query_row(
                &format!("SELECT {MSG_COLS} FROM messages WHERE id = ?1"),
                params![id],
                row_message,
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some(existing) = existing else {
            return Ok(MessageDeleteResult {
                deleted: false,
                reason: Some("not_found".into()),
            });
        };
        if existing.direction != "out"
            || existing.contact_id != expected_contact_id
            || existing.group_id.as_deref() != expected_group_id
        {
            return Ok(MessageDeleteResult {
                deleted: false,
                reason: Some("conv_mismatch".into()),
            });
        }
        if existing.msg_id.trim() != trimmed_expected_msg_id {
            return Ok(MessageDeleteResult {
                deleted: false,
                reason: Some("msg_id_mismatch".into()),
            });
        }
        let existing_sender = existing
            .sender_fpr
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_lowercase();
        if existing_sender.is_empty() {
            return Ok(MessageDeleteResult {
                deleted: false,
                reason: Some("old_sender_missing".into()),
            });
        }
        if existing_sender != norm_expected_sender {
            return Ok(MessageDeleteResult {
                deleted: false,
                reason: Some("sender_mismatch".into()),
            });
        }
        if !allowed_statuses.iter().any(|s| s == &existing.status) {
            return Ok(MessageDeleteResult {
                deleted: false,
                reason: Some("status_mismatch".into()),
            });
        }
        let existing_channel = normalize_opt_nonempty(existing.channel.as_deref());
        let existing_endpoint = normalize_opt_nonempty(existing.endpoint_id.as_deref());
        if existing_channel != norm_expected_channel {
            return Ok(MessageDeleteResult {
                deleted: false,
                reason: Some("channel_mismatch".into()),
            });
        }
        if existing_endpoint != norm_expected_endpoint {
            return Ok(MessageDeleteResult {
                deleted: false,
                reason: Some("endpoint_mismatch".into()),
            });
        }
        let deleted = conn
            .execute("DELETE FROM messages WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        if deleted != 1 {
            return Ok(MessageDeleteResult {
                deleted: false,
                reason: Some("not_found".into()),
            });
        }
        Ok(MessageDeleteResult {
            deleted: true,
            reason: None,
        })
    })();
    match res {
        Ok(out) if out.deleted => {
            tx.commit()?;
            Ok(out)
        }
        Ok(out) => {
            tx.rollback();
            Ok(out)
        }
        Err(e) => {
            tx.rollback();
            Err(e)
        }
    }
}

// ---------- 群组 ----------

fn row_group(row: &Row) -> rusqlite::Result<Group> {
    let members_json: String = row.get(3)?;
    Ok(Group {
        id: row.get(0)?,
        name: row.get(1)?,
        creator: row.get(2)?,
        members: serde_json::from_str(&members_json).unwrap_or_default(),
        created_at: row.get(4)?,
        membership_unverified: row.get::<_, i64>(5)? != 0,
    })
}

const GROUP_COLS: &str = "id, name, creator, members, created_at, membership_unverified";

pub fn groups_list(conn: &Connection) -> Result<Vec<Group>, String> {
    let mut stmt = conn
        .prepare(&format!("SELECT {GROUP_COLS} FROM groups ORDER BY created_at"))
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], row_group as fn(&Row) -> rusqlite::Result<Group>)
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

#[cfg(test)]
pub fn group_upsert(conn: &Connection, g: &Group) -> Result<Group, String> {
    group_upsert_guarded(conn, g, None)
}

#[cfg(test)]
pub fn group_upsert_guarded(
    conn: &Connection,
    g: &Group,
    expected_epoch: Option<&str>,
) -> Result<Group, String> {
    group_upsert_guarded_with_opts(conn, g, expected_epoch, false, None)
}

pub fn group_upsert_guarded_with_opts(
    conn: &Connection,
    g: &Group,
    expected_epoch: Option<&str>,
    rename_only_if_exists: bool,
    expected_current_name: Option<&str>,
) -> Result<Group, String> {
    let members_json = serde_json::to_string(&g.members).map_err(|e| e.to_string())?;
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    let res = (|| -> Result<Group, String> {
        let _ = check_expected_epoch(conn, expected_epoch)?;
        if let Some(exp_name) = expected_current_name {
            conn.execute(
                "UPDATE groups SET name = ?2 WHERE id = ?1 AND name = ?3",
                params![g.id, g.name, exp_name],
            )
            .map_err(|e| e.to_string())?;
            let live = conn
                .query_row(
                    &format!("SELECT {GROUP_COLS} FROM groups WHERE id = ?1"),
                    params![g.id],
                    row_group,
                )
                .optional()
                .map_err(|e| e.to_string())?;
            return Ok(live.unwrap_or_else(|| g.clone()));
        }
        if rename_only_if_exists {
            conn.execute(
                "INSERT INTO groups (id, name, creator, members, created_at, membership_unverified) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(id) DO UPDATE SET name = ?2",
                params![
                    g.id,
                    g.name,
                    g.creator,
                    members_json,
                    g.created_at,
                    g.membership_unverified as i64
                ],
            )
            .map_err(|e| e.to_string())?;
            let live = conn
                .query_row(
                    &format!("SELECT {GROUP_COLS} FROM groups WHERE id = ?1"),
                    params![g.id],
                    row_group,
                )
                .map_err(|e| e.to_string())?;
            return Ok(live);
        }
        conn.execute(
            "INSERT INTO groups (id, name, creator, members, created_at, membership_unverified) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET name = ?2, creator = ?3, members = ?4, membership_unverified = ?6",
            params![
                g.id,
                g.name,
                g.creator,
                members_json,
                g.created_at,
                g.membership_unverified as i64
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(g.clone())
    })();
    match res {
        Ok(out) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(out)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

#[cfg(test)]
pub fn group_get(conn: &Connection, id: &str) -> Result<Option<Group>, String> {
    conn.query_row(
        &format!("SELECT {GROUP_COLS} FROM groups WHERE id = ?1"),
        params![id],
        row_group,
    )
    .optional()
    .map_err(|e| e.to_string())
}

#[cfg(test)]
pub fn group_delete(conn: &Connection, id: &str) -> Result<(), String> {
    group_delete_guarded(conn, id, None, None)
}

#[cfg(test)]
pub fn group_delete_guarded(
    conn: &Connection,
    id: &str,
    expected_epoch: Option<&str>,
    tombstone_entry: Option<&SettingEntry>,
) -> Result<(), String> {
    group_delete_guarded_with_opts(conn, id, expected_epoch, tombstone_entry, None, None, None)
        .map(|_| ())
}

#[allow(clippy::too_many_arguments)]
pub fn group_delete_guarded_with_opts(
    conn: &Connection,
    id: &str,
    expected_epoch: Option<&str>,
    tombstone_entry: Option<&SettingEntry>,
    only_if_empty_created_at: Option<i64>,
    only_if_empty_creator: Option<&str>,
    only_if_empty_max_members: Option<u32>,
) -> Result<bool, String> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    let res = (|| -> Result<bool, String> {
        let _ = check_expected_epoch(conn, expected_epoch)?;
        let conditional = only_if_empty_created_at.is_some()
            || only_if_empty_creator.is_some()
            || only_if_empty_max_members.is_some();
        if conditional {
            let (Some(exp_created_at), Some(exp_creator), Some(exp_max_members)) = (
                only_if_empty_created_at,
                only_if_empty_creator,
                only_if_empty_max_members,
            ) else {
                // 参数不完整时保守拒绝删除
                return Ok(false);
            };
            let existing: Option<(String, String, i64)> = conn
                .query_row(
                    "SELECT creator, members, created_at FROM groups WHERE id = ?1",
                    params![id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            let Some((creator, members_json, created_at)) = existing else {
                return Ok(false);
            };
            let Ok(members) = serde_json::from_str::<Vec<String>>(&members_json) else {
                return Ok(false);
            };
            let exp_creator_norm = exp_creator.trim().to_ascii_lowercase();
            let creator_matches = creator.trim().to_ascii_lowercase() == exp_creator_norm;
            let members_match = members.len() <= exp_max_members as usize
                && members
                    .iter()
                    .all(|m| m.trim().to_ascii_lowercase() == exp_creator_norm);
            if created_at != exp_created_at || !creator_matches || !members_match {
                return Ok(false);
            }
            let msg_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM messages WHERE group_id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())?;
            if msg_count > 0 {
                return Ok(false);
            }
            if let Some(entry) = tombstone_entry {
                settings_set(conn, &entry.key, &entry.value)?;
            }
            conn.execute("DELETE FROM groups WHERE id = ?1", params![id])
                .map_err(|e| e.to_string())?;
            return Ok(true);
        }
        if let Some(entry) = tombstone_entry {
            settings_set(conn, &entry.key, &entry.value)?;
        }
        conn.execute("DELETE FROM messages WHERE group_id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        conn.execute("DELETE FROM groups WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(true)
    })();
    match res {
        Ok(deleted) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(deleted)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

pub fn message_exists_by_msg_id(
    conn: &Connection,
    msg_id: &str,
    sender_fpr: Option<&str>,
    group_id: Option<&str>,
) -> Result<bool, String> {
    let mut stmt = conn
        .prepare("SELECT sender_fpr, group_id FROM messages WHERE msg_id = ?1")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![msg_id], |r| {
            Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?))
        })
        .map_err(|e| e.to_string())?;
    let want_sender = sender_fpr.map(|s| s.to_lowercase());
    for row in rows {
        let (row_sender, row_group) = row.map_err(|e| e.to_string())?;
        if let (Some(ws), Some(rs)) = (&want_sender, &row_sender) {
            if rs.to_lowercase() != *ws {
                continue;
            }
        }
        if let (Some(wg), Some(rg)) = (group_id, &row_group) {
            if rg != wg {
                continue;
            }
        }
        return Ok(true);
    }
    Ok(false)
}

pub fn partial_list(conn: &Connection) -> Result<Vec<PartialMessage>, String> {
    let mut stmt = conn
        .prepare("SELECT msg_id, total, received, context_contact_id, created_at FROM partial_messages ORDER BY created_at")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| {
            Ok(PartialMessage {
                msg_id: r.get(0)?,
                total: r.get(1)?,
                received: r.get(2)?,
                context_contact_id: r.get(3)?,
                created_at: r.get(4)?,
            })
        })
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

#[cfg(test)]
pub fn partial_upsert(conn: &Connection, p: &PartialMessage) -> Result<(), String> {
    partial_upsert_guarded(conn, p, None)
}

pub fn partial_upsert_guarded(
    conn: &Connection,
    p: &PartialMessage,
    expected_epoch: Option<&str>,
) -> Result<(), String> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| e.to_string())?;
    let res = (|| -> Result<(), String> {
        let _ = check_expected_epoch(conn, expected_epoch)?;
        conn.execute(
            "INSERT INTO partial_messages (msg_id, total, received, context_contact_id, created_at) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(msg_id) DO UPDATE SET total = ?2, received = ?3, context_contact_id = ?4",
            params![p.msg_id, p.total, p.received, p.context_contact_id, p.created_at],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

#[cfg(test)]
pub fn partial_get(conn: &Connection, msg_id: &str) -> Result<Option<PartialMessage>, String> {
    conn.query_row(
        "SELECT msg_id, total, received, context_contact_id, created_at FROM partial_messages WHERE msg_id = ?1",
        params![msg_id],
        |r| {
            Ok(PartialMessage {
                msg_id: r.get(0)?,
                total: r.get(1)?,
                received: r.get(2)?,
                context_contact_id: r.get(3)?,
                created_at: r.get(4)?,
            })
        },
    )
    .optional()
    .map_err(|e| e.to_string())
}

// ---------- 持久化文件传输状态（支持锁屏/重启恢复） ----------

pub fn file_transfer_list(conn: &Connection) -> Result<Vec<PersistedFileTransfer>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT storage_id, file_id, sender_fpr, direction, contact_id, group_id, status, verified, payload, updated_at
             FROM file_transfers ORDER BY updated_at",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| {
            Ok(PersistedFileTransfer {
                storage_id: r.get(0)?,
                file_id: r.get(1)?,
                sender_fpr: r.get(2)?,
                direction: r.get(3)?,
                contact_id: r.get(4)?,
                group_id: r.get(5)?,
                status: r.get(6)?,
                verified: r.get::<_, i64>(7)? != 0,
                payload: r.get(8)?,
                updated_at: r.get(9)?,
            })
        })
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

pub fn file_transfer_upsert(
    conn: &Connection,
    t: &PersistedFileTransfer,
    expected_epoch: Option<&str>,
) -> Result<(), String> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    let res = (|| -> Result<(), String> {
        let _ = check_expected_epoch(conn, expected_epoch)?;
        conn.execute(
            "INSERT INTO file_transfers (storage_id, file_id, sender_fpr, direction, contact_id, group_id, status, verified, payload, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(storage_id) DO UPDATE SET
               status = excluded.status,
               verified = excluded.verified,
               payload = excluded.payload,
               updated_at = excluded.updated_at",
            params![
                t.storage_id,
                t.file_id,
                t.sender_fpr,
                t.direction,
                t.contact_id,
                t.group_id,
                t.status,
                t.verified as i64,
                t.payload,
                t.updated_at
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

pub fn file_transfer_delete(conn: &Connection, storage_id: &str) -> Result<(), String> {
    conn.execute("DELETE FROM file_transfers WHERE storage_id = ?1", params![storage_id])
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
pub fn partial_delete(conn: &Connection, msg_id: &str) -> Result<(), String> {
    partial_delete_guarded(conn, msg_id, None)
}

pub fn partial_delete_guarded(
    conn: &Connection,
    msg_id: &str,
    expected_epoch: Option<&str>,
) -> Result<(), String> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| e.to_string())?;
    let res = (|| -> Result<(), String> {
        let _ = check_expected_epoch(conn, expected_epoch)?;
        conn.execute("DELETE FROM partial_messages WHERE msg_id = ?1", params![msg_id])
            .map_err(|e| e.to_string())?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

pub fn settings_get(conn: &Connection, key: &str) -> Result<Option<String>, String> {
    conn.query_row("SELECT value FROM settings WHERE key = ?1", params![key], |r| r.get(0))
        .optional()
        .map_err(|e| e.to_string())
}

pub fn settings_set(conn: &Connection, key: &str, value: &str) -> Result<(), String> {
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2",
        params![key, value],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn wipe_all_inner(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "DELETE FROM identity;
         DELETE FROM contacts;
         DELETE FROM groups;
         DELETE FROM messages;
         DELETE FROM partial_messages;
         DELETE FROM file_transfers;
         DELETE FROM settings;
         DELETE FROM contacts_migration_conflicts;
         DELETE FROM messages_migration_conflicts;",
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
pub fn wipe_all(conn: &Connection) -> Result<(), String> {
    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| e.to_string())?;
    match wipe_all_inner(conn) {
        Ok(()) => conn.execute_batch("COMMIT;").map_err(|e| e.to_string()),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// 将 `file://...` URI 解码为本地文件系统路径（兼容 iOS/macOS 文件对话框返回的 URL）
pub fn normalize_fs_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("file://") {
        let path_part = rest.strip_prefix("localhost").unwrap_or(rest);
        percent_decode_path(path_part)
    } else {
        trimmed.to_string()
    }
}

pub fn is_content_uri(raw: &str) -> bool {
    raw.trim().starts_with("content://")
}

pub fn make_atomic_temp_path(dest: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let fname = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("pigeon-export");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    Ok(parent.join(format!(".{fname}.pigeon-tmp.{pid}.{nanos:x}")))
}

fn is_same_existing_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

pub fn commit_atomic_temp(temp: &std::path::Path, dest: &std::path::Path) -> Result<(), String> {
    // Windows 上 rename 覆盖既有文件可能返回 AlreadyExists，此时先安全备份原件，回滚失败必须明确报错并保留备份路径（P1-30）
    if let Err(err) = std::fs::rename(temp, dest) {
        #[cfg(target_os = "windows")]
        {
            if dest.exists() {
                let backup = make_atomic_temp_path(dest)?;
                std::fs::rename(dest, &backup)
                    .map_err(|e| format!("替换目标文件前备份失败: {e}"))?;
                if let Err(e2) = std::fs::rename(temp, dest) {
                    let restore_err = std::fs::rename(&backup, dest).err();
                    let _ = std::fs::remove_file(temp);
                    return match restore_err {
                        Some(re) => Err(format!(
                            "替换目标文件失败 ({e2})，且自动恢复原文件失败 ({re})；原件已保留在 {}",
                            backup.display()
                        )),
                        None => Err(format!("替换目标文件失败（原件已恢复）: {e2}")),
                    };
                }
                let _ = std::fs::remove_file(&backup);
                return Ok(());
            }
        }
        let _ = std::fs::remove_file(temp);
        return Err(format!("原子落盘目标文件失败: {err}"));
    }
    Ok(())
}

fn percent_decode_path(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn write_text_file(path: &str, contents: &str) -> Result<(), String> {
    use std::io::Write;
    let resolved = normalize_fs_path(path);
    if resolved.is_empty() {
        return Err("导出文件路径为空".into());
    }
    let dest = std::path::PathBuf::from(&resolved);
    let temp = make_atomic_temp_path(&dest)?;
    let bytes = contents.as_bytes();
    let write_res = (|| -> Result<(), String> {
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp)
            .map_err(|e| format!("无法创建临时导出文件 ({resolved}): {e}"))?;
        file.write_all(bytes)
            .map_err(|e| format!("写入导出文件失败: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("刷新导出文件到磁盘失败: {e}"))?;
        drop(file);
        let meta = std::fs::metadata(&temp)
            .map_err(|e| format!("校验临时导出文件失败: {e}"))?;
        if meta.len() != bytes.len() as u64 {
            return Err(format!(
                "导出文件校验失败：预期 {} 字节，实际 {} 字节",
                bytes.len(),
                meta.len()
            ));
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&temp);
        return Err(err);
    }
    commit_atomic_temp(&temp, &dest)
}

/// 专用于私钥导出的安全原子落盘函数（R2-P0-01）：
/// - 强制绝对路径（拒绝空路径与相对路径）
/// - 规范化父目录与应用目录，严格禁止导出到 `app_dir` 内部或指向其内部的符号链接/目录
/// - Unix 上以 `0o600` 创建并显式 `set_permissions(0o600)` 绕过 umask 放宽
/// - 在原子 rename 前执行 `pre_commit_check` 复核实时会话授权，任意失败均删除临时文件并保持目标原文件不受影响
pub fn write_private_text_file_atomic<F>(
    path: &str,
    app_dir: &std::path::Path,
    contents: &str,
    pre_commit_check: F,
) -> Result<(), String>
where
    F: FnOnce() -> Result<(), String>,
{
    use std::io::Write;

    let resolved = normalize_fs_path(path);
    if resolved.is_empty() {
        return Err("导出私钥目标路径为空".into());
    }
    let dest = std::path::PathBuf::from(&resolved);
    if !dest.is_absolute() {
        return Err("导出私钥目标必须是绝对路径".into());
    }
    let file_name = dest
        .file_name()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| "导出私钥目标文件名无效".to_string())?;
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "导出私钥目标缺少有效父目录".to_string())?;

    let canon_app_dir = std::fs::canonicalize(app_dir).unwrap_or_else(|_| app_dir.to_path_buf());
    let canon_parent = std::fs::canonicalize(parent)
        .map_err(|e| format!("导出目标父目录无效或不存在: {e}"))?;
    if !canon_parent.is_dir() {
        return Err("导出目标父路径不是有效目录".into());
    }
    if canon_parent.starts_with(&canon_app_dir) {
        return Err("禁止将私钥导出到应用数据目录内部".into());
    }

    let safe_dest = canon_parent.join(file_name);
    if safe_dest.starts_with(&canon_app_dir) {
        return Err("禁止将私钥导出到应用数据目录内部".into());
    }
    match std::fs::symlink_metadata(&safe_dest) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err("禁止将私钥覆盖写入符号链接目标".into());
            }
            if !meta.file_type().is_file() {
                return Err("导出目标必须是普通文件，禁止写入目录或特殊文件".into());
            }
            if std::fs::canonicalize(&safe_dest).is_ok_and(|c| c.starts_with(&canon_app_dir)) {
                return Err("禁止将私钥导出到应用数据目录内部".into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("检查导出目标元信息失败: {e}")),
    }

    let temp = make_atomic_temp_path(&safe_dest)?;
    let bytes = contents.as_bytes();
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
            .map_err(|e| format!("无法创建受保护的临时导出文件: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("设置导出文件仅属主可读写权限失败: {e}"))?;
        }
        file.write_all(bytes)
            .map_err(|e| format!("写入导出私钥文件失败: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("刷新导出私钥文件到磁盘失败: {e}"))?;
        drop(file);
        let meta = std::fs::metadata(&temp)
            .map_err(|e| format!("校验临时导出私钥文件失败: {e}"))?;
        if meta.len() != bytes.len() as u64 {
            return Err(format!(
                "导出私钥文件校验失败：预期 {} 字节，实际 {} 字节",
                bytes.len(),
                meta.len()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o777) != 0o600 {
                return Err("导出私钥文件权限未达到仅属主可读写 (0600) 要求".into());
            }
        }
        // 在原子替换落盘前最后一次复核实时活动会话授权
        pre_commit_check()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&temp);
        return Err(err);
    }
    commit_atomic_temp(&temp, &safe_dest)
}

// ---------- 二进制附件流式存储与安全覆写销毁 ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentInfo {
    pub exists: bool,
    pub size: u64,
    pub verified: bool,
    #[serde(default)]
    pub legacy: bool,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub plain_size: Option<u64>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub total_chunks: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentChunkResult {
    pub data_b64: String,
    pub total_size: u64,
    pub eof: bool,
}

const MAX_IPC_READ_BYTES: u64 = 1_048_576; // 每次 IPC 切片读取上限 1 MiB
const STREAM_BUF_BYTES: usize = 65_536;

fn validate_file_id(file_id: &str) -> Result<&str, String> {
    if file_id.len() < 16 || file_id.len() > 64 {
        return Err("无效的附件 ID 长度".into());
    }
    if !file_id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("附件 ID 仅允许小写十六进制字符".into());
    }
    Ok(file_id)
}

fn attachments_root(app_dir: &std::path::Path) -> std::path::PathBuf {
    app_dir.join("attachments")
}

pub const VAULT_SEAL_KEY_FILE: &str = ".vault_seal.key";
pub const VAULT_SEAL_SHREDDING_FILE: &str = ".vault_seal.key.shredding";
pub const VAULT_SEAL_DPAPI_FILE: &str = ".vault_seal.dpapi";
pub const VAULT_SEAL_ANDROID_FILE: &str = ".vault_seal.ks";

/// Check whether the profile's `identity` table currently holds any record starting with the exact
/// case-sensitive `prefix` (uses `substr` rather than `LIKE` to avoid `_` wildcard matching).
pub(crate) fn has_sealed_identity_records(conn: &Connection, prefix: &str) -> Result<bool, String> {
    let found: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM identity WHERE substr(private_key, 1, length(?1)) = ?1 OR substr(pq_keys, 1, length(?1)) = ?1)",
            params![prefix],
            |r| r.get(0),
        )
        .map_err(|e| format!("检查本地已封装身份记录失败: {e}"))?;
    Ok(found != 0)
}

/// Distinguishes pre-commit SQL rollback (must NOT erase OS keystore slot) from post-commit
/// Stage 1b / Stage 2 partial failures (MUST still erase OS keystore slot).
#[derive(Debug)]
pub(crate) enum ShredError {
    PreCommitRollback(String),
    PostCommitPartial(String),
}

impl ShredError {
    pub(crate) fn into_message(self) -> String {
        match self {
            Self::PreCommitRollback(msg) | Self::PostCommitPartial(msg) => msg,
        }
    }
}

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

pub fn b64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("Base64 长度非法".into());
    }
    let val = |c: u8| -> Result<u8, String> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'),
            b'a'..=b'z' => Ok(c - b'a' + 26),
            b'0'..=b'9' => Ok(c - b'0' + 52),
            b'+' | b'-' => Ok(62),
            b'/' | b'_' => Ok(63),
            _ => Err("Base64 包含非法字符".into()),
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if pad2 && !pad3 {
            return Err("Base64 填充位非法".into());
        }
        let c = if pad2 { 0 } else { val(chunk[2])? };
        let d = if pad3 { 0 } else { val(chunk[3])? };
        out.push((a << 2) | (b >> 4));
        if !pad2 {
            out.push((b << 4) | (c >> 2));
        }
        if !pad3 {
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

/// 校验目录本身绝非符号链接，且路径位于受信任附件根目录下（P0-07）
fn ensure_safe_attachments_root(root: &std::path::Path) -> Result<Option<std::path::PathBuf>, String> {
    let meta = match std::fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("检查附件根目录失败: {e}")),
    };
    if meta.file_type().is_symlink() {
        return Err("检测到附件根目录为符号链接，已拒绝越界操作".into());
    }
    if !meta.file_type().is_dir() {
        return Err("附件根目录不是常规目录".into());
    }
    let _ = crate::mem_hardening::apply_ios_file_protection_complete(root);
    let canon = std::fs::canonicalize(root).map_err(|e| format!("解析附件根目录规范路径失败: {e}"))?;
    Ok(Some(canon))
}

fn ensure_path_inside_root(canon_root: &std::path::Path, path: &std::path::Path) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "目标路径缺少父目录".to_string())?;
    let pmeta = std::fs::symlink_metadata(parent).map_err(|e| format!("检查父目录失败: {e}"))?;
    if pmeta.file_type().is_symlink() {
        return Err("目标父目录为符号链接，已拒绝操作".into());
    }
    let canon_parent = std::fs::canonicalize(parent).map_err(|e| format!("规范化父目录失败: {e}"))?;
    if !canon_parent.starts_with(canon_root) {
        return Err("目标路径越出附件根目录，已拒绝操作".into());
    }
    Ok(())
}

/// 以 O_NOFOLLOW + inode 核对方式打开常规文件，彻底杜绝 symlink TOCTOU 覆写外部文件（P0-07）
pub(crate) fn open_write_nofollow_same_inode(
    path: &std::path::Path,
    expected_meta: &std::fs::Metadata,
) -> Result<std::fs::File, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // NEW3-P1-02 / P0-07: 直接使用 libc::O_NOFOLLOW，精确覆盖 macOS/iOS/BSD/Linux/Android 全架构（含 ARM/AArch64）
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("安全打开附件覆写失败 ({}): {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("校验已打开文件元信息失败 ({}): {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!("目标已变更为非常规文件，已中止覆写 ({})", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened_meta.dev() != expected_meta.dev() || opened_meta.ino() != expected_meta.ino() {
            return Err(format!("检测到文件在打开期间被替换，已中止覆写 ({})", path.display()));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = expected_meta;
    }
    Ok(file)
}

/// 仅在非符号链接常规文件上执行覆盖并删除；若为符号链接则只删除链接自身绝不跟随（P0-07）
pub(crate) fn shred_file(path: &std::path::Path) -> Result<(), String> {
    use std::io::{Seek, SeekFrom, Write};
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("读取附件元信息失败 ({}): {e}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return std::fs::remove_file(path)
            .map_err(|e| format!("移除符号链接失败 ({}): {e}", path.display()));
    }
    if !meta.file_type().is_file() {
        return Ok(());
    }
    let mut errs: Vec<String> = Vec::new();
    let len = meta.len();
    if len > 0 {
        match open_write_nofollow_same_inode(path, &meta) {
            Ok(mut f) => {
                let mut state: u64 = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0x9e37_79b9_7f4a_7c15)
                    ^ len.wrapping_mul(0x517c_c1b7_2722_0a95);
                if state == 0 {
                    state = 0xa076_1d64_78bd_642f;
                }
                let mut buf = vec![0u8; STREAM_BUF_BYTES];
                if let Err(e) = f.seek(SeekFrom::Start(0)) {
                    errs.push(format!("覆写定位失败 ({}): {e}", path.display()));
                } else {
                    let mut rem = len;
                    while rem > 0 {
                        let take = (rem as usize).min(buf.len());
                        for byte in &mut buf[..take] {
                            state ^= state << 13;
                            state ^= state >> 7;
                            state ^= state << 17;
                            *byte = (state & 0xff) as u8;
                        }
                        if let Err(e) = f.write_all(&buf[..take]) {
                            errs.push(format!("覆写写入失败 ({}): {e}", path.display()));
                            break;
                        }
                        rem -= take as u64;
                    }
                    if let Err(e) = f.sync_all() {
                        errs.push(format!("覆写落盘失败 ({}): {e}", path.display()));
                    }
                }
            }
            Err(e) => errs.push(e),
        }
    }
    if let Err(e) = std::fs::remove_file(path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            errs.push(format!("删除附件文件失败 ({}): {e}", path.display()));
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("；"))
    }
}

/// 递归销毁目录内全部文件与子目录，严格禁止跟随符号链接或越界（P0-07）
fn shred_dir_recursive(dir: &std::path::Path) -> Result<(), String> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("检查目录元信息失败 ({}): {e}", dir.display())),
    };
    if meta.file_type().is_symlink() {
        // 绝不跟随指向外部路径的目录符号链接，仅移除链接自身
        return std::fs::remove_file(dir)
            .or_else(|_| std::fs::remove_dir(dir))
            .map_err(|e| format!("移除目录符号链接失败 ({}): {e}", dir.display()));
    }
    if !meta.file_type().is_dir() {
        return shred_file(dir);
    }
    let entries = std::fs::read_dir(dir).map_err(|e| format!("遍历附件目录失败: {e}"))?;
    let mut errs: Vec<String> = Vec::new();
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                errs.push(format!("读取目录项失败: {e}"));
                continue;
            }
        };
        let path = entry.path();
        let ft = match std::fs::symlink_metadata(&path) {
            Ok(m) => m.file_type(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                errs.push(format!("读取子项元信息失败 ({}): {e}", path.display()));
                continue;
            }
        };
        if ft.is_symlink() {
            if let Err(e) = std::fs::remove_file(&path).or_else(|_| std::fs::remove_dir(&path)) {
                errs.push(format!("移除符号链接失败 ({}): {e}", path.display()));
            }
        } else if ft.is_dir() {
            if let Err(e) = shred_dir_recursive(&path) {
                errs.push(e);
            }
            if let Err(e) = std::fs::remove_dir(&path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    errs.push(format!("删除空目录失败 ({}): {e}", path.display()));
                }
            }
        } else if let Err(e) = shred_file(&path) {
            errs.push(e);
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("；"))
    }
}

pub fn attachment_put_chunk(
    app_dir: &std::path::Path,
    file_id: &str,
    index: u32,
    data_b64: &str,
) -> Result<(), String> {
    use std::io::Write;
    let fid = validate_file_id(file_id)?;
    let bytes = b64_decode(data_b64)?;
    let tmp_dir = attachments_root(app_dir).join(format!(".tmp_{fid}"));
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("创建附件暂存目录失败: {e}"))?;
    let part_path = tmp_dir.join(format!("{index}.part"));
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&part_path)
        .map_err(|e| format!("打开附件分片失败: {e}"))?;
    f.write_all(&bytes).map_err(|e| format!("写入附件分片失败: {e}"))?;
    f.sync_all().map_err(|e| format!("落盘附件分片失败: {e}"))?;
    Ok(())
}

pub fn attachment_assemble(
    app_dir: &std::path::Path,
    file_id: &str,
    total_chunks: u32,
) -> Result<u64, String> {
    use std::io::{Read, Write};
    let fid = validate_file_id(file_id)?;
    if total_chunks == 0 || total_chunks > 1_000_000 {
        return Err("无效的附件分片总数".into());
    }
    let root = attachments_root(app_dir);
    let tmp_dir = root.join(format!(".tmp_{fid}"));
    let staging = root.join(format!("{fid}.bin.assembling"));
    let final_path = root.join(format!("{fid}.bin"));
    let unverified_marker = root.join(format!("{fid}.unverified"));
    let verified_marker = root.join(format!("{fid}.verified"));

    // P0-10 & NEW8-P1-01: 幂等恢复 —— 若上次组装已完成且已落盘 .unverified 或 .verified（在删除传输日志前崩溃或锁屏），直接返回已组装大小供上层重新校验并清理日志
    if !tmp_dir.exists() && final_path.is_file() && (unverified_marker.is_file() || verified_marker.is_file()) {
        let meta = std::fs::symlink_metadata(&final_path)
            .map_err(|e| format!("读取已组装附件元信息失败: {e}"))?;
        if meta.file_type().is_file() {
            return Ok(meta.len());
        }
    }

    std::fs::create_dir_all(&root).map_err(|e| format!("创建附件目录失败: {e}"))?;
    let mut out = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&staging)
        .map_err(|e| format!("创建合并文件失败: {e}"))?;
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    let mut total_bytes: u64 = 0;

    for idx in 0..total_chunks {
        let part_path = tmp_dir.join(format!("{idx}.part"));
        let mut part = std::fs::File::open(&part_path).map_err(|_| {
            let _ = std::fs::remove_file(&staging);
            format!("缺少附件分片 #{idx}")
        })?;
        loop {
            let n = part.read(&mut buf).map_err(|e| format!("读取分片 #{idx} 失败: {e}"))?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n]).map_err(|e| format!("合并写入失败: {e}"))?;
            total_bytes += n as u64;
        }
    }
    out.sync_all().map_err(|e| format!("合并落盘失败: {e}"))?;
    drop(out);

    // 先落盘 .unverified 标记再替换 .bin，明确区分新版未校验半成品与 v26.12.15 历史完整附件（NEW-P0-01）
    {
        let mut mf = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&unverified_marker)
            .map_err(|e| format!("写入未校验标记失败: {e}"))?;
        mf.write_all(b"pending").map_err(|e| format!("写入未校验标记失败: {e}"))?;
        mf.sync_all().map_err(|e| format!("同步未校验标记失败: {e}"))?;
    }
    let _ = std::fs::remove_file(root.join(format!("{fid}.verified")));
    std::fs::rename(&staging, &final_path).map_err(|e| format!("重命名附件失败: {e}"))?;
    let _ = shred_dir_recursive(&tmp_dir);
    let _ = std::fs::remove_dir(&tmp_dir);
    Ok(total_bytes)
}

pub fn attachment_mark_verified(
    app_dir: &std::path::Path,
    file_id: &str,
    meta_opt: Option<&AttachmentVerifiedMeta>,
) -> Result<(), String> {
    use std::io::Write;
    let fid = validate_file_id(file_id)?;
    let root = attachments_root(app_dir);
    let bin = root.join(format!("{fid}.bin"));
    let meta = std::fs::symlink_metadata(&bin).map_err(|_| "附件尚未组装完成，无法标记已校验".to_string())?;
    if !meta.file_type().is_file() {
        return Err("附件路径不是常规文件".into());
    }
    let marker = root.join(format!("{fid}.verified"));
    let temp_marker = make_atomic_temp_path(&marker)?;
    let payload = match meta_opt {
        Some(m) => serde_json::to_string(m).unwrap_or_else(|_| "{}".into()),
        None => "{}".into(),
    };
    let write_res = (|| -> Result<(), String> {
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp_marker)
            .map_err(|e| format!("创建附件校验标记失败: {e}"))?;
        f.write_all(payload.as_bytes())
            .map_err(|e| format!("写入附件校验标记失败: {e}"))?;
        f.sync_all().map_err(|e| format!("同步附件校验标记失败: {e}"))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&temp_marker);
        return Err(e);
    }
    commit_atomic_temp(&temp_marker, &marker)?;
    let _ = std::fs::remove_file(root.join(format!("{fid}.unverified")));
    Ok(())
}

pub fn attachment_info(app_dir: &std::path::Path, file_id: &str) -> Result<AttachmentInfo, String> {
    let fid = validate_file_id(file_id)?;
    let root = attachments_root(app_dir);
    let path = root.join(format!("{fid}.bin"));
    // Round-23 Important (I4): 仅明确 ErrorKind::NotFound 返回 exists=false；任何真实 I/O 错或非文件异常必须向上报错，防止调用方误判损坏并删除/ACK！
    let bin_meta = match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_file() => m,
        Ok(_) => return Err("附件路径不是常规文件".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(AttachmentInfo {
                exists: false,
                size: 0,
                verified: false,
                legacy: false,
                format: None,
                plain_size: None,
                sha256: None,
                total_chunks: None,
            });
        }
        Err(e) => return Err(format!("读取附件元信息失败: {e}")),
    };
    let verified_path = root.join(format!("{fid}.verified"));
    let unverified_path = root.join(format!("{fid}.unverified"));
    match std::fs::symlink_metadata(&verified_path) {
        Ok(m) if m.file_type().is_file() => {
            let raw = std::fs::read_to_string(&verified_path)
                .map_err(|e| format!("读取附件校验标记内容失败: {e}"))?;
            let parsed: AttachmentVerifiedMeta =
                serde_json::from_str::<AttachmentVerifiedMeta>(&raw).unwrap_or_default();
            return Ok(AttachmentInfo {
                exists: true,
                size: bin_meta.len(),
                verified: true,
                legacy: false,
                format: parsed.format,
                plain_size: parsed.plain_size,
                sha256: parsed.sha256,
                total_chunks: parsed.total_chunks,
            });
        }
        Ok(_) => return Err("附件校验标记路径不是常规文件".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("读取附件校验标记状态失败: {e}")),
    }
    match std::fs::symlink_metadata(&unverified_path) {
        Ok(m) if m.file_type().is_file() => {
            return Ok(AttachmentInfo {
                exists: true,
                size: bin_meta.len(),
                verified: false,
                legacy: false,
                format: None,
                plain_size: None,
                sha256: None,
                total_chunks: None,
            });
        }
        Ok(_) => return Err("附件未校验标记路径不是常规文件".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("读取附件未校验标记状态失败: {e}")),
    }
    // 既无 .verified 也无 .unverified：来自 v26.12.15 升级前的历史完整附件（NEW-P0-01）
    Ok(AttachmentInfo {
        exists: true,
        size: bin_meta.len(),
        verified: true,
        legacy: true,
        format: Some("plain".into()),
        plain_size: Some(bin_meta.len()),
        sha256: None,
        total_chunks: None,
    })
}

pub fn attachment_cleanup_unverified(
    app_dir: &std::path::Path,
    keep_storage_ids: &[String],
) -> Result<u64, String> {
    let root = attachments_root(app_dir);
    let Some(canon_root) = ensure_safe_attachments_root(&root)? else {
        return Ok(0);
    };
    let keep: std::collections::HashSet<&str> = keep_storage_ids.iter().map(|s| s.as_str()).collect();
    let entries = std::fs::read_dir(&root).map_err(|e| format!("读取附件目录失败: {e}"))?;
    let mut removed = 0u64;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else { continue };
        let path = entry.path();
        if ensure_path_inside_root(&canon_root, &path).is_err() {
            continue;
        }
        if let Some(fid) = name_str.strip_suffix(".bin.assembling") {
            if !keep.contains(fid) && shred_file(&path).is_ok() {
                removed += 1;
            }
        } else if let Some(fid) = name_str.strip_prefix(".tmp_") {
            if !keep.contains(fid) {
                let _ = shred_dir_recursive(&path);
                let _ = std::fs::remove_dir(&path);
                removed += 1;
            }
        } else if let Some(fid) = name_str.strip_suffix(".bin") {
            // NEW-P0-01：仅清理带有显式 .unverified 标记且未校验的新版半成品；绝不误删无标记的 v26.12.15 历史完整附件
            let has_verified = std::fs::symlink_metadata(root.join(format!("{fid}.verified")))
                .map(|m| m.file_type().is_file())
                .unwrap_or(false);
            let has_unverified = std::fs::symlink_metadata(root.join(format!("{fid}.unverified")))
                .map(|m| m.file_type().is_file())
                .unwrap_or(false);
            if has_unverified && !has_verified && !keep.contains(fid) && shred_file(&path).is_ok() {
                let _ = std::fs::remove_file(root.join(format!("{fid}.unverified")));
                removed += 1;
            }
        }
    }
    Ok(removed)
}

pub fn attachment_read_chunk(
    app_dir: &std::path::Path,
    file_id: &str,
    offset: u64,
    length: u64,
) -> Result<AttachmentChunkResult, String> {
    use std::io::{Read, Seek, SeekFrom};
    let fid = validate_file_id(file_id)?;
    let path = attachments_root(app_dir).join(format!("{fid}.bin"));
    let mut file = std::fs::File::open(&path).map_err(|_| "附件文件不存在或已被清理".to_string())?;
    let total_size = file.metadata().map_err(|e| format!("读取附件元信息失败: {e}"))?.len();
    if offset >= total_size {
        return Ok(AttachmentChunkResult {
            data_b64: String::new(),
            total_size,
            eof: true,
        });
    }
    let want = length.clamp(1, MAX_IPC_READ_BYTES).min(total_size - offset) as usize;
    file.seek(SeekFrom::Start(offset)).map_err(|e| format!("定位附件偏移失败: {e}"))?;
    let mut buf = vec![0u8; want];
    file.read_exact(&mut buf).map_err(|e| format!("读取附件切片失败: {e}"))?;
    let next_offset = offset + (buf.len() as u64);
    Ok(AttachmentChunkResult {
        data_b64: b64_encode(&buf),
        total_size,
        eof: next_offset >= total_size,
    })
}

pub fn attachment_save_to_path(
    app_dir: &std::path::Path,
    file_id: &str,
    dest_path: &str,
) -> Result<u64, String> {
    use std::io::{Read, Write};
    let fid = validate_file_id(file_id)?;
    let resolved = normalize_fs_path(dest_path);
    if resolved.is_empty() {
        return Err("导出文件路径为空".into());
    }
    let src_path = attachments_root(app_dir).join(format!("{fid}.bin"));
    let dest = std::path::PathBuf::from(&resolved);
    if is_same_existing_file(&src_path, &dest) {
        return Err("目标路径不能与内部附件文件相同".into());
    }
    let mut src = std::fs::File::open(&src_path).map_err(|_| "本地附件文件不存在".to_string())?;
    let expected = src.metadata().map_err(|e| format!("读取附件大小失败: {e}"))?.len();
    let temp = make_atomic_temp_path(&dest)?;
    let write_res = (|| -> Result<u64, String> {
        let mut dst = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp)
            .map_err(|e| format!("无法创建临时目标文件 ({resolved}): {e}"))?;
        let mut buf = vec![0u8; STREAM_BUF_BYTES];
        let mut written: u64 = 0;
        loop {
            let n = src.read(&mut buf).map_err(|e| format!("读取附件流失败: {e}"))?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).map_err(|e| format!("写入导出文件失败: {e}"))?;
            written += n as u64;
        }
        dst.sync_all().map_err(|e| format!("刷新导出文件失败: {e}"))?;
        if written != expected {
            return Err(format!("导出校验失败：预期 {expected} 字节，实际 {written} 字节"));
        }
        Ok(written)
    })();
    match write_res {
        Ok(written) => {
            commit_atomic_temp(&temp, &dest)?;
            Ok(written)
        }
        Err(err) => {
            let _ = std::fs::remove_file(&temp);
            Err(err)
        }
    }
}

pub fn attachment_delete(app_dir: &std::path::Path, file_id: &str) -> Result<(), String> {
    let fid = validate_file_id(file_id)?;
    let root = attachments_root(app_dir);
    let Some(canon_root) = ensure_safe_attachments_root(&root)? else {
        return Ok(());
    };
    let mut errs: Vec<String> = Vec::new();
    for name in [
        format!("{fid}.bin"),
        format!("{fid}.verified"),
        format!("{fid}.unverified"),
        format!("{fid}.bin.assembling"),
    ] {
        let p = root.join(name);
        if let Err(e) = ensure_path_inside_root(&canon_root, &p) {
            errs.push(e);
            continue;
        }
        if let Err(e) = shred_file(&p) {
            errs.push(e);
        }
    }
    let tmp_dir = root.join(format!(".tmp_{fid}"));
    if let Err(e) = ensure_path_inside_root(&canon_root, &tmp_dir) {
        errs.push(e);
    } else {
        if let Err(e) = shred_dir_recursive(&tmp_dir) {
            errs.push(e);
        }
        if let Err(e) = std::fs::remove_dir(&tmp_dir) {
            if e.kind() != std::io::ErrorKind::NotFound {
                errs.push(format!("删除暂存目录失败: {e}"));
            }
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("；"))
    }
}

/// 不可逆销毁：覆盖全部表敏感字段 -> 删除记录 -> secure_delete + VACUUM -> 校验 WAL TRUNCATE checkpoint；
/// 并独立执行不跟随符号链接的附件目录覆写清理，任何阶段错误均汇总上报（P0-06, P0-07, P0-08）
pub fn check_shred_expected_epoch(
    conn: &Connection,
    expected_epoch: Option<&str>,
) -> Result<(), String> {
    if let Some(exp) = expected_epoch {
        if exp == "__EMPTY__" {
            let count: i64 = conn
                .query_row("SELECT COUNT(*) FROM identity", [], |r| r.get(0))
                .map_err(|e| e.to_string())?;
            if count > 0 {
                return Err("[WORKSPACE_EPOCH_MISMATCH] 身份状态已在其他会话中发生变更，已中止空工作区清理重试".into());
            }
        } else if !exp.is_empty() {
            let _ = check_expected_epoch(conn, Some(exp))?;
        }
    }
    Ok(())
}

pub fn secure_shred_all(
    conn: &Connection,
    app_dir: &std::path::Path,
    expected_epoch: Option<&str>,
) -> Result<(), String> {
    secure_shred_all_detailed(conn, app_dir, expected_epoch).map_err(ShredError::into_message)
}

pub(crate) fn secure_shred_all_detailed(
    conn: &Connection,
    app_dir: &std::path::Path,
    expected_epoch: Option<&str>,
) -> Result<(), ShredError> {
    check_shred_expected_epoch(conn, expected_epoch).map_err(ShredError::PreCommitRollback)?;
    let mut errs: Vec<String> = Vec::new();

    // 阶段 1a（R2-P1-03）：单事务原子逻辑清零与删表；将 msg_id = '' 与 sender_fpr = NULL 同步清空避免唯一索引碰撞，
    // 任意失败立即完整回滚并中止，不进入提交后清理阶段（重试可完全恢复）
    let noise = "0".repeat(4096);
    conn.execute_batch("PRAGMA secure_delete = ON;")
        .map_err(|e| ShredError::PreCommitRollback(e.to_string()))?;
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| ShredError::PreCommitRollback(e.to_string()))?;
    let tx_res = (|| -> Result<(), String> {
        check_shred_expected_epoch(conn, expected_epoch)?;
        conn.execute(
            "UPDATE identity SET name = '', email = '', private_key = ?1, pq_keys = ?1, public_key = '', fingerprint = ''",
            params![noise],
        )
        .map_err(|e| e.to_string())?;
        conn.execute("UPDATE contacts SET name = '', public_key = NULL, fingerprint = NULL", [])
            .map_err(|e| e.to_string())?;
        conn.execute(
            "UPDATE groups SET name = '', creator = '', members = '[]', membership_unverified = 0",
            [],
        )
        .map_err(|e| e.to_string())?;
        conn.execute(
            "UPDATE messages SET body = '', msg_id = '', blocks = '[]', sender_fpr = NULL, channel = NULL",
            [],
        )
        .map_err(|e| e.to_string())?;
        conn.execute("UPDATE partial_messages SET received = '{}'", [])
            .map_err(|e| e.to_string())?;
        conn.execute("UPDATE file_transfers SET payload = '', sender_fpr = ''", [])
            .map_err(|e| e.to_string())?;
        conn.execute("UPDATE settings SET value = ''", [])
            .map_err(|e| e.to_string())?;
        conn.execute(
            "UPDATE contacts_migration_conflicts SET name = '', public_key = NULL, fingerprint = NULL",
            [],
        )
        .map_err(|e| e.to_string())?;
        conn.execute(
            "UPDATE messages_migration_conflicts SET body = '', msg_id = '', blocks = '[]', sender_fpr = NULL, channel = NULL",
            [],
        )
        .map_err(|e| e.to_string())?;
        wipe_all_inner(conn)?;
        Ok(())
    })();
    match tx_res {
        Ok(()) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| ShredError::PreCommitRollback(e.to_string()))?;
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(ShredError::PreCommitRollback(format!(
                "数据库清理阶段失败: {e}"
            )));
        }
    }

    // 阶段 1b：提交后的 VACUUM + WAL TRUNCATE checkpoint 强校验
    let post_db_res = (|| -> Result<(), String> {
        conn.execute_batch("VACUUM;").map_err(|e| e.to_string())?;

        // 显式执行并校验 WAL TRUNCATE checkpoint，避免连接存活期间 -wal 文件继续残留旧明文（P0-06）
        let (busy, log_frames, checkpointed): (i64, i64, i64) = conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .map_err(|e| format!("WAL checkpoint 失败: {e}"))?;
        if busy != 0 || (log_frames > 0 && checkpointed < log_frames) {
            return Err(format!(
                "WAL checkpoint 未完全截断 (busy={busy}, log={log_frames}, checkpointed={checkpointed})"
            ));
        }
        Ok(())
    })();
    if let Err(e) = post_db_res {
        errs.push(format!("数据库清理阶段失败: {e}"));
    }

    // 阶段 2：附件目录与导出暂存目录销毁独立执行，不受 DB 阶段失败影响，且严格禁止跟随符号链接
    let att_root = attachments_root(app_dir);
    if let Err(e) = shred_dir_recursive(&att_root) {
        errs.push(format!("附件目录清理阶段失败: {e}"));
    }
    if let Err(e) = std::fs::remove_dir(&att_root) {
        if e.kind() != std::io::ErrorKind::NotFound {
            errs.push(format!("移除附件根目录失败: {e}"));
        }
    }
    let staging_root = app_dir.join(".export_staging");
    if let Err(e) = shred_dir_recursive(&staging_root) {
        errs.push(format!("导出暂存目录清理阶段失败: {e}"));
    }
    if let Err(e) = std::fs::remove_dir(&staging_root) {
        if e.kind() != std::io::ErrorKind::NotFound {
            errs.push(format!("移除导出暂存目录失败: {e}"));
        }
    }
    for seal_name in [
        VAULT_SEAL_KEY_FILE,
        VAULT_SEAL_SHREDDING_FILE,
        VAULT_SEAL_DPAPI_FILE,
        VAULT_SEAL_ANDROID_FILE,
    ] {
        let seal_key_path = app_dir.join(seal_name);
        match std::fs::symlink_metadata(&seal_key_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                if let Err(e) = std::fs::remove_file(&seal_key_path) {
                    errs.push(format!("移除本地封装密钥符号链接失败 ({seal_name}): {e}"));
                }
            }
            Ok(_) => {
                if let Err(e) = shred_file(&seal_key_path) {
                    errs.push(format!("清理本地封装密钥失败 ({seal_name}): {e}"));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                errs.push(format!("检查本地封装密钥失败 ({seal_name}): {e}"));
            }
        }
    }

    if errs.is_empty() {
        Ok(())
    } else {
        Err(ShredError::PostCommitPartial(errs.join("；")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memory_db() -> Connection {
        open(std::path::Path::new(":memory:")).unwrap()
    }

    #[test]
    fn identity_roundtrip() {
        let conn = memory_db();
        assert!(identity_get(&conn).unwrap().is_none());
        let id = Identity {
            name: "测试".into(),
            email: "t@example.com".into(),
            public_key: "PUB".into(),
            private_key: "PRIV".into(),
            fingerprint: "ABCD".into(),
            curve: "curve25519".into(),
            has_passphrase: true,
            pq_keys: None,
            revoked_at: None,
            created_at: 123,
        };
        identity_save(&conn, &id, None).unwrap();
        let got = identity_get(&conn).unwrap().unwrap();
        assert_eq!(got.name, "测试");
        assert!(got.has_passphrase);
        // 同指纹覆盖保存允许；不同指纹拒绝静默覆盖（P0-05）
        identity_save(&conn, &Identity { name: "改名".into(), ..id.clone() }, None).unwrap();
        assert_eq!(identity_get(&conn).unwrap().unwrap().name, "改名");
        assert!(identity_save(&conn, &Identity { fingerprint: "OTHER".into(), ..id }, None).is_err());
    }

    #[test]
    fn contact_and_message_crud() {
        let conn = memory_db();
        let c = contact_add(
            &conn,
            &Contact {
                id: 0,
                name: "Alice".into(),
                public_key: Some("PK".into()),
                fingerprint: Some("FF00".into()),
                verified: false,
                created_at: 1,
            },
        )
        .unwrap();
        assert!(c.id > 0);
        assert_eq!(contacts_list(&conn).unwrap().len(), 1);

        let m = message_add(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(c.id),
                group_id: None,
                direction: "out".into(),
                body: "你好".into(),
                msg_id: "ABCDEFGH".into(),
                blocks: vec!["block1".into(), "block2".into()],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: None,
                channel: None,
                endpoint_id: None,
                created_at: 2,
            },
        )
        .unwrap();
        assert_eq!(messages_list(&conn, Some(c.id)).unwrap()[0].blocks.len(), 2);
        message_set_status(&conn, m.id, "sent").unwrap();
        assert_eq!(messages_list(&conn, Some(c.id)).unwrap()[0].status, "sent");

        contact_delete(&conn, c.id).unwrap();
        assert!(contacts_list(&conn).unwrap().is_empty());
        assert!(messages_list(&conn, Some(c.id)).unwrap().is_empty());
        assert!(!message_exists_by_msg_id(&conn, "ABCDEFGH", None, None).unwrap());
    }

    #[test]
    fn group_crud_and_group_messages() {
        let conn = memory_db();
        let g = Group {
            id: "g_abc".into(),
            name: "项目群".into(),
            creator: "aa".into(),
            members: vec!["aa".into(), "bb".into()],
            membership_unverified: false,
            created_at: 1,
        };
        group_upsert(&conn, &g).unwrap();
        assert_eq!(groups_list(&conn).unwrap().len(), 1);
        assert_eq!(group_get(&conn, "g_abc").unwrap().unwrap().members.len(), 2);

        // 更新（改名 + 改成员）
        group_upsert(&conn, &Group { name: "新群名".into(), members: vec!["aa".into()], ..g.clone() }).unwrap();
        let got = group_get(&conn, "g_abc").unwrap().unwrap();
        assert_eq!(got.name, "新群名");
        assert_eq!(got.members, vec!["aa".to_string()]);

        message_add(
            &conn,
            &Message {
                id: 0,
                contact_id: None,
                group_id: Some("g_abc".into()),
                direction: "in".into(),
                body: "群消息".into(),
                msg_id: "GM1".into(),
                blocks: vec![],
                signature_ok: true,
                status: "sent".into(),
                sender_fpr: Some("bb".into()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 3,
            },
        )
        .unwrap();
        assert_eq!(messages_list_by_group(&conn, "g_abc").unwrap()[0].body, "群消息");

        group_delete(&conn, "g_abc").unwrap();
        assert!(groups_list(&conn).unwrap().is_empty());
        assert!(messages_list_by_group(&conn, "g_abc").unwrap().is_empty());
    }

    #[test]
    fn partial_and_settings() {
        let conn = memory_db();
        partial_upsert(
            &conn,
            &PartialMessage { msg_id: "ID1".into(), total: 3, received: r#"{"1":"aa"}"#.into(), context_contact_id: None, created_at: 1 },
        )
        .unwrap();
        partial_upsert(
            &conn,
            &PartialMessage { msg_id: "ID1".into(), total: 3, received: r#"{"1":"aa","2":"bb"}"#.into(), context_contact_id: Some(7), created_at: 2 },
        )
        .unwrap();
        let got = partial_get(&conn, "ID1").unwrap().unwrap();
        assert_eq!(got.total, 3);
        assert_eq!(got.context_contact_id, Some(7));
        assert!(got.received.contains("\"2\""));
        partial_delete(&conn, "ID1").unwrap();
        assert!(partial_get(&conn, "ID1").unwrap().is_none());

        settings_set(&conn, "blockSize", "1200").unwrap();
        assert_eq!(settings_get(&conn, "blockSize").unwrap().unwrap(), "1200");
        assert!(settings_get(&conn, "nope").unwrap().is_none());
    }

    #[test]
    fn null_contact_messages_and_wipe() {
        let conn = memory_db();
        message_add(
            &conn,
            &Message {
                id: 0,
                contact_id: None,
                group_id: None,
                direction: "in".into(),
                body: "陌生消息".into(),
                msg_id: "ZZZZ".into(),
                blocks: vec![],
                signature_ok: false,
                status: "local".into(),
                sender_fpr: None,
                channel: None,
                endpoint_id: None,
                created_at: 5,
            },
        )
        .unwrap();
        assert_eq!(messages_list(&conn, None).unwrap().len(), 1);
        group_upsert(
            &conn,
            &Group {
                id: "g_wipe_test".into(),
                name: "待清理群".into(),
                creator: "a".repeat(40),
                members: vec!["a".repeat(40)],
                membership_unverified: false,
                created_at: 10,
            },
        )
        .unwrap();
        assert_eq!(groups_list(&conn).unwrap().len(), 1);
        wipe_all(&conn).unwrap();
        assert!(messages_list(&conn, None).unwrap().is_empty());
        assert!(groups_list(&conn).unwrap().is_empty());
        assert!(identity_get(&conn).unwrap().is_none());
    }

    #[test]
    fn write_text_file_handles_file_uri_and_verifies_bytes() {
        let dir = std::env::temp_dir();
        let raw_path = dir.join("pigeon test export 01.txt");
        let _ = std::fs::remove_file(&raw_path);
        let encoded = format!("file://{}", raw_path.to_string_lossy().replace(' ', "%20"));
        let content = "Pigeon 密钥备份内容 123";
        write_text_file(&encoded, content).unwrap();
        assert_eq!(std::fs::read_to_string(&raw_path).unwrap(), content);
        let _ = std::fs::remove_file(&raw_path);
    }

    #[test]
    fn attachment_streaming_and_secure_shred() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-att-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let conn = open(&dir.join("test.db")).unwrap();

        // 拒绝路径穿越 ID
        assert!(attachment_put_chunk(&dir, "../evil", 0, "AA==").is_err());
        assert!(attachment_put_chunk(&dir, "short", 0, "AA==").is_err());

        // 多分片流式组装与读取
        let fid = "0123456789abcdef0123456789abcdef";
        let part0 = vec![0x42u8; 3000];
        let part1 = b"pigeon-tail-payload-2026".to_vec();
        let mut expected = part0.clone();
        expected.extend_from_slice(&part1);

        attachment_put_chunk(&dir, fid, 0, &b64_encode(&part0)).unwrap();
        attachment_put_chunk(&dir, fid, 1, &b64_encode(&part1)).unwrap();
        let assembled_len = attachment_assemble(&dir, fid, 2).unwrap();
        assert_eq!(assembled_len, expected.len() as u64);

        let info = attachment_info(&dir, fid).unwrap();
        assert!(info.exists);
        assert_eq!(info.size, expected.len() as u64);

        // 分段切片读取并还原
        let c0 = attachment_read_chunk(&dir, fid, 0, 2000).unwrap();
        assert!(!c0.eof);
        let c1 = attachment_read_chunk(&dir, fid, 2000, 5000).unwrap();
        assert!(c1.eof);
        let mut reconstructed = b64_decode(&c0.data_b64).unwrap();
        reconstructed.extend_from_slice(&b64_decode(&c1.data_b64).unwrap());
        assert_eq!(reconstructed, expected);

        // 流式保存到目标路径
        let export_path = dir.join("exported.bin");
        let saved_len = attachment_save_to_path(&dir, fid, &export_path.to_string_lossy()).unwrap();
        assert_eq!(saved_len, expected.len() as u64);
        assert_eq!(std::fs::read(&export_path).unwrap(), expected);

        // 写入敏感身份后执行 secure_shred_all：库空 + 附件覆写删除
        identity_save(
            &conn,
            &Identity {
                name: "Secret".into(),
                email: "".into(),
                public_key: "PUB".into(),
                private_key: "TOP-SECRET-PRIV-KEY-CONTENT".into(),
                fingerprint: "a".repeat(40),
                curve: "curve25519".into(),
                has_passphrase: true,
                pq_keys: Some("PQ-SECRET-KEYRING".into()),
                revoked_at: None,
                created_at: 1,
            },
            None,
        )
        .unwrap();
        secure_shred_all(&conn, &dir, None).unwrap();
        assert!(identity_get(&conn).unwrap().is_none());
        assert!(!attachment_info(&dir, fid).unwrap().exists);
        let raw_db = std::fs::read(dir.join("test.db")).unwrap();
        assert!(!raw_db.windows(16).any(|w| w == b"TOP-SECRET-PRIV-"));
        // P0-06: 在连接仍然打开时检查 WAL 文件同样不可残留任何旧明文
        let wal_path = dir.join("test.db-wal");
        if wal_path.exists() {
            let raw_wal = std::fs::read(&wal_path).unwrap();
            assert_eq!(raw_wal.len(), 0, "WAL 应被 TRUNCATE 清空");
            assert!(!raw_wal.windows(16).any(|w| w == b"TOP-SECRET-PRIV-"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_shred_and_symlink_safety_and_identity_guards() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-hardening-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("mock.db");
        let conn = open(&db_path).unwrap();

        // P1-01 & P0-04: 空库门禁 + 条件创建阻止覆盖 + 保护 pqKeys 不被清空
        let gate0 = identity_gate_status(&conn).unwrap();
        assert!(!gate0.exists);
        let id = Identity {
            name: "Alice".into(),
            email: "a@example.com".into(),
            public_key: "PUB".into(),
            private_key: "PRIV-MARKER-987654321".into(),
            fingerprint: "a".repeat(40),
            curve: "curve25519".into(),
            has_passphrase: true,
            pq_keys: Some("PQ-KEYRING-JSON".into()),
            revoked_at: None,
            created_at: 100,
        };
        let created = identity_create_if_empty(&conn, &id).unwrap();
        assert!(!created.workspace_epoch.is_empty());
        assert!(identity_create_if_empty(&conn, &id).is_err());

        let gate1 = identity_gate_status(&conn).unwrap();
        assert!(gate1.exists && gate1.has_passphrase);
        assert_eq!(gate1.workspace_epoch, created.workspace_epoch);

        // P0-02: 拒绝将已有 pq_keys 置空，拒绝空代次或过期 workspace_epoch 覆盖
        assert!(identity_update_guarded(
            &conn,
            &Identity { pq_keys: None, ..id.clone() },
            &created.workspace_epoch
        ).is_err());
        assert!(identity_update_guarded(&conn, &id, "").is_err());
        assert!(identity_update_guarded(&conn, &id, "stale-epoch").is_err());
        let updated = identity_update_guarded(
            &conn,
            &Identity { name: "Alice2".into(), ..id.clone() },
            &created.workspace_epoch,
        )
        .unwrap();
        assert_ne!(updated.workspace_epoch, created.workspace_epoch);

        // P0-08: 原子计数增一与清零（清零必须推进工作区代次，使同代次挂起的旧抹除决定立即失效）
        assert!(failed_unlock_increment(&conn, 3, Some("stale-epoch")).is_err());
        let r1 = failed_unlock_increment(&conn, 3, Some(&updated.workspace_epoch)).unwrap();
        assert_eq!((r1.count, r1.reached_limit), (1, false));
        let r2 = failed_unlock_increment(&conn, 3, Some(&updated.workspace_epoch)).unwrap();
        assert_eq!((r2.count, r2.reached_limit), (2, false));
        let r3 = failed_unlock_increment(&conn, 3, Some(&updated.workspace_epoch)).unwrap();
        assert_eq!((r3.count, r3.reached_limit), (3, true));
        let reset_res = failed_unlock_reset(&conn, Some(&updated.workspace_epoch)).unwrap();
        assert_ne!(reset_res.workspace_epoch, updated.workspace_epoch);
        assert_eq!(settings_get(&conn, FAILED_UNLOCK_COUNT_KEY).unwrap().as_deref(), Some("0"));
        assert!(
            secure_shred_all(&conn, &dir, Some(&r3.workspace_epoch)).is_err(),
            "成功解锁清零计数后，旧抹除决定对应的过期代次必须被拒绝"
        );

        // P0-03 & P2-06: 原子批量安全配置更新共享 workspace_epoch
        let batch_res = settings_batch_set_guarded(
            &conn,
            &[
                SettingEntry { key: FAILED_WIPE_LIMIT_KEY.into(), value: "5".into() },
                SettingEntry { key: FAILED_UNLOCK_COUNT_KEY.into(), value: "0".into() },
            ],
            &reset_res.workspace_epoch,
            true,
        )
        .unwrap();
        assert_ne!(batch_res.workspace_epoch, reset_res.workspace_epoch);
        assert!(identity_update_guarded(&conn, &id, &reset_res.workspace_epoch).is_err());

        // NEW-P0-01: 模拟 v26.12.15 升级前遗留 .bin（既无 .verified 也无 .unverified）绝不可被清理误删
        let legacy_fid = "11112222333344445555666677778888";
        let att_root = attachments_root(&dir);
        std::fs::create_dir_all(&att_root).unwrap();
        std::fs::write(att_root.join(format!("{legacy_fid}.bin")), b"abc").unwrap();
        let legacy_info = attachment_info(&dir, legacy_fid).unwrap();
        assert!(legacy_info.exists && legacy_info.verified && legacy_info.legacy);

        // P1-10: 新版组装生成 .unverified，校验通过后写入元数据并移除 .unverified
        let fid = "fedcba9876543210fedcba9876543210";
        // 取回校验失败后重试：暂存分片不会改变旧 .bin，重新组装才会替换它。
        attachment_put_chunk(&dir, fid, 0, &b64_encode(b"stale")).unwrap();
        attachment_assemble(&dir, fid, 1).unwrap();
        attachment_put_chunk(&dir, fid, 0, &b64_encode(b"payload")).unwrap();
        let before = attachment_read_chunk(&dir, fid, 0, 32).unwrap();
        assert_eq!(b64_decode(&before.data_b64).unwrap(), b"stale");
        attachment_assemble(&dir, fid, 1).unwrap();
        let after = attachment_read_chunk(&dir, fid, 0, 32).unwrap();
        assert_eq!(b64_decode(&after.data_b64).unwrap(), b"payload");
        let unverified_info = attachment_info(&dir, fid).unwrap();
        assert!(unverified_info.exists && !unverified_info.verified && !unverified_info.legacy);

        // 另放一个未完成的新版附件，验证 cleanup 只清它而不删 legacy
        let abandoned_fid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        attachment_put_chunk(&dir, abandoned_fid, 0, &b64_encode(b"junk")).unwrap();
        attachment_assemble(&dir, abandoned_fid, 1).unwrap();
        let removed = attachment_cleanup_unverified(&dir, &[fid.to_string()]).unwrap();
        assert_eq!(removed, 1);
        assert!(attachment_info(&dir, legacy_fid).unwrap().exists, "v26.12.15 旧附件必须保留");
        assert!(attachment_info(&dir, fid).unwrap().exists, "保留列表内附件必须保留");
        assert!(!attachment_info(&dir, abandoned_fid).unwrap().exists, "未校验孤立新版半成品应清理");

        attachment_mark_verified(
            &dir,
            fid,
            Some(&AttachmentVerifiedMeta {
                format: Some("pga2".into()),
                plain_size: Some(7),
                sha256: Some("deadbeef".into()),
                total_chunks: Some(1),
            }),
        )
        .unwrap();
        let verified_info = attachment_info(&dir, fid).unwrap();
        assert!(verified_info.verified && !verified_info.legacy);
        assert_eq!(verified_info.format.as_deref(), Some("pga2"));
        assert_eq!(verified_info.plain_size, Some(7));

        // P0-06 & P0-07: WAL 明文标记与目录外符号链接保护
        let marker = "WAL-UNIQUE-PLAINTEXT-MARKER-20261216";
        settings_set(&conn, "probe_key", marker).unwrap();
        let outside_file = dir.join("outside_precious.txt");
        std::fs::write(&outside_file, "DO-NOT-TOUCH").unwrap();
        #[cfg(unix)]
        {
            let evil_link = attachments_root(&dir).join("escape_link.bin");
            std::os::unix::fs::symlink(&outside_file, &evil_link).unwrap();
        }

        // 过期代次抹除必须被拒绝（P0-08）
        assert!(secure_shred_all(&conn, &dir, Some("stale-epoch")).is_err());
        secure_shred_all(&conn, &dir, Some(&batch_res.workspace_epoch)).unwrap();

        // P0-05: 原子备份恢复仅允许空库，且同事务落库身份与配置
        let restored = restore_full_backup_atomic(
            &conn,
            &id,
            &[SettingEntry { key: "pgp_certs_v1".into(), value: "[]".into() }],
        )
        .unwrap();
        assert!(!restored.workspace_epoch.is_empty());
        assert_eq!(settings_get(&conn, "pgp_certs_v1").unwrap().as_deref(), Some("[]"));
        assert!(restore_full_backup_atomic(&conn, &id, &[]).is_err(), "非空库必须拒绝覆盖恢复");
        // NEW3-P0-02: 非空库下 "__EMPTY__" 空库清理守卫必须拒绝，防止误清新建身份；空库下则正常放行清理残留附件
        assert!(secure_shred_all(&conn, &dir, Some("__EMPTY__")).is_err());
        secure_shred_all(&conn, &dir, Some(&restored.workspace_epoch)).unwrap();
        assert!(secure_shred_all(&conn, &dir, Some("__EMPTY__")).is_ok());

        // 连接仍然打开，检查主库和 WAL 均无明文残留
        let raw_main = std::fs::read(&db_path).unwrap();
        assert!(!raw_main.windows(marker.len()).any(|w| w == marker.as_bytes()));
        let wal_path = dir.join("mock.db-wal");
        if wal_path.exists() {
            let raw_wal = std::fs::read(&wal_path).unwrap();
            assert_eq!(raw_wal.len(), 0);
            assert!(!raw_wal.windows(marker.len()).any(|w| w == marker.as_bytes()));
        }
        // 目录外被符号链接指向的文件必须毫发无损
        assert_eq!(std::fs::read_to_string(&outside_file).unwrap(), "DO-NOT-TOUCH");

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn make_test_pgp_and_bundle(name: &str, gen: u32) -> (String, String, String) {
        let key = pigeon_core::pgp::generate_identity(
            name,
            &format!("{name}@pigeon.test"),
            None,
            pigeon_core::pgp::CurveId::Curve25519,
        )
        .unwrap();
        let mut kr = pigeon_core::bundle::create_keyring(1_000).unwrap();
        for g in 2..=gen {
            kr = pigeon_core::bundle::rotate_keyring(&kr, g, 1_000 + i64::from(g)).unwrap();
        }
        let kr_gen = kr.gen.unwrap_or(1);
        let payload = pigeon_core::bundle::bundle_pgp_binding_payload(
            pigeon_core::bundle::BUNDLE_VERSION,
            &key.fingerprint,
            &kr.ed_pk,
            &kr.mldsa_pk,
            &kr.kem.pk,
            &kr.kem.x_pk,
            kr_gen,
        )
        .unwrap();
        let pgp_sig =
            pigeon_core::pgp::sign_detached_with_private_key_b64(&payload, &key.private_key, "")
                .unwrap();
        let bundle = pigeon_core::bundle::build_bundle(&pigeon_core::bundle::BundleSource {
            pgp_public: &key.public_key,
            pgp_fpr: Some(&key.fingerprint),
            pgp_sig: Some(&pgp_sig),
            gen: Some(kr_gen),
            keyring: &kr,
            certs: vec![],
            revocations: vec![],
        })
        .unwrap();
        let bundle_json = serde_json::to_string(&bundle).unwrap();
        (key.fingerprint, key.public_key, bundle_json)
    }

    #[test]
    fn p1_02_p1_07_p1_09_p1_10_channel_epoch_contact_uniqueness_and_atomic_message_dedup() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-db-remediation-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("legacy_dups.db");
        let (bob_fpr, bob_pgp, bob_bundle) = make_test_pgp_and_bundle("BobRem", 1);
        let spaced_upper_fpr = format!(" {} {} ", bob_fpr[..8].to_uppercase(), bob_fpr[8..].to_uppercase());

        // 构造含重复联系人（不同大小写/空格）与等价/差异重复消息的旧库
        {
            let raw = Connection::open(&db_path).unwrap();
            raw.execute_batch(
                r#"
                CREATE TABLE identity (id INTEGER PRIMARY KEY CHECK (id = 1), name TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', public_key TEXT NOT NULL, private_key TEXT NOT NULL, fingerprint TEXT NOT NULL, curve TEXT NOT NULL DEFAULT 'curve25519', has_passphrase INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
                CREATE TABLE contacts (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, public_key TEXT, fingerprint TEXT, verified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
                CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, contact_id INTEGER, group_id TEXT, direction TEXT NOT NULL, body TEXT NOT NULL, msg_id TEXT NOT NULL DEFAULT '', blocks TEXT NOT NULL DEFAULT '[]', signature_ok INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'local', sender_fpr TEXT, created_at INTEGER NOT NULL);
                CREATE TABLE partial_messages (msg_id TEXT PRIMARY KEY, total INTEGER NOT NULL, received TEXT NOT NULL, context_contact_id INTEGER, created_at INTEGER NOT NULL);
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                "#,
            )
            .unwrap();
            raw.execute(
                "INSERT INTO contacts (id, name, public_key, fingerprint, verified, created_at) VALUES (1, 'Bob1', ?1, ?2, 0, 100)",
                params![bob_pgp, spaced_upper_fpr],
            )
            .unwrap();
            raw.execute(
                "INSERT INTO contacts (id, name, public_key, fingerprint, verified, created_at) VALUES (2, 'Bob2', ?1, ?2, 1, 200)",
                params![bob_bundle, bob_fpr],
            )
            .unwrap();
            raw.execute(
                "INSERT INTO messages (contact_id, group_id, direction, body, msg_id, created_at) VALUES (1, NULL, 'in', 'm1', 'M1', 10)",
                [],
            )
            .unwrap();
            raw.execute(
                "INSERT INTO messages (contact_id, group_id, direction, body, msg_id, created_at) VALUES (2, NULL, 'in', 'm2', 'M2', 20)",
                [],
            )
            .unwrap();
            raw.execute(
                "INSERT INTO messages (contact_id, group_id, direction, body, msg_id, created_at) VALUES (2, NULL, 'in', 'm1', 'M1', 30)",
                [],
            )
            .unwrap();
        }

        // 打开迁移：合并重复联系人并重映射消息 + 去重完全等价重复消息
        let conn = open(&db_path).unwrap();
        let cs = contacts_list(&conn).unwrap();
        assert_eq!(cs.len(), 1);
        assert_eq!(cs[0].id, 1);
        assert_eq!(cs[0].fingerprint.as_deref(), Some(bob_fpr.as_str()));
        assert_eq!(cs[0].public_key.as_deref(), Some(bob_bundle.as_str()));
        assert!(cs[0].verified);
        let remap_raw = settings_get(&conn, CONTACT_ID_REMAP_KEY).unwrap().unwrap();
        let remap: std::collections::BTreeMap<String, i64> = serde_json::from_str(&remap_raw).unwrap();
        assert_eq!(remap.get("2"), Some(&1));
        let bob_msgs = messages_list(&conn, Some(1)).unwrap();
        assert_eq!(bob_msgs.len(), 2);
        // R2-P1-02: 同正文重复行 (M1@10 vs M1@30) 优先保留较新时间戳 M1@30 作为活跃行，并将较旧变体无损归档至冲突表
        assert_eq!(bob_msgs[0].msg_id, "M2");
        assert_eq!(bob_msgs[0].created_at, 20);
        assert_eq!(bob_msgs[1].msg_id, "M1");
        assert_eq!(bob_msgs[1].created_at, 30);
        let archived_m1: (i64, Option<i64>, i64) = conn
            .query_row(
                "SELECT COUNT(*), MIN(orig_contact_id), MIN(created_at) FROM messages_migration_conflicts WHERE msg_id = 'M1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(archived_m1, (1, Some(1), 10));

        // P1-09: 再次添加同归一化指纹联系人必须幂等返回原行，绝不插入重复行
        let dup_c = contact_add(
            &conn,
            &Contact {
                id: 0,
                name: "BobDup".into(),
                public_key: Some("OTHER".into()),
                fingerprint: Some(spaced_upper_fpr.clone()),
                verified: false,
                created_at: 300,
            },
        )
        .unwrap();
        assert_eq!(dup_c.id, 1);
        assert_eq!(contacts_list(&conn).unwrap().len(), 1);

        // P1-02 & P1-10: 持久化 channel 并验证 DM 与多发送者群消息的原子去重
        let r1 = message_add_if_absent_guarded(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(1),
                group_id: None,
                direction: "out".into(),
                body: "hello room".into(),
                msg_id: "ROOM_DM_1".into(),
                blocks: vec![],
                signature_ok: true,
                status: "sent".into(),
                sender_fpr: Some("self".into()),
                channel: Some("room".into()),
                endpoint_id: None,
                created_at: 40,
            },
            None,
        )
        .unwrap();
        assert!(r1.inserted);
        assert_eq!(r1.message.channel.as_deref(), Some("room"));
        let r2 = message_add_if_absent_guarded(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(1),
                group_id: None,
                direction: "out".into(),
                body: "hello room duplicate".into(),
                msg_id: "ROOM_DM_1".into(),
                blocks: vec![],
                signature_ok: true,
                status: "sent".into(),
                sender_fpr: Some("self".into()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 41,
            },
            None,
        )
        .unwrap();
        assert!(!r2.inserted);
        assert_eq!(r2.message.id, r1.message.id);

        // 群消息：同 group_id + direction='in' + msg_id，不同 sender_fpr 必须保留两条，相同 sender_fpr 原子去重
        let gm_a = message_add_if_absent_guarded(
            &conn,
            &Message {
                id: 0,
                contact_id: None,
                group_id: Some("g_1".into()),
                direction: "in".into(),
                body: "from A".into(),
                msg_id: "SAME_GM".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some("alice".into()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 50,
            },
            None,
        )
        .unwrap();
        let gm_b = message_add_if_absent_guarded(
            &conn,
            &Message {
                id: 0,
                contact_id: None,
                group_id: Some("g_1".into()),
                direction: "in".into(),
                body: "from B".into(),
                msg_id: "SAME_GM".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some("bob".into()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 51,
            },
            None,
        )
        .unwrap();
        let gm_a_dup = message_add_if_absent_guarded(
            &conn,
            &Message {
                id: 0,
                contact_id: None,
                group_id: Some("g_1".into()),
                direction: "in".into(),
                body: "from A dup".into(),
                msg_id: "SAME_GM".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some("ALICE".into()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 52,
            },
            None,
        )
        .unwrap();
        assert!(gm_a.inserted);
        assert!(gm_b.inserted);
        assert!(!gm_a_dup.inserted);
        assert_eq!(gm_a_dup.message.id, gm_a.message.id);
        assert_eq!(messages_list_by_group(&conn, "g_1").unwrap().len(), 2);

        // P1-07: expected_epoch 校验拒绝过期会话写入
        settings_set(&conn, WORKSPACE_EPOCH_KEY, "epoch-live-1").unwrap();
        assert!(contact_add_guarded(
            &conn,
            &Contact {
                id: 0,
                name: "Stale".into(),
                public_key: Some("PK".into()),
                fingerprint: Some("ddeeff".into()),
                verified: false,
                created_at: 500,
            },
            None,
            Some("epoch-stale-0"),
        )
        .is_err());
        assert!(message_add_if_absent_guarded(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(1),
                group_id: None,
                direction: "in".into(),
                body: "stale".into(),
                msg_id: "STALE_1".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some(bob_fpr.clone()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 60,
            },
            Some("epoch-stale-0"),
        )
        .is_err());
        assert_eq!(contacts_list(&conn).unwrap().len(), 1);

        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_p1_01_duplicate_contact_migration_never_transfers_verified_and_quarantines_conflicts() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-r2-p1-01-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let (bob_fpr, bob_pgp, bob_bundle_1) = make_test_pgp_and_bundle("BobR2", 1);
        // 构造第二个同 PGP 指纹但不同 PQ 身份锚点的冲突 BundleV2
        let bob_key2 = pigeon_core::pgp::generate_identity(
            "BobConflict",
            "bob-c@pigeon.test",
            None,
            pigeon_core::pgp::CurveId::Curve25519,
        )
        .unwrap();
        let kr_a = pigeon_core::bundle::create_keyring(1_000).unwrap();
        let kr_b = pigeon_core::bundle::create_keyring(2_000).unwrap();
        let sign_bundle = |kr: &pigeon_core::bundle::PqKeyring| {
            let kr_gen = kr.gen.unwrap_or(1);
            let payload = pigeon_core::bundle::bundle_pgp_binding_payload(
                pigeon_core::bundle::BUNDLE_VERSION,
                &bob_key2.fingerprint,
                &kr.ed_pk,
                &kr.mldsa_pk,
                &kr.kem.pk,
                &kr.kem.x_pk,
                kr_gen,
            )
            .unwrap();
            let sig = pigeon_core::pgp::sign_detached_with_private_key_b64(
                &payload,
                &bob_key2.private_key,
                "",
            )
            .unwrap();
            serde_json::to_string(
                &pigeon_core::bundle::build_bundle(&pigeon_core::bundle::BundleSource {
                    pgp_public: &bob_key2.public_key,
                    pgp_fpr: Some(&bob_key2.fingerprint),
                    pgp_sig: Some(&sig),
                    gen: Some(kr_gen),
                    keyring: kr,
                    certs: vec![],
                    revocations: vec![],
                })
                .unwrap(),
            )
            .unwrap()
        };
        let conflict_bundle_a = sign_bundle(&kr_a);
        let conflict_bundle_b = sign_bundle(&kr_b);

        // 情形 A（ID 1 = verified classic PGP, ID 2 = unverified valid BundleV2）
        // 与情形 B（ID 1 = unverified valid BundleV2, ID 2 = verified classic PGP）
        for (label, first_pk, first_v, second_pk, second_v) in [
            ("classic_first", bob_pgp.as_str(), 1i64, bob_bundle_1.as_str(), 0i64),
            ("bundle_first", bob_bundle_1.as_str(), 0i64, bob_pgp.as_str(), 1i64),
        ] {
            let db_path = dir.join(format!("{label}.db"));
            {
                let raw = Connection::open(&db_path).unwrap();
                raw.execute_batch(
                    r#"
                    CREATE TABLE identity (id INTEGER PRIMARY KEY CHECK (id = 1), name TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', public_key TEXT NOT NULL, private_key TEXT NOT NULL, fingerprint TEXT NOT NULL, curve TEXT NOT NULL DEFAULT 'curve25519', has_passphrase INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
                    CREATE TABLE contacts (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, public_key TEXT, fingerprint TEXT, verified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
                    CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, contact_id INTEGER, group_id TEXT, direction TEXT NOT NULL, body TEXT NOT NULL, msg_id TEXT NOT NULL DEFAULT '', blocks TEXT NOT NULL DEFAULT '[]', signature_ok INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'local', sender_fpr TEXT, created_at INTEGER NOT NULL);
                    CREATE TABLE partial_messages (msg_id TEXT PRIMARY KEY, total INTEGER NOT NULL, received TEXT NOT NULL, context_contact_id INTEGER, created_at INTEGER NOT NULL);
                    CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                    "#,
                )
                .unwrap();
                raw.execute(
                    "INSERT INTO contacts (id, name, public_key, fingerprint, verified, created_at) VALUES (1, 'BobA', ?1, ?2, ?3, 100)",
                    params![first_pk, bob_fpr.to_uppercase(), first_v],
                )
                .unwrap();
                raw.execute(
                    "INSERT INTO contacts (id, name, public_key, fingerprint, verified, created_at) VALUES (2, 'BobB', ?1, ?2, ?3, 200)",
                    params![second_pk, bob_fpr.to_lowercase(), second_v],
                )
                .unwrap();
            }
            let conn = open(&db_path).unwrap();
            let cs = contacts_list(&conn).unwrap();
            assert_eq!(cs.len(), 1, "{label}: should collapse to one contact");
            assert_eq!(cs[0].id, 1, "{label}: should preserve earliest contact ID");
            assert_eq!(
                cs[0].public_key.as_deref(),
                Some(bob_bundle_1.as_str()),
                "{label}: should prefer valid BundleV2"
            );
            assert!(
                !cs[0].verified,
                "{label}: MUST NOT transfer verified=true from classic PGP onto unverified BundleV2"
            );
            let conflict_count: i64 = conn
                .query_row("SELECT COUNT(*) FROM contacts_migration_conflicts", [], |r| r.get(0))
                .unwrap();
            assert_eq!(conflict_count, 1, "{label}: displaced classic key record must be retained for review");
        }

        // 情形 C：同一指纹存在两个不同 PQ 身份锚点（即使两行均 verified=1），必须强制 verified=false 并隔离冲突行
        let conflict_path = dir.join("pq_conflict.db");
        {
            let raw = Connection::open(&conflict_path).unwrap();
            raw.execute_batch(
                r#"
                CREATE TABLE identity (id INTEGER PRIMARY KEY CHECK (id = 1), name TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', public_key TEXT NOT NULL, private_key TEXT NOT NULL, fingerprint TEXT NOT NULL, curve TEXT NOT NULL DEFAULT 'curve25519', has_passphrase INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
                CREATE TABLE contacts (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, public_key TEXT, fingerprint TEXT, verified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
                CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, contact_id INTEGER, group_id TEXT, direction TEXT NOT NULL, body TEXT NOT NULL, msg_id TEXT NOT NULL DEFAULT '', blocks TEXT NOT NULL DEFAULT '[]', signature_ok INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'local', sender_fpr TEXT, created_at INTEGER NOT NULL);
                CREATE TABLE partial_messages (msg_id TEXT PRIMARY KEY, total INTEGER NOT NULL, received TEXT NOT NULL, context_contact_id INTEGER, created_at INTEGER NOT NULL);
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                "#,
            )
            .unwrap();
            raw.execute(
                "INSERT INTO contacts (id, name, public_key, fingerprint, verified, created_at) VALUES (1, 'BobX', ?1, ?2, 1, 100)",
                params![conflict_bundle_a, bob_key2.fingerprint],
            )
            .unwrap();
            raw.execute(
                "INSERT INTO contacts (id, name, public_key, fingerprint, verified, created_at) VALUES (2, 'BobY', ?1, ?2, 1, 200)",
                params![conflict_bundle_b, bob_key2.fingerprint],
            )
            .unwrap();
        }
        let conn = open(&conflict_path).unwrap();
        let cs = contacts_list(&conn).unwrap();
        assert_eq!(cs.len(), 1);
        assert!(!cs[0].verified, "conflicting PQ anchors MUST require re-verification");
        let (reason, q_pk): (String, String) = conn
            .query_row(
                "SELECT reason, public_key FROM contacts_migration_conflicts LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(reason, "pq_anchor_conflict");
        assert_eq!(q_pk, conflict_bundle_b);

        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_p1_02_message_migration_quarantines_divergent_content_and_survives_reopen() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-r2-p1-02-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // 1) 4-row combined case (body, status, created_at varied across duplicate contacts 1 & 2) + 1 strictly identical row
        let db_path = dir.join("combined_4rows.db");
        {
            let raw = Connection::open(&db_path).unwrap();
            raw.execute_batch(
                r#"
                CREATE TABLE identity (id INTEGER PRIMARY KEY CHECK (id = 1), name TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', public_key TEXT NOT NULL, private_key TEXT NOT NULL, fingerprint TEXT NOT NULL, curve TEXT NOT NULL DEFAULT 'curve25519', has_passphrase INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
                CREATE TABLE contacts (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, public_key TEXT, fingerprint TEXT, verified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
                CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, contact_id INTEGER, group_id TEXT, direction TEXT NOT NULL, body TEXT NOT NULL, msg_id TEXT NOT NULL DEFAULT '', blocks TEXT NOT NULL DEFAULT '[]', signature_ok INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'local', sender_fpr TEXT, created_at INTEGER NOT NULL);
                CREATE TABLE partial_messages (msg_id TEXT PRIMARY KEY, total INTEGER NOT NULL, received TEXT NOT NULL, context_contact_id INTEGER, created_at INTEGER NOT NULL);
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                INSERT INTO contacts (id, name, public_key, fingerprint, verified, created_at) VALUES (1, 'Bob1', NULL, 'AA01', 0, 100);
                INSERT INTO contacts (id, name, public_key, fingerprint, verified, created_at) VALUES (2, 'Bob2', NULL, 'aa01', 0, 200);
                INSERT INTO messages (id, contact_id, group_id, direction, body, msg_id, status, created_at) VALUES (10, 1, NULL, 'out', 'first', 'SHARED1', 'queued', 4000);
                INSERT INTO messages (id, contact_id, group_id, direction, body, msg_id, status, created_at) VALUES (11, 2, NULL, 'out', 'other', 'SHARED1', 'queued', 4000);
                INSERT INTO messages (id, contact_id, group_id, direction, body, msg_id, status, created_at) VALUES (12, 2, NULL, 'out', 'first', 'SHARED1', 'sent', 4000);
                INSERT INTO messages (id, contact_id, group_id, direction, body, msg_id, status, created_at) VALUES (13, 2, NULL, 'out', 'first', 'SHARED1', 'queued', 6000);
                INSERT INTO messages (id, contact_id, group_id, direction, body, msg_id, status, created_at) VALUES (14, 2, NULL, 'out', 'first', 'SHARED1', 'sent', 4000);
                "#,
            )
            .unwrap();
        }
        // 首次打开 + 两次重新打开：#12 (sent@4000) 为活跃胜出，#14 与 #12 全字段（含 orig_contact_id=2）完全一致安全折叠，
        // #10 (queued@4000, orig=1), #11 (other@4000, orig=2), #13 (queued@6000, orig=2) 全部保留在 conflicts！
        for reopen in 0..3 {
            let conn = open(&db_path).unwrap();
            let msgs = messages_list(&conn, Some(1)).unwrap();
            assert_eq!(msgs.len(), 1, "reopen #{reopen}: active table holds survivor");
            assert_eq!(msgs[0].id, 12);
            assert_eq!(msgs[0].status, "sent");
            assert_eq!(msgs[0].created_at, 4000);
            type ConflictRow = (i64, Option<i64>, Option<i64>, String, String, i64);
            let conflicts: Vec<ConflictRow> = {
                let mut stmt = conn
                    .prepare("SELECT orig_id, orig_contact_id, contact_id, body, status, created_at FROM messages_migration_conflicts ORDER BY orig_id")
                    .unwrap();
                stmt.query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
                })
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
            };
            assert_eq!(
                conflicts,
                vec![
                    (10, Some(1), Some(1), "first".into(), "queued".into(), 4000),
                    (11, Some(2), Some(1), "other".into(), "queued".into(), 4000),
                    (13, Some(2), Some(1), "first".into(), "queued".into(), 6000),
                ],
                "reopen #{reopen}: all 3 distinct non-winning variants preserved with true orig_contact_id"
            );
            // 删除前提校验必须同时覆盖归档冲突表中的 created_at=6000，拒绝 delete@5000 (bound 4999)！
            let del = contact_delete_conditional(&conn, 1, Some(4999), None, None, None).unwrap();
            assert!(!del.deleted, "reopen #{reopen}: archived 6000 row must block delete@5000");
            assert_eq!(del.reason.as_deref(), Some("newer_message"));
        }

        // 2) Metadata-only progression case: queued@4000 vs sent@6000 on single contact -> sent@6000 active, queued@4000 archived, delete@5000 rejected
        let meta_path = dir.join("metadata_progression.db");
        {
            let raw = Connection::open(&meta_path).unwrap();
            raw.execute_batch(
                r#"
                CREATE TABLE identity (id INTEGER PRIMARY KEY CHECK (id = 1), name TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', public_key TEXT NOT NULL, private_key TEXT NOT NULL, fingerprint TEXT NOT NULL, curve TEXT NOT NULL DEFAULT 'curve25519', has_passphrase INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
                CREATE TABLE contacts (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, public_key TEXT, fingerprint TEXT, verified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
                CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, contact_id INTEGER, group_id TEXT, direction TEXT NOT NULL, body TEXT NOT NULL, msg_id TEXT NOT NULL DEFAULT '', blocks TEXT NOT NULL DEFAULT '[]', signature_ok INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'local', sender_fpr TEXT, created_at INTEGER NOT NULL);
                CREATE TABLE partial_messages (msg_id TEXT PRIMARY KEY, total INTEGER NOT NULL, received TEXT NOT NULL, context_contact_id INTEGER, created_at INTEGER NOT NULL);
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                INSERT INTO contacts (id, name, public_key, fingerprint, verified, created_at) VALUES (1, 'Bob', NULL, 'aa01', 0, 100);
                INSERT INTO messages (id, contact_id, group_id, direction, body, msg_id, status, created_at) VALUES (10, 1, NULL, 'out', 'same', 'M1', 'queued', 4000);
                INSERT INTO messages (id, contact_id, group_id, direction, body, msg_id, status, created_at) VALUES (11, 1, NULL, 'out', 'same', 'M1', 'sent', 6000);
                "#,
            )
            .unwrap();
        }
        for reopen in 0..3 {
            let conn = open(&meta_path).unwrap();
            let msgs = messages_list(&conn, Some(1)).unwrap();
            assert_eq!(msgs.len(), 1);
            assert_eq!(msgs[0].id, 11);
            assert_eq!(msgs[0].status, "sent");
            assert_eq!(msgs[0].created_at, 6000);
            let q_rows: Vec<(i64, Option<i64>, String, i64)> = {
                let mut stmt = conn
                    .prepare("SELECT orig_id, orig_contact_id, status, created_at FROM messages_migration_conflicts")
                    .unwrap();
                stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                    .unwrap()
                    .map(|r| r.unwrap())
                    .collect()
            };
            assert_eq!(q_rows, vec![(10, Some(1), "queued".into(), 4000)], "reopen #{reopen}");
            let del = contact_delete_conditional(&conn, 1, Some(4999), None, None, None).unwrap();
            assert!(!del.deleted);
            assert_eq!(del.reason.as_deref(), Some("newer_message"));
        }

        // 3) Distinct body @6000 in conflicts while surviving active row is @4000 -> delete@5000 MUST STILL be rejected!
        let div_path = dir.join("divergent_6000_protects_delete.db");
        {
            let raw = Connection::open(&div_path).unwrap();
            raw.execute_batch(
                r#"
                CREATE TABLE identity (id INTEGER PRIMARY KEY CHECK (id = 1), name TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', public_key TEXT NOT NULL, private_key TEXT NOT NULL, fingerprint TEXT NOT NULL, curve TEXT NOT NULL DEFAULT 'curve25519', has_passphrase INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
                CREATE TABLE contacts (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, public_key TEXT, fingerprint TEXT, verified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
                CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, contact_id INTEGER, group_id TEXT, direction TEXT NOT NULL, body TEXT NOT NULL, msg_id TEXT NOT NULL DEFAULT '', blocks TEXT NOT NULL DEFAULT '[]', signature_ok INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'local', sender_fpr TEXT, created_at INTEGER NOT NULL);
                CREATE TABLE partial_messages (msg_id TEXT PRIMARY KEY, total INTEGER NOT NULL, received TEXT NOT NULL, context_contact_id INTEGER, created_at INTEGER NOT NULL);
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                INSERT INTO contacts (id, name, public_key, fingerprint, verified, created_at) VALUES (1, 'Bob1', NULL, 'AA01', 0, 100);
                INSERT INTO contacts (id, name, public_key, fingerprint, verified, created_at) VALUES (2, 'Bob2', NULL, 'aa01', 0, 200);
                INSERT INTO messages (id, contact_id, group_id, direction, body, msg_id, created_at) VALUES (10, 1, NULL, 'in', 'first', 'SHARED1', 4000);
                INSERT INTO messages (id, contact_id, group_id, direction, body, msg_id, created_at) VALUES (11, 2, NULL, 'in', 'other', 'SHARED1', 6000);
                "#,
            )
            .unwrap();
        }
        let conn = open(&div_path).unwrap();
        let (orig_id, orig_cid, eff_cid, body, ts): (i64, Option<i64>, Option<i64>, String, i64) = conn
            .query_row(
                "SELECT orig_id, orig_contact_id, contact_id, body, created_at FROM messages_migration_conflicts",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!((orig_id, orig_cid, eff_cid, body.as_str(), ts), (11, Some(2), Some(1), "other", 6000));
        let del = contact_delete_conditional(&conn, 1, Some(4999), None, None, None).unwrap();
        assert!(!del.deleted);
        assert_eq!(del.reason.as_deref(), Some("newer_message"));
        drop(conn);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_p1_03_secure_shred_all_handles_multi_sender_group_collision_and_atomic_rollback_retry() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-r2-p1-03-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("multi_sender_reset.db");
        let conn = open(&db_path).unwrap();

        let id = Identity {
            name: "Alice".into(),
            email: "alice@pigeon.test".into(),
            public_key: "PUB".into(),
            private_key: "PRIV-SECRET".into(),
            fingerprint: "a".repeat(40),
            curve: "curve25519".into(),
            has_passphrase: true,
            pq_keys: Some("PQ-SECRET".into()),
            revoked_at: None,
            created_at: 1,
        };
        let created = identity_create_if_empty(&conn, &id).unwrap();
        group_upsert(
            &conn,
            &Group {
                id: "g_alpha".into(),
                name: "Alpha".into(),
                creator: "aa".into(),
                members: vec!["aa".into(), "bb".into()],
                membership_unverified: false,
                created_at: 1,
            },
        )
        .unwrap();
        for (sender, body, ts) in [("aa", "from-aa", 10), ("bb", "from-bb", 20)] {
            let res = message_add_if_absent_guarded(
                &conn,
                &Message {
                    id: 0,
                    contact_id: None,
                    group_id: Some("g_alpha".into()),
                    direction: "in".into(),
                    body: body.into(),
                    msg_id: "SAMEID".into(),
                    blocks: vec![],
                    signature_ok: true,
                    status: "local".into(),
                    sender_fpr: Some(sender.into()),
                    channel: Some("relay".into()),
                    endpoint_id: None,
                    created_at: ts,
                },
                Some(&created.workspace_epoch),
            )
            .unwrap();
            assert!(res.inserted);
        }
        assert_eq!(messages_list_by_group(&conn, "g_alpha").unwrap().len(), 2);

        // 1) 注入事务中途故障：必须完整回滚，不留半修改身份，也不删除附件/封装密钥，解除故障后重试必成功
        let seal_key_file = dir.join(VAULT_SEAL_KEY_FILE);
        std::fs::write(&seal_key_file, b"SEAL-KEY-INTACT").unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_messages_reset BEFORE UPDATE ON messages BEGIN SELECT RAISE(ABORT, 'injected_reset_fault'); END;",
        )
        .unwrap();
        let err = secure_shred_all(&conn, &dir, Some(&created.workspace_epoch)).unwrap_err();
        assert!(err.contains("injected_reset_fault"), "got: {err}");
        let intact_id = identity_get(&conn).unwrap().expect("identity must remain intact after rollback");
        assert_eq!(intact_id.name, "Alice");
        assert_eq!(intact_id.private_key, "PRIV-SECRET");
        assert_eq!(messages_list_by_group(&conn, "g_alpha").unwrap().len(), 2);
        assert!(seal_key_file.exists(), "post-commit file cleanup must not run after SQL rollback");

        // 2) 移除注入故障后重试：两条共享 (g_alpha, SAMEID) 不同 sender_fpr 的群消息必须顺利原子清空无唯一索引碰撞
        conn.execute_batch("DROP TRIGGER fail_messages_reset;").unwrap();
        secure_shred_all(&conn, &dir, Some(&created.workspace_epoch)).unwrap();
        assert!(identity_get(&conn).unwrap().is_none());
        assert!(messages_list_by_group(&conn, "g_alpha").unwrap().is_empty());
        assert!(!seal_key_file.exists());
        // 再次以 "__EMPTY__" 重试清理仍保持幂等成功
        secure_shred_all(&conn, &dir, Some("__EMPTY__")).unwrap();

        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_06_contact_delete_conditional_aborts_on_intervening_newer_message_and_commits_clock_atomically() {
        let conn = memory_db();
        let bob = contact_add(
            &conn,
            &Contact {
                id: 0,
                name: "Bob".into(),
                public_key: Some("PK".into()),
                fingerprint: Some("b".repeat(40)),
                verified: false,
                created_at: 1000,
            },
        )
        .unwrap();
        message_add(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(bob.id),
                group_id: None,
                direction: "in".into(),
                body: "old".into(),
                msg_id: "M4000".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some("b".repeat(40)),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 4000,
            },
        )
        .unwrap();
        message_add(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(bob.id),
                group_id: None,
                direction: "in".into(),
                body: "newer".into(),
                msg_id: "M6000".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some("b".repeat(40)),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 6000,
            },
        )
        .unwrap();
        let clock = SettingEntry {
            key: "pigeon_contact_sync_clock_v1".into(),
            value: "enc-tombstone-5000".into(),
        };
        let img_tomb = SettingEntry {
            key: "pigeon_sync_img_tombstones_v1".into(),
            value: "enc-img-tombstones".into(),
        };

        // 1) 删除时间 5000 早于最新消息 6000 -> 原子拒绝，联系人、两条消息、时钟与图片墓碑均完好无损
        let res = contact_delete_conditional(&conn, bob.id, Some(5000), Some(&clock), Some(&img_tomb), None).unwrap();
        assert!(!res.deleted);
        assert_eq!(res.reason.as_deref(), Some("newer_message"));
        assert_eq!(contacts_list(&conn).unwrap().len(), 1);
        assert_eq!(messages_list(&conn, Some(bob.id)).unwrap().len(), 2);
        assert!(settings_get(&conn, "pigeon_contact_sync_clock_v1").unwrap().is_none());
        assert!(settings_get(&conn, "pigeon_sync_img_tombstones_v1").unwrap().is_none());

        // 2) 注入 settings 写入失败 -> contact_add / contact_update / contact_delete_conditional 均必须与时钟共同回滚
        conn.execute_batch(
            "CREATE TRIGGER fail_clock_set BEFORE INSERT ON settings WHEN NEW.key = 'pigeon_contact_sync_clock_v1' BEGIN SELECT RAISE(ABORT, 'clock_io_err'); END;",
        )
        .unwrap();
        assert!(contact_add_guarded(
            &conn,
            &Contact {
                id: 0,
                name: "AtomicAddFail".into(),
                public_key: Some("PK2".into()),
                fingerprint: Some("c".repeat(40)),
                verified: true,
                created_at: 2000,
            },
            Some(&clock),
            None,
        )
        .is_err());
        assert_eq!(contacts_list(&conn).unwrap().len(), 1, "contact_add must roll back on clock failure");

        assert!(contact_update_guarded(
            &conn,
            &Contact { verified: true, name: "Mutated".into(), ..bob.clone() },
            Some(&clock),
            None,
        )
        .is_err());
        assert_eq!(contacts_list(&conn).unwrap()[0].name, "Bob");
        assert!(!contacts_list(&conn).unwrap()[0].verified, "contact_update must roll back on clock failure");

        assert!(contact_delete_conditional(&conn, bob.id, Some(7000), Some(&clock), Some(&img_tomb), None).is_err());
        assert_eq!(contacts_list(&conn).unwrap().len(), 1);
        assert_eq!(messages_list(&conn, Some(bob.id)).unwrap().len(), 2);

        // 3) 解除时钟故障并注入图片墓碑写入失败 -> 删除、时钟与图片墓碑整体原子回滚（R3-P2-01）
        conn.execute_batch("DROP TRIGGER fail_clock_set;").unwrap();
        let upd_clock = SettingEntry {
            key: "pigeon_contact_sync_clock_v1".into(),
            value: "enc-clock-6500".into(),
        };
        let upd = contact_update_guarded(
            &conn,
            &Contact { verified: true, ..bob.clone() },
            Some(&upd_clock),
            None,
        )
        .unwrap();
        assert!(upd.verified);
        assert_eq!(
            settings_get(&conn, "pigeon_contact_sync_clock_v1").unwrap().as_deref(),
            Some("enc-clock-6500")
        );

        conn.execute_batch(
            "CREATE TRIGGER fail_img_tomb_set BEFORE INSERT ON settings WHEN NEW.key = 'pigeon_sync_img_tombstones_v1' BEGIN SELECT RAISE(ABORT, 'img_tomb_io_err'); END;",
        )
        .unwrap();
        assert!(contact_delete_conditional(&conn, bob.id, Some(7000), Some(&clock), Some(&img_tomb), None).is_err());
        assert_eq!(contacts_list(&conn).unwrap().len(), 1);
        assert_eq!(messages_list(&conn, Some(bob.id)).unwrap().len(), 2);
        assert_eq!(
            settings_get(&conn, "pigeon_contact_sync_clock_v1").unwrap().as_deref(),
            Some("enc-clock-6500"),
            "clock must stay at previous value when tombstone write fails"
        );
        assert!(settings_get(&conn, "pigeon_sync_img_tombstones_v1").unwrap().is_none());

        // 4) 解除图片墓碑故障 -> 删除、时钟与同步图片墓碑单事务共同提交
        conn.execute_batch("DROP TRIGGER fail_img_tomb_set;").unwrap();
        let ok = contact_delete_conditional(&conn, bob.id, Some(7000), Some(&clock), Some(&img_tomb), None).unwrap();
        assert!(ok.deleted);
        assert!(ok.reason.is_none());
        assert!(contacts_list(&conn).unwrap().is_empty());
        assert!(messages_list(&conn, Some(bob.id)).unwrap().is_empty());
        assert_eq!(
            settings_get(&conn, "pigeon_contact_sync_clock_v1").unwrap().as_deref(),
            Some("enc-tombstone-5000")
        );
        assert_eq!(
            settings_get(&conn, "pigeon_sync_img_tombstones_v1").unwrap().as_deref(),
            Some("enc-img-tombstones")
        );
    }

    #[test]
    fn messages_list_and_group_order_by_created_at_then_id() {
        let conn = memory_db();
        let bob = contact_add(
            &conn,
            &Contact {
                id: 0,
                name: "Bob".into(),
                fingerprint: Some("bbbb".into()),
                public_key: Some("pk".into()),
                verified: false,
                created_at: 100,
            },
        )
        .unwrap();
        group_upsert(
            &conn,
            &Group {
                id: "g_ord".into(),
                name: "OrderGroup".into(),
                creator: "aaaa".into(),
                members: vec!["aaaa".into(), "bbbb".into()],
                created_at: 100,
                membership_unverified: false,
            },
        )
        .unwrap();

        // 先插入较晚消息，再插入两条同时间戳较早消息，验证 ORDER BY created_at ASC, id ASC 确定性排序
        let m_late = message_add(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(bob.id),
                group_id: None,
                direction: "in".into(),
                body: "late".into(),
                msg_id: "m_late".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some("bbbb".into()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 2_000,
            },
        )
        .unwrap();
        let m_early_1 = message_add(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(bob.id),
                group_id: None,
                direction: "in".into(),
                body: "early-1".into(),
                msg_id: "m_early_1".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some("bbbb".into()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 1_000,
            },
        )
        .unwrap();
        let m_early_2 = message_add(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(bob.id),
                group_id: None,
                direction: "in".into(),
                body: "early-2".into(),
                msg_id: "m_early_2".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some("bbbb".into()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 1_000,
            },
        )
        .unwrap();

        let dm_rows = messages_list(&conn, Some(bob.id)).unwrap();
        let dm_ids: Vec<i64> = dm_rows.iter().map(|m| m.id).collect();
        assert_eq!(dm_ids, vec![m_early_1.id, m_early_2.id, m_late.id]);

        let g_late = message_add(
            &conn,
            &Message {
                id: 0,
                contact_id: None,
                group_id: Some("g_ord".into()),
                direction: "in".into(),
                body: "g-late".into(),
                msg_id: "g_late".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some("bbbb".into()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 5_000,
            },
        )
        .unwrap();
        let g_early_1 = message_add(
            &conn,
            &Message {
                id: 0,
                contact_id: None,
                group_id: Some("g_ord".into()),
                direction: "in".into(),
                body: "g-early-1".into(),
                msg_id: "g_early_1".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some("bbbb".into()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 3_000,
            },
        )
        .unwrap();
        let g_early_2 = message_add(
            &conn,
            &Message {
                id: 0,
                contact_id: None,
                group_id: Some("g_ord".into()),
                direction: "in".into(),
                body: "g-early-2".into(),
                msg_id: "g_early_2".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some("bbbb".into()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 3_000,
            },
        )
        .unwrap();

        let grp_rows = messages_list_by_group(&conn, "g_ord").unwrap();
        let grp_ids: Vec<i64> = grp_rows.iter().map(|m| m.id).collect();
        assert_eq!(grp_ids, vec![g_early_1.id, g_early_2.id, g_late.id]);
    }

    #[test]
    fn read_status_outranks_sent_queued_and_failed() {
        assert!(message_status_rank("read") > message_status_rank("sent"));
        assert!(message_status_rank("sent") > message_status_rank("queued"));
        assert!(message_status_rank("queued") > message_status_rank("failed"));
    }

    #[test]
    fn message_set_status_enforces_monotonic_outgoing_progression() {
        let conn = memory_db();
        let c = contact_add(
            &conn,
            &Contact {
                id: 0,
                name: "Bob".into(),
                fingerprint: Some("bbbb".into()),
                public_key: Some("pk".into()),
                verified: false,
                created_at: 1,
            },
        )
        .unwrap();
        let out_msg = message_add(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(c.id),
                group_id: None,
                direction: "out".into(),
                body: "hello".into(),
                msg_id: "m_mono_1".into(),
                blocks: vec![],
                signature_ok: true,
                status: "sending".into(),
                sender_fpr: Some("aaaa".into()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 100,
            },
        )
        .unwrap();

        message_set_status(&conn, out_msg.id, "queued").unwrap();
        assert_eq!(messages_list(&conn, Some(c.id)).unwrap()[0].status, "queued");
        message_set_status(&conn, out_msg.id, "sent").unwrap();
        assert_eq!(messages_list(&conn, Some(c.id)).unwrap()[0].status, "sent");
        // Outgoing sent MUST NOT downgrade to queued / sending / partial / local
        for stale in ["queued", "sending", "partial", "local"] {
            message_set_status(&conn, out_msg.id, stale).unwrap();
        }
        assert_eq!(messages_list(&conn, Some(c.id)).unwrap()[0].status, "sent");

        // Advance sent -> read; outgoing read MUST NOT downgrade to ANY non-read status (including local)
        message_set_status(&conn, out_msg.id, "read").unwrap();
        assert_eq!(messages_list(&conn, Some(c.id)).unwrap()[0].status, "read");
        for stale in ["sent", "queued", "sending", "partial", "failed", "local"] {
            message_set_status(&conn, out_msg.id, stale).unwrap();
        }
        assert_eq!(messages_list(&conn, Some(c.id)).unwrap()[0].status, "read");
    }

    #[test]
    fn group_delete_guarded_commits_tombstone_atomically_and_rolls_back_on_epoch_mismatch() {
        let conn = memory_db();
        settings_set(&conn, "workspace_epoch_v1", "ep-grp-1").unwrap();
        group_upsert(
            &conn,
            &Group {
                id: "g_atomic_1".into(),
                name: "AtomicGrp".into(),
                creator: "aa".into(),
                members: vec!["aa".into(), "bb".into()],
                membership_unverified: false,
                created_at: 100,
            },
        )
        .unwrap();
        let tomb = SettingEntry {
            key: "pigeon_sync_img_tombstones_v1".into(),
            value: "enc:tomb-atomic".into(),
        };
        // Epoch mismatch MUST roll back BOTH tombstone and group delete!
        assert!(group_delete_guarded(&conn, "g_atomic_1", Some("wrong-ep"), Some(&tomb)).is_err());
        assert_eq!(groups_list(&conn).unwrap().len(), 1);
        assert_eq!(settings_get(&conn, "pigeon_sync_img_tombstones_v1").unwrap(), None);

        // Matching epoch MUST commit BOTH group delete and tombstone in one transaction!
        group_delete_guarded(&conn, "g_atomic_1", Some("ep-grp-1"), Some(&tomb)).unwrap();
        assert!(groups_list(&conn).unwrap().is_empty());
        assert_eq!(
            settings_get(&conn, "pigeon_sync_img_tombstones_v1").unwrap().as_deref(),
            Some("enc:tomb-atomic")
        );
    }

    #[test]
    fn message_add_if_absent_requires_live_owner_and_emits_unified_epoch_code() {
        let conn = memory_db();
        settings_set(&conn, "workspace_epoch_v1", "ep-owner-1").unwrap();
        // Mismatched epoch error must carry unified [WORKSPACE_EPOCH_MISMATCH] tag
        let epoch_err = message_add_if_absent_guarded_with_opts(
            &conn,
            &Message {
                id: 0,
                contact_id: None,
                group_id: Some("missing_grp".into()),
                direction: "in".into(),
                body: "x".into(),
                msg_id: "m_ep".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some("aa".into()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 100,
            },
            Some("wrong-ep"),
            true,
        )
        .unwrap_err();
        assert!(epoch_err.contains("WORKSPACE_EPOCH_MISMATCH"));

        // Missing contact / group rejected when require_owner_exists=true
        assert!(message_add_if_absent_guarded_with_opts(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(999),
                group_id: None,
                direction: "in".into(),
                body: "orphan".into(),
                msg_id: "m_orphan_c".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some("aa".into()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 100,
            },
            Some("ep-owner-1"),
            true,
        )
        .is_err());
        assert!(message_add_if_absent_guarded_with_opts(
            &conn,
            &Message {
                id: 0,
                contact_id: None,
                group_id: Some("missing_grp".into()),
                direction: "in".into(),
                body: "orphan".into(),
                msg_id: "m_orphan_g".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some("aa".into()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 100,
            },
            Some("ep-owner-1"),
            true,
        )
        .is_err());

        // Inserting live contact/group succeeds with require_owner_exists=true
        let c = contact_add(
            &conn,
            &Contact {
                id: 0,
                name: "Live".into(),
                public_key: Some("pk".into()),
                fingerprint: Some("cc".repeat(20)),
                verified: false,
                created_at: 100,
            },
        )
        .unwrap();
        let inserted = message_add_if_absent_guarded_with_opts(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(c.id),
                group_id: None,
                direction: "in".into(),
                body: "ok".into(),
                msg_id: "m_live_c".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some("cc".repeat(20)),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 101,
            },
            Some("ep-owner-1"),
            true,
        )
        .unwrap();
        assert!(inserted.inserted);
    }

    #[test]
    fn group_delete_guarded_only_if_empty_preserves_group_with_message_or_changed_members() {
        let conn = memory_db();
        settings_set(&conn, WORKSPACE_EPOCH_KEY, "ep-grp-1").unwrap();
        let owner = "aa".repeat(20);
        let peer = "bb".repeat(20);
        group_upsert_guarded(
            &conn,
            &Group {
                id: "grp_atomic".into(),
                name: "Atomic".into(),
                creator: owner.clone(),
                members: vec![owner.clone()],
                membership_unverified: false,
                created_at: 1000,
            },
            Some("ep-grp-1"),
        )
        .unwrap();

        // Wrong created_at -> no-op
        assert!(!group_delete_guarded_with_opts(
            &conn,
            "grp_atomic",
            Some("ep-grp-1"),
            None,
            Some(999),
            Some(&owner),
            Some(1),
        )
        .unwrap());
        assert!(group_get(&conn, "grp_atomic").unwrap().is_some());

        // Insert a message into the group -> atomic conditional delete MUST NOT cascade-delete group or message!
        let ins = message_add_if_absent_guarded_with_opts(
            &conn,
            &Message {
                id: 0,
                contact_id: None,
                group_id: Some("grp_atomic".into()),
                direction: "in".into(),
                body: "hello".into(),
                msg_id: "m_grp_atomic_1".into(),
                blocks: vec![],
                signature_ok: true,
                status: "local".into(),
                sender_fpr: Some(peer.clone()),
                channel: Some("room".into()),
                endpoint_id: None,
                created_at: 1001,
            },
            Some("ep-grp-1"),
            true,
        )
        .unwrap();
        assert!(ins.inserted);
        assert!(!group_delete_guarded_with_opts(
            &conn,
            "grp_atomic",
            Some("ep-grp-1"),
            None,
            Some(1000),
            Some(&owner),
            Some(1),
        )
        .unwrap());
        assert!(group_get(&conn, "grp_atomic").unwrap().is_some());
        assert_eq!(messages_list_by_group(&conn, "grp_atomic").unwrap().len(), 1);

        // Delete message, add second member -> atomic conditional delete MUST NOT delete group!
        message_delete_guarded(&conn, ins.message.id, Some("ep-grp-1")).unwrap();
        group_upsert_guarded(
            &conn,
            &Group {
                id: "grp_atomic".into(),
                name: "Atomic".into(),
                creator: owner.clone(),
                members: vec![owner.clone(), peer],
                membership_unverified: false,
                created_at: 1000,
            },
            Some("ep-grp-1"),
        )
        .unwrap();
        assert!(!group_delete_guarded_with_opts(
            &conn,
            "grp_atomic",
            Some("ep-grp-1"),
            None,
            Some(1000),
            Some(&owner),
            Some(1),
        )
        .unwrap());
        assert!(group_get(&conn, "grp_atomic").unwrap().is_some());

        // Exact empty single-member match -> atomic conditional delete succeeds!
        group_upsert_guarded(
            &conn,
            &Group {
                id: "grp_atomic".into(),
                name: "Atomic".into(),
                creator: owner.clone(),
                members: vec![owner.clone()],
                membership_unverified: false,
                created_at: 1000,
            },
            Some("ep-grp-1"),
        )
        .unwrap();
        assert!(group_delete_guarded_with_opts(
            &conn,
            "grp_atomic",
            Some("ep-grp-1"),
            None,
            Some(1000),
            Some(&owner),
            Some(1),
        )
        .unwrap());
        assert!(group_get(&conn, "grp_atomic").unwrap().is_none());
    }

    #[test]
    fn group_upsert_rename_only_preserves_live_members_and_conditional_rollback_name() {
        let conn = memory_db();
        settings_set(&conn, WORKSPACE_EPOCH_KEY, "ep-ren-1").unwrap();
        let owner = "aa".repeat(20);
        let peer = "bb".repeat(20);
        // Initial insert via rename_only_if_exists creates the group
        let created = group_upsert_guarded_with_opts(
            &conn,
            &Group {
                id: "grp_ren".into(),
                name: "OldName".into(),
                creator: owner.clone(),
                members: vec![owner.clone(), peer.clone()],
                membership_unverified: false,
                created_at: 1000,
            },
            Some("ep-ren-1"),
            true,
            None,
        )
        .unwrap();
        assert_eq!(created.members.len(), 2);

        // Concurrent kick removes `peer` in DB!
        group_upsert_guarded(
            &conn,
            &Group {
                id: "grp_ren".into(),
                name: "OldName".into(),
                creator: owner.clone(),
                members: vec![owner.clone()],
                membership_unverified: false,
                created_at: 1000,
            },
            Some("ep-ren-1"),
        )
        .unwrap();

        // Stale caller attempts rename_only_if_exists with old 2-member snapshot -> MUST NOT resurrect kicked `peer`!
        let renamed = group_upsert_guarded_with_opts(
            &conn,
            &Group {
                id: "grp_ren".into(),
                name: "NewName".into(),
                creator: owner.clone(),
                members: vec![owner.clone(), peer.clone()],
                membership_unverified: false,
                created_at: 1000,
            },
            Some("ep-ren-1"),
            true,
            None,
        )
        .unwrap();
        assert_eq!(renamed.name, "NewName");
        assert_eq!(renamed.members, vec![owner.clone()]);

        // Conditional rollback with mismatched expected_current_name MUST be a no-op
        let no_op = group_upsert_guarded_with_opts(
            &conn,
            &Group {
                id: "grp_ren".into(),
                name: "OldName".into(),
                creator: owner.clone(),
                members: vec![owner.clone(), peer.clone()],
                membership_unverified: false,
                created_at: 1000,
            },
            Some("ep-ren-1"),
            true,
            Some("DifferentName"),
        )
        .unwrap();
        assert_eq!(no_op.name, "NewName");
        assert_eq!(no_op.members, vec![owner.clone()]);

        // Conditional rollback with matching expected_current_name restores name WITHOUT resurrecting kicked member!
        let rolled = group_upsert_guarded_with_opts(
            &conn,
            &Group {
                id: "grp_ren".into(),
                name: "OldName".into(),
                creator: owner.clone(),
                members: vec![owner.clone(), peer],
                membership_unverified: false,
                created_at: 1000,
            },
            Some("ep-ren-1"),
            true,
            Some("NewName"),
        )
        .unwrap();
        assert_eq!(rolled.name, "OldName");
        assert_eq!(rolled.members, vec![owner]);
    }

    #[test]
    fn attachment_info_returns_not_found_only_for_missing_and_errors_on_non_file_or_io_failure() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon_att_info_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(attachments_root(&dir)).unwrap();
        let fid_missing = "aa".repeat(16);
        let missing = attachment_info(&dir, &fid_missing).unwrap();
        assert!(!missing.exists);

        // Non-file (directory) at .bin MUST return Err, not exists=false!
        let fid_dir = "bb".repeat(16);
        std::fs::create_dir_all(attachments_root(&dir).join(format!("{fid_dir}.bin"))).unwrap();
        assert!(attachment_info(&dir, &fid_dir).is_err());

        // Non-file (directory) at .verified MUST return Err, not legacy=true!
        let fid_bad_ver = "cc".repeat(16);
        std::fs::write(attachments_root(&dir).join(format!("{fid_bad_ver}.bin")), b"abc").unwrap();
        std::fs::create_dir_all(attachments_root(&dir).join(format!("{fid_bad_ver}.verified"))).unwrap();
        assert!(attachment_info(&dir, &fid_bad_ver).is_err());

        // Non-file (directory) at .unverified MUST return Err, not legacy=true!
        let fid_bad_unv = "dd".repeat(16);
        std::fs::write(attachments_root(&dir).join(format!("{fid_bad_unv}.bin")), b"abc").unwrap();
        std::fs::create_dir_all(attachments_root(&dir).join(format!("{fid_bad_unv}.unverified"))).unwrap();
        assert!(attachment_info(&dir, &fid_bad_unv).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn message_pagination_uses_indexes_respects_watermark_epoch_and_legacy_schema() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon_msg_page_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("pigeon.db");
        let conn = open(&db_path).unwrap();
        settings_set(&conn, WORKSPACE_EPOCH_KEY, "ep-page-1").unwrap();

        let mk_msg = |contact_id: Option<i64>, group_id: Option<&str>, msg_id: &str, ts: i64| Message {
            id: 0,
            contact_id,
            group_id: group_id.map(|s| s.to_string()),
            direction: "in".into(),
            body: msg_id.into(),
            msg_id: msg_id.into(),
            blocks: vec![],
            signature_ok: true,
            status: "local".into(),
            sender_fpr: Some("aa".repeat(20)),
            channel: Some("relay".into()),
            endpoint_id: None,
            created_at: ts,
        };

        let c1 = contact_add(&conn, &Contact {
            id: 0,
            name: "C1".into(),
            public_key: Some("PK1".into()),
            fingerprint: Some("11".repeat(20)),
            verified: false,
            created_at: 1,
        }).unwrap();
        let c2 = contact_add(&conn, &Contact {
            id: 0,
            name: "C2".into(),
            public_key: Some("PK2".into()),
            fingerprint: Some("22".repeat(20)),
            verified: false,
            created_at: 2,
        }).unwrap();

        // 空库首页
        let empty = messages_list_page(&conn, Some(c1.id), None, None, Some(2), Some("ep-page-1")).unwrap();
        assert!(empty.items.is_empty());
        assert!(!empty.has_more);
        assert_eq!(empty.next_after_id, None);
        assert_eq!(empty.max_id, 0);
        assert_eq!(empty.workspace_epoch, "ep-page-1");

        // 写入交错消息（故意打乱 created_at，验证分页按 id 升序稳定游标）
        let d1 = message_add(&conn, &mk_msg(Some(c1.id), None, "D1", 500)).unwrap();
        let _other = message_add(&conn, &mk_msg(Some(c2.id), None, "O1", 10)).unwrap();
        let g1 = message_add(&conn, &mk_msg(None, Some("g1"), "G1", 300)).unwrap();
        let u1 = message_add(&conn, &mk_msg(None, None, "U1", 200)).unwrap();
        let d2 = message_add(&conn, &mk_msg(Some(c1.id), None, "D2", 100)).unwrap();
        let g2 = message_add(&conn, &mk_msg(None, Some("g1"), "G2", 150)).unwrap();
        let d3 = message_add(&conn, &mk_msg(Some(c1.id), None, "D3", 300)).unwrap();
        let u2 = message_add(&conn, &mk_msg(None, None, "U2", 50)).unwrap();
        let d4 = message_add(&conn, &mk_msg(Some(c1.id), None, "D4", 200)).unwrap();
        let g3 = message_add(&conn, &mk_msg(None, Some("g1"), "G3", 50)).unwrap();
        let u3 = message_add(&conn, &mk_msg(None, None, "U3", 400)).unwrap();
        let d5 = message_add(&conn, &mk_msg(Some(c1.id), None, "D5", 50)).unwrap();

        // EXPLAIN QUERY PLAN 验证三条分页查询均命中专属索引
        let plan_for = |sql: &str| -> String {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(3))
                .unwrap()
                .map(|r| r.unwrap())
                .collect::<Vec<_>>();
            rows.join(" | ")
        };
        let dm_plan = plan_for("SELECT id FROM messages WHERE contact_id = 1 AND id > 1 AND id <= 10 ORDER BY id ASC LIMIT 3");
        assert!(dm_plan.contains("idx_messages_contact_id"), "unexpected dm plan: {dm_plan}");
        let grp_plan = plan_for("SELECT id FROM messages WHERE group_id = 'g1' AND id > 1 AND id <= 10 ORDER BY id ASC LIMIT 3");
        assert!(grp_plan.contains("idx_messages_group_id"), "unexpected grp plan: {grp_plan}");
        let un_plan = plan_for("SELECT id FROM messages WHERE contact_id IS NULL AND group_id IS NULL AND id > 1 AND id <= 10 ORDER BY id ASC LIMIT 3");
        assert!(
            un_plan.contains("idx_messages_unassigned_id"),
            "unexpected unassigned plan: {un_plan}"
        );

        // DM 分页 + 高水位快照隔离新写入 + 页间删除不跳不重
        let p1 = messages_list_page(&conn, Some(c1.id), None, None, Some(2), Some("ep-page-1")).unwrap();
        assert_eq!(p1.items.iter().map(|m| m.id).collect::<Vec<_>>(), vec![d1.id, d2.id]);
        assert!(p1.has_more);
        assert_eq!(p1.next_after_id, Some(d2.id));
        assert_eq!(p1.max_id, d5.id);

        // 并发新写入 + 删除 d3（<= max_id）
        let _d_late = message_add(&conn, &mk_msg(Some(c1.id), None, "D_LATE", 999)).unwrap();
        message_delete_guarded(&conn, d3.id, None).unwrap();

        let p2 = messages_list_page(&conn, Some(c1.id), p1.next_after_id, Some(p1.max_id), Some(2), Some(&p1.workspace_epoch)).unwrap();
        assert_eq!(p2.items.iter().map(|m| m.id).collect::<Vec<_>>(), vec![d4.id, d5.id]);
        assert!(!p2.has_more);
        assert_eq!(p2.next_after_id, None);
        assert_eq!(p2.max_id, p1.max_id);

        // limit=0 钳制为 1；after_id >= max_id 返回空页；epoch 不一致拒读
        let p_clamp = messages_list_page(&conn, Some(c1.id), None, Some(p1.max_id), Some(0), Some("ep-page-1")).unwrap();
        assert_eq!(p_clamp.items.len(), 1);
        assert!(p_clamp.has_more);
        let p_past = messages_list_page(&conn, Some(c1.id), Some(p1.max_id), Some(p1.max_id), Some(10), Some("ep-page-1")).unwrap();
        assert!(p_past.items.is_empty());
        assert!(!p_past.has_more);
        assert!(messages_list_page(&conn, Some(c1.id), None, None, Some(2), Some("wrong-ep"))
            .unwrap_err()
            .contains("WORKSPACE_EPOCH_MISMATCH"));

        // 群聊分页（锁定旧高水位）
        let gp1 = messages_list_by_group_page(&conn, "g1", None, Some(p1.max_id), Some(2), Some("ep-page-1")).unwrap();
        assert_eq!(gp1.items.iter().map(|m| m.id).collect::<Vec<_>>(), vec![g1.id, g2.id]);
        assert!(gp1.has_more);
        let gp2 = messages_list_by_group_page(&conn, "g1", gp1.next_after_id, Some(gp1.max_id), Some(2), Some("ep-page-1")).unwrap();
        assert_eq!(gp2.items.iter().map(|m| m.id).collect::<Vec<_>>(), vec![g3.id]);
        assert!(!gp2.has_more);

        // 未归属分页
        let up1 = messages_list_page(&conn, None, None, Some(p1.max_id), Some(2), Some("ep-page-1")).unwrap();
        assert_eq!(up1.items.iter().map(|m| m.id).collect::<Vec<_>>(), vec![u1.id, u2.id]);
        assert!(up1.has_more);
        let up2 = messages_list_page(&conn, None, up1.next_after_id, Some(up1.max_id), Some(2), Some("ep-page-1")).unwrap();
        assert_eq!(up2.items.iter().map(|m| m.id).collect::<Vec<_>>(), vec![u3.id]);
        assert!(!up2.has_more);

        // 无新增分页索引的旧库 schema 仍可正常分页
        let legacy = Connection::open_in_memory().unwrap();
        legacy
            .execute_batch(
                r#"
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    contact_id INTEGER,
                    group_id TEXT,
                    direction TEXT NOT NULL,
                    body TEXT NOT NULL,
                    msg_id TEXT NOT NULL DEFAULT '',
                    blocks TEXT NOT NULL DEFAULT '[]',
                    signature_ok INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'local',
                    sender_fpr TEXT,
                    channel TEXT,
                    endpoint_id TEXT,
                    created_at INTEGER NOT NULL
                );
                INSERT INTO settings (key, value) VALUES ('workspace_epoch_v1', 'ep-legacy');
                INSERT INTO messages (contact_id, group_id, direction, body, msg_id, created_at)
                VALUES (7, NULL, 'in', 'a', 'M1', 20), (NULL, 'lg', 'in', 'b', 'M2', 10), (NULL, NULL, 'in', 'c', 'M3', 5), (7, NULL, 'in', 'd', 'M4', 1);
                "#,
            )
            .unwrap();
        let l1 = messages_list_page(&legacy, Some(7), None, None, Some(1), Some("ep-legacy")).unwrap();
        assert_eq!(l1.items.iter().map(|m| m.id).collect::<Vec<_>>(), vec![1]);
        assert!(l1.has_more);
        let l2 = messages_list_page(&legacy, Some(7), l1.next_after_id, Some(l1.max_id), Some(1), Some("ep-legacy")).unwrap();
        assert_eq!(l2.items.iter().map(|m| m.id).collect::<Vec<_>>(), vec![4]);
        assert!(!l2.has_more);
        assert_eq!(messages_list_by_group_page(&legacy, "lg", None, None, Some(5), Some("ep-legacy")).unwrap().items.len(), 1);
        assert_eq!(messages_list_page(&legacy, None, None, None, Some(5), Some("ep-legacy")).unwrap().items.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn message_replace_atomic_and_endpoint_id_persistence() {
        let dir = std::env::temp_dir().join(format!("pigeon_replace_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.db");

        // 模拟不含 endpoint_id 列的旧库，open() 必须增量迁移出 endpoint_id
        {
            let raw = Connection::open(&path).unwrap();
            raw.execute_batch(
                r#"
                CREATE TABLE identity (id INTEGER PRIMARY KEY CHECK (id = 1), name TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', public_key TEXT NOT NULL, private_key TEXT NOT NULL, fingerprint TEXT NOT NULL, curve TEXT NOT NULL DEFAULT 'curve25519', has_passphrase INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
                CREATE TABLE contacts (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, public_key TEXT, fingerprint TEXT, verified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
                CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, contact_id INTEGER, group_id TEXT, direction TEXT NOT NULL, body TEXT NOT NULL, msg_id TEXT NOT NULL DEFAULT '', blocks TEXT NOT NULL DEFAULT '[]', signature_ok INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'local', sender_fpr TEXT, channel TEXT, created_at INTEGER NOT NULL);
                CREATE TABLE partial_messages (msg_id TEXT PRIMARY KEY, total INTEGER NOT NULL, received TEXT NOT NULL, context_contact_id INTEGER, created_at INTEGER NOT NULL);
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                "#,
            )
            .unwrap();
        }

        let conn = open(&path).unwrap();
        settings_set(&conn, "workspace_epoch_v1", "ep-rep-1").unwrap();
        let contact = contact_add(
            &conn,
            &Contact {
                id: 0,
                name: "Bob".into(),
                public_key: Some("pk".into()),
                fingerprint: Some("bb".repeat(20)),
                verified: true,
                created_at: 100,
            },
        )
        .unwrap();
        let my_fpr = "aa".repeat(20);
        let old = message_add_guarded(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(contact.id),
                group_id: None,
                direction: "out".into(),
                body: "draft-A".into(),
                msg_id: "MSG_A".into(),
                blocks: vec!["BLK_A".into()],
                signature_ok: true,
                status: "failed".into(),
                sender_fpr: Some(my_fpr.clone()),
                channel: Some("room".into()),
                endpoint_id: Some("ep-room-1".into()),
                created_at: 1000,
            },
            Some("ep-rep-1"),
        )
        .unwrap();
        assert_eq!(old.endpoint_id.as_deref(), Some("ep-room-1"));

        let new_msg = Message {
            id: 0,
            contact_id: Some(contact.id),
            group_id: None,
            direction: "out".into(),
            body: "draft-B".into(),
            msg_id: "MSG_B".into(),
            blocks: vec!["BLK_B".into()],
            signature_ok: true,
            status: "sending".into(),
            sender_fpr: Some(my_fpr.clone()),
            channel: Some("room".into()),
            endpoint_id: Some("ep-room-1".into()),
            created_at: 1001,
        };

        // 错误 epoch 必须拒绝且保留原行
        assert!(message_replace_guarded(
            &conn,
            old.id,
            "MSG_A",
            Some(&my_fpr),
            &["failed".into(), "local".into()],
            &new_msg,
            Some("wrong-epoch"),
            true,
        )
        .unwrap_err()
        .contains("WORKSPACE_EPOCH_MISMATCH"));
        assert_eq!(messages_list(&conn, Some(contact.id)).unwrap().len(), 1);

        // msgId / sender / status 不匹配均原子中止且不写新行也不删旧行
        let bad_msg_id = message_replace_guarded(
            &conn,
            old.id,
            "OTHER_MSG",
            Some(&my_fpr),
            &["failed".into(), "local".into()],
            &new_msg,
            Some("ep-rep-1"),
            true,
        )
        .unwrap();
        assert!(!bad_msg_id.replaced);
        assert_eq!(bad_msg_id.reason.as_deref(), Some("msg_id_mismatch"));

        let bad_sender = message_replace_guarded(
            &conn,
            old.id,
            "MSG_A",
            Some(&"cc".repeat(20)),
            &["failed".into(), "local".into()],
            &new_msg,
            Some("ep-rep-1"),
            true,
        )
        .unwrap();
        assert!(!bad_sender.replaced);
        assert_eq!(bad_sender.reason.as_deref(), Some("sender_mismatch"));

        // 仅允许 failed/local/partial，禁止将 sent 放进 allowed_statuses
        assert!(message_replace_guarded(
            &conn,
            old.id,
            "MSG_A",
            Some(&my_fpr),
            &["sent".into()],
            &new_msg,
            Some("ep-rep-1"),
            true,
        )
        .is_err());

        // 正常原子替换：旧行消失，仅保留带 endpoint_id 的新行 B
        let ok = message_replace_guarded(
            &conn,
            old.id,
            "MSG_A",
            Some(&my_fpr.to_uppercase()),
            &["failed".into(), "local".into()],
            &new_msg,
            Some("ep-rep-1"),
            true,
        )
        .unwrap();
        assert!(ok.replaced);
        let saved = ok.message.unwrap();
        assert_ne!(saved.id, old.id);
        assert_eq!(saved.msg_id, "MSG_B");
        assert_eq!(saved.endpoint_id.as_deref(), Some("ep-room-1"));

        let rows = messages_list(&conn, Some(contact.id)).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].msg_id, "MSG_B");
        assert_eq!(rows[0].endpoint_id.as_deref(), Some("ep-room-1"));

        // 已被替换的旧 id 再次替换返回 not_found；sending 状态行拒绝替换
        let stale = message_replace_guarded(
            &conn,
            old.id,
            "MSG_A",
            Some(&my_fpr),
            &["failed".into(), "local".into()],
            &new_msg,
            Some("ep-rep-1"),
            true,
        )
        .unwrap();
        assert!(!stale.replaced);
        assert_eq!(stale.reason.as_deref(), Some("not_found"));

        let sending_reject = message_replace_guarded(
            &conn,
            saved.id,
            "MSG_B",
            Some(&my_fpr),
            &["failed".into(), "local".into()],
            &Message {
                msg_id: "MSG_C".into(),
                ..new_msg
            },
            Some("ep-rep-1"),
            true,
        )
        .unwrap();
        assert!(!sending_reject.replaced);
        assert_eq!(sending_reject.reason.as_deref(), Some("status_mismatch"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn message_replace_r4_5_migration_b_contract_and_tx_rollback_recovery() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-msg-replace-r4-5-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("legacy.db");

        // 1. 构造升级前旧库（messages 表不含 endpoint_id 列）并写入真实旧行（含合法行与 NULL sender_fpr 行）
        {
            let raw_conn = Connection::open(&db_path).unwrap();
            raw_conn
                .execute_batch(
                    "CREATE TABLE contacts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT NOT NULL,
                        public_key TEXT,
                        fingerprint TEXT,
                        verified INTEGER NOT NULL DEFAULT 0,
                        created_at INTEGER NOT NULL
                    );
                    CREATE TABLE messages (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        contact_id INTEGER,
                        group_id TEXT,
                        direction TEXT NOT NULL,
                        body TEXT NOT NULL,
                        msg_id TEXT NOT NULL DEFAULT '',
                        blocks TEXT NOT NULL DEFAULT '[]',
                        signature_ok INTEGER NOT NULL DEFAULT 0,
                        status TEXT NOT NULL DEFAULT 'local',
                        sender_fpr TEXT,
                        channel TEXT,
                        created_at INTEGER NOT NULL
                    );
                    CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
                )
                .unwrap();
            let my_fpr = "aa".repeat(20);
            raw_conn
                .execute(
                    "INSERT INTO contacts (id, name, public_key, fingerprint, verified, created_at)
                     VALUES (1, 'Bob', 'pk', ?1, 1, 100)",
                    params!["bb".repeat(20)],
                )
                .unwrap();
            raw_conn
                .execute(
                    "INSERT INTO messages (contact_id, group_id, direction, body, msg_id, blocks, signature_ok, status, sender_fpr, channel, created_at)
                     VALUES (1, NULL, 'out', 'legacy-ok', 'LEG_OK', '[\"B1\"]', 1, 'failed', ?1, 'room', 1000)",
                    params![my_fpr],
                )
                .unwrap();
            raw_conn
                .execute(
                    "INSERT INTO messages (contact_id, group_id, direction, body, msg_id, blocks, signature_ok, status, sender_fpr, channel, created_at)
                     VALUES (1, NULL, 'out', 'legacy-null-sender', 'LEG_NULL_S', '[\"B2\"]', 1, 'failed', NULL, 'room', 1001)",
                    [],
                )
                .unwrap();
        }

        // 2. 使用 open() 迁移旧库并读回验证 endpoint_id 列及历史行完整性
        let conn = open(&db_path).unwrap();
        settings_set(&conn, WORKSPACE_EPOCH_KEY, "ep-r4-5").unwrap();
        let my_fpr = "aa".repeat(20);
        let migrated_rows = messages_list(&conn, Some(1)).unwrap();
        assert_eq!(migrated_rows.len(), 2);
        assert_eq!(migrated_rows[0].msg_id, "LEG_OK");
        assert_eq!(migrated_rows[0].endpoint_id, None);
        assert_eq!(migrated_rows[1].msg_id, "LEG_NULL_S");
        assert_eq!(migrated_rows[1].sender_fpr, None);

        let base_replacement = Message {
            id: 0,
            contact_id: Some(1),
            group_id: None,
            direction: "out".into(),
            body: "replacement-B".into(),
            msg_id: "NEW_B".into(),
            blocks: vec!["BLK_B".into()],
            signature_ok: true,
            status: "sending".into(),
            sender_fpr: Some(my_fpr.clone()),
            channel: Some("room".into()),
            endpoint_id: Some("ep-room-1".into()),
            created_at: 2000,
        };

        // 3. 旧行 sender_fpr 为 NULL 时 fail-closed 拒绝（old_sender_missing）
        let null_old_sender = message_replace_guarded(
            &conn,
            migrated_rows[1].id,
            "LEG_NULL_S",
            Some(&my_fpr),
            &["failed".into()],
            &base_replacement,
            Some("ep-r4-5"),
            false,
        )
        .unwrap();
        assert!(!null_old_sender.replaced);
        assert_eq!(null_old_sender.reason.as_deref(), Some("old_sender_missing"));

        // 4. 新行 B 完整契约校验：异身份、非法状态 sent、空 msg_id、复用 old.msg_id、非 room 带 endpoint_id
        let bad_b_sender = message_replace_guarded(
            &conn,
            migrated_rows[0].id,
            "LEG_OK",
            Some(&my_fpr),
            &["failed".into()],
            &Message {
                sender_fpr: Some("cc".repeat(20)),
                ..base_replacement.clone()
            },
            Some("ep-r4-5"),
            false,
        )
        .unwrap();
        assert!(!bad_b_sender.replaced);
        assert_eq!(
            bad_b_sender.reason.as_deref(),
            Some("replacement_sender_mismatch")
        );

        assert!(message_replace_guarded(
            &conn,
            migrated_rows[0].id,
            "LEG_OK",
            Some(&my_fpr),
            &["failed".into()],
            &Message {
                status: "sent".into(),
                ..base_replacement.clone()
            },
            Some("ep-r4-5"),
            false,
        )
        .is_err());

        assert!(message_replace_guarded(
            &conn,
            migrated_rows[0].id,
            "LEG_OK",
            Some(&my_fpr),
            &["failed".into()],
            &Message {
                msg_id: "   ".into(),
                ..base_replacement.clone()
            },
            Some("ep-r4-5"),
            false,
        )
        .is_err());

        assert!(message_replace_guarded(
            &conn,
            migrated_rows[0].id,
            "LEG_OK",
            Some(&my_fpr),
            &["failed".into()],
            &Message {
                msg_id: "LEG_OK".into(),
                ..base_replacement.clone()
            },
            Some("ep-r4-5"),
            false,
        )
        .is_err());

        assert!(message_replace_guarded(
            &conn,
            migrated_rows[0].id,
            "LEG_OK",
            Some(&my_fpr),
            &["failed".into()],
            &Message {
                channel: Some("relay".into()),
                endpoint_id: Some("ep-room-1".into()),
                ..base_replacement.clone()
            },
            Some("ep-r4-5"),
            false,
        )
        .is_err());

        // 改动已知通道 / 已知 endpoint_id 均被拒
        let bad_ch = message_replace_guarded(
            &conn,
            migrated_rows[0].id,
            "LEG_OK",
            Some(&my_fpr),
            &["failed".into()],
            &Message {
                channel: Some("relay".into()),
                endpoint_id: None,
                ..base_replacement.clone()
            },
            Some("ep-r4-5"),
            false,
        )
        .unwrap();
        assert!(!bad_ch.replaced);
        assert_eq!(bad_ch.reason.as_deref(), Some("channel_mismatch"));

        // 写入一条带已知 endpoint_id 的失败消息，验证改动 endpoint_id 被拒
        let pinned_ep_row = message_add_guarded(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(1),
                group_id: None,
                direction: "out".into(),
                body: "pinned-ep".into(),
                msg_id: "PIN_EP".into(),
                blocks: vec!["BP".into()],
                signature_ok: true,
                status: "failed".into(),
                sender_fpr: Some(my_fpr.clone()),
                channel: Some("room".into()),
                endpoint_id: Some("ep-room-1".into()),
                created_at: 1500,
            },
            Some("ep-r4-5"),
        )
        .unwrap();
        let bad_ep = message_replace_guarded(
            &conn,
            pinned_ep_row.id,
            "PIN_EP",
            Some(&my_fpr),
            &["failed".into()],
            &Message {
                msg_id: "PIN_EP_B".into(),
                endpoint_id: Some("ep-room-2".into()),
                ..base_replacement.clone()
            },
            Some("ep-r4-5"),
            false,
        )
        .unwrap();
        assert!(!bad_ep.replaced);
        assert_eq!(bad_ep.reason.as_deref(), Some("endpoint_mismatch"));

        // 即使调用方传 require_owner_exists=false，删除联系人后仍强制 owner_missing
        let orphan_msg = message_add_guarded(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(999),
                group_id: None,
                direction: "out".into(),
                body: "orphan".into(),
                msg_id: "ORPHAN_1".into(),
                blocks: vec!["BO".into()],
                signature_ok: true,
                status: "failed".into(),
                sender_fpr: Some(my_fpr.clone()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 1600,
            },
            Some("ep-r4-5"),
        )
        .unwrap();
        let no_owner = message_replace_guarded(
            &conn,
            orphan_msg.id,
            "ORPHAN_1",
            Some(&my_fpr),
            &["failed".into()],
            &Message {
                contact_id: Some(999),
                msg_id: "ORPHAN_2".into(),
                channel: Some("relay".into()),
                endpoint_id: None,
                ..base_replacement.clone()
            },
            Some("ep-r4-5"),
            false,
        )
        .unwrap();
        assert!(!no_owner.replaced);
        assert_eq!(no_owner.reason.as_deref(), Some("owner_missing"));

        // 5. 模拟 DELETE 之后 INSERT 失败（触发器 ABORT）：必须整体回滚，旧行完好，且同连接恢复 autocommit 可继续读写
        conn.execute_batch(
            "CREATE TRIGGER fail_insert_b BEFORE INSERT ON messages
             WHEN NEW.msg_id = 'TRIGGER_FAIL_B'
             BEGIN
               SELECT RAISE(ABORT, 'simulated insert failure');
             END;",
        )
        .unwrap();
        let ins_err = message_replace_guarded(
            &conn,
            pinned_ep_row.id,
            "PIN_EP",
            Some(&my_fpr),
            &["failed".into()],
            &Message {
                msg_id: "TRIGGER_FAIL_B".into(),
                ..base_replacement.clone()
            },
            Some("ep-r4-5"),
            true,
        );
        assert!(ins_err.is_err());
        assert!(conn.is_autocommit(), "INSERT 失败后连接必须自动回到 autocommit");
        let after_ins_fail = messages_list(&conn, Some(1)).unwrap();
        assert!(after_ins_fail.iter().any(|m| m.id == pinned_ep_row.id && m.msg_id == "PIN_EP"));
        assert!(!after_ins_fail.iter().any(|m| m.msg_id == "TRIGGER_FAIL_B"));
        conn.execute_batch("DROP TRIGGER fail_insert_b;").unwrap();

        // 6. 端到端通过真实 message_replace_guarded 触发延迟外键 COMMIT 异常：
        //    DELETE + INSERT 均成功，AFTER INSERT 触发器写入违例 deferred_child，COMMIT 时失败 ->
        //    返回 [REPLACE_ROLLED_BACK]，连接自动恢复 autocommit，原行完好留存、新行回滚，且同连接后续替换正常！
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE deferred_parent (id INTEGER PRIMARY KEY);
             CREATE TABLE deferred_child (
               pid INTEGER REFERENCES deferred_parent(id) DEFERRABLE INITIALLY DEFERRED
             );
             CREATE TRIGGER deferred_fk_on_commit AFTER INSERT ON messages
             WHEN NEW.msg_id = 'DEFERRED_COMMIT_B'
             BEGIN
               INSERT INTO deferred_child (pid) VALUES (404);
             END;",
        )
        .unwrap();
        let e2e_commit_err = message_replace_guarded(
            &conn,
            pinned_ep_row.id,
            "PIN_EP",
            Some(&my_fpr),
            &["failed".into()],
            &Message {
                msg_id: "DEFERRED_COMMIT_B".into(),
                ..base_replacement.clone()
            },
            Some("ep-r4-5"),
            true,
        )
        .unwrap_err();
        assert!(
            e2e_commit_err.starts_with("[REPLACE_ROLLED_BACK]"),
            "COMMIT 回滚必须带确定性 [REPLACE_ROLLED_BACK] 前缀，实际为: {e2e_commit_err}"
        );
        assert!(conn.is_autocommit(), "COMMIT 报错后 SqliteTxGuard 必须自动回滚连接至 autocommit");
        let after_commit_fail = messages_list(&conn, Some(1)).unwrap();
        assert!(after_commit_fail.iter().any(|m| m.id == pinned_ep_row.id && m.msg_id == "PIN_EP"));
        assert!(!after_commit_fail.iter().any(|m| m.msg_id == "DEFERRED_COMMIT_B"));
        conn.execute_batch("DROP TRIGGER deferred_fk_on_commit;").unwrap();

        // 7. Section 3 & R5-2 & R5-5: 非法 channel/(channel,status) 配对、第三行重号、单调状态返回与条件删旧
        let bad_ch = message_replace_guarded(
            &conn,
            pinned_ep_row.id,
            "PIN_EP",
            Some(&my_fpr),
            &["failed".into()],
            &Message {
                msg_id: "BAD_CH_B".into(),
                channel: Some("bogus".into()),
                endpoint_id: None,
                ..base_replacement.clone()
            },
            Some("ep-r4-5"),
            true,
        )
        .unwrap();
        assert!(!bad_ch.replaced);
        assert_eq!(bad_ch.reason.as_deref(), Some("invalid_channel"));

        let bad_pair = message_replace_guarded(
            &conn,
            pinned_ep_row.id,
            "PIN_EP",
            Some(&my_fpr),
            &["failed".into()],
            &Message {
                msg_id: "BAD_PAIR_B".into(),
                channel: Some("offline".into()),
                endpoint_id: None,
                status: "sending".into(),
                ..base_replacement.clone()
            },
            Some("ep-r4-5"),
            true,
        )
        .unwrap();
        assert!(!bad_pair.replaced);
        assert_eq!(bad_pair.reason.as_deref(), Some("invalid_channel_status_pair"));

        let third_row = message_add(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(1),
                group_id: None,
                direction: "out".into(),
                body: "third".into(),
                msg_id: "THIRD_OCCUPIED".into(),
                blocks: vec![],
                signature_ok: true,
                status: "sent".into(),
                sender_fpr: Some(my_fpr.clone()),
                channel: Some("room".into()),
                endpoint_id: Some("ep-room-1".into()),
                created_at: 3000,
            },
        )
        .unwrap();
        let dup_third = message_replace_guarded(
            &conn,
            pinned_ep_row.id,
            "PIN_EP",
            Some(&my_fpr),
            &["failed".into()],
            &Message {
                msg_id: "THIRD_OCCUPIED".into(),
                ..base_replacement.clone()
            },
            Some("ep-r4-5"),
            true,
        )
        .unwrap();
        assert!(!dup_third.replaced);
        assert_eq!(dup_third.reason.as_deref(), Some("duplicate_msg_id"));

        // R5-5 & R6-10: message_set_status_guarded 覆盖完整非法状态/全单调倒退拒绝/合法前向推进与 not_found
        let st_invalid_err = message_set_status_guarded(&conn, third_row.id, "bogus_status", Some("ep-r4-5")).unwrap_err();
        assert!(st_invalid_err.contains("无效的消息状态"));

        for bad_target in ["failed", "sending", "queued"] {
            let st_down = message_set_status_guarded(&conn, third_row.id, bad_target, Some("ep-r4-5")).unwrap();
            assert!(!st_down.updated, "sent -> {bad_target} 必须被单调拒绝");
            assert_eq!(st_down.current_status.as_deref(), Some("sent"));
            assert_eq!(st_down.reason.as_deref(), Some("monotonic_rejected"));
        }
        // 合法推进 sent -> read，再验证 read -> sent/queued/sending/failed 全部拒绝
        let st_read = message_set_status_guarded(&conn, third_row.id, "read", Some("ep-r4-5")).unwrap();
        assert!(st_read.updated);
        assert_eq!(st_read.current_status.as_deref(), Some("read"));
        for bad_after_read in ["sent", "queued", "sending", "failed"] {
            let st_rdown = message_set_status_guarded(&conn, third_row.id, bad_after_read, Some("ep-r4-5")).unwrap();
            assert!(!st_rdown.updated, "read -> {bad_after_read} 必须被单调拒绝");
            assert_eq!(st_rdown.current_status.as_deref(), Some("read"));
            assert_eq!(st_rdown.reason.as_deref(), Some("monotonic_rejected"));
        }
        // 验证 failed -> sending -> queued 合法推进与 queued -> sending 倒退拒绝
        let progression_row = message_add(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(1),
                group_id: None,
                direction: "out".into(),
                body: "progress".into(),
                msg_id: "PROG_ROW_1".into(),
                blocks: vec![],
                signature_ok: true,
                status: "failed".into(),
                sender_fpr: Some(my_fpr.clone()),
                channel: Some("relay".into()),
                endpoint_id: None,
                created_at: 3050,
            },
        )
        .unwrap();
        assert!(message_set_status_guarded(&conn, progression_row.id, "sending", Some("ep-r4-5")).unwrap().updated);
        assert!(message_set_status_guarded(&conn, progression_row.id, "queued", Some("ep-r4-5")).unwrap().updated);
        let q_down = message_set_status_guarded(&conn, progression_row.id, "sending", Some("ep-r4-5")).unwrap();
        assert!(!q_down.updated);
        assert_eq!(q_down.current_status.as_deref(), Some("queued"));
        assert_eq!(q_down.reason.as_deref(), Some("monotonic_rejected"));
        assert!(message_set_status_guarded(&conn, progression_row.id, "sent", Some("ep-r4-5")).unwrap().updated);

        let st_miss = message_set_status_guarded(&conn, 999_999, "failed", Some("ep-r4-5")).unwrap();
        assert!(!st_miss.updated);
        assert_eq!(st_miss.reason.as_deref(), Some("not_found"));

        // R5-2 & R6-10: message_delete_conditional_guarded 覆盖非法状态/非法通道/端点不匹配/全匹配删除
        let cond_bad_st_err = message_delete_conditional_guarded(
            &conn,
            pinned_ep_row.id,
            "PIN_EP",
            &my_fpr,
            &["bogus".into()],
            Some(1),
            None,
            Some("room"),
            Some("ep-room-1"),
            Some("ep-r4-5"),
        )
        .unwrap_err();
        assert!(cond_bad_st_err.contains("无效的条件删除允许状态"));

        let cond_bad_ch = message_delete_conditional_guarded(
            &conn,
            pinned_ep_row.id,
            "PIN_EP",
            &my_fpr,
            &["failed".into()],
            Some(1),
            None,
            Some("bogus_ch"),
            None,
            Some("ep-r4-5"),
        )
        .unwrap();
        assert!(!cond_bad_ch.deleted);
        assert_eq!(cond_bad_ch.reason.as_deref(), Some("invalid_channel"));

        let cond_bad = message_delete_conditional_guarded(
            &conn,
            pinned_ep_row.id,
            "PIN_EP",
            &my_fpr,
            &["failed".into()],
            Some(1),
            None,
            Some("room"),
            Some("ep-other"),
            Some("ep-r4-5"),
        )
        .unwrap();
        assert!(!cond_bad.deleted);
        assert_eq!(cond_bad.reason.as_deref(), Some("endpoint_mismatch"));

        // 同连接继续执行正常替换，且连续第二次替换同一旧 id 必返 not_found
        let ok1 = message_replace_guarded(
            &conn,
            pinned_ep_row.id,
            "PIN_EP",
            Some(&my_fpr),
            &["failed".into()],
            &Message {
                msg_id: "PIN_EP_FINAL".into(),
                ..base_replacement.clone()
            },
            Some("ep-r4-5"),
            true,
        )
        .unwrap();
        assert!(ok1.replaced);
        let ok2 = message_replace_guarded(
            &conn,
            pinned_ep_row.id,
            "PIN_EP",
            Some(&my_fpr),
            &["failed".into()],
            &Message {
                msg_id: "PIN_EP_SECOND".into(),
                ..base_replacement
            },
            Some("ep-r4-5"),
            true,
        )
        .unwrap();
        assert!(!ok2.replaced);
        assert_eq!(ok2.reason.as_deref(), Some("not_found"));

        // 条件删除可安全删除符合条件的失败行
        let cond_target = message_add(
            &conn,
            &Message {
                id: 0,
                contact_id: Some(1),
                group_id: None,
                direction: "out".into(),
                body: "del-me".into(),
                msg_id: "DEL_COND_1".into(),
                blocks: vec![],
                signature_ok: true,
                status: "partial".into(),
                sender_fpr: Some(my_fpr.clone()),
                channel: Some("room".into()),
                endpoint_id: Some("ep-room-1".into()),
                created_at: 3500,
            },
        )
        .unwrap();
        let cond_ok = message_delete_conditional_guarded(
            &conn,
            cond_target.id,
            "DEL_COND_1",
            &my_fpr,
            &["failed".into(), "partial".into()],
            Some(1),
            None,
            Some("room"),
            Some("ep-room-1"),
            Some("ep-r4-5"),
        )
        .unwrap();
        assert!(cond_ok.deleted);
        assert!(messages_list(&conn, Some(1))
            .unwrap()
            .iter()
            .all(|m| m.id != cond_target.id));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn message_add_explicit_contract_rejects_invalid_and_preserves_inbound_local() {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-msg-add-contract-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let conn = open(&dir).unwrap();
        let bob = contact_add(
            &conn,
            &Contact {
                id: 0,
                name: "Bob".into(),
                public_key: Some("PK".into()),
                fingerprint: Some("b".repeat(40)),
                verified: false,
                created_at: 1000,
            },
        )
        .unwrap();
        let base_msg = Message {
            id: 0,
            contact_id: Some(bob.id),
            group_id: None,
            direction: "out".into(),
            body: "hello".into(),
            msg_id: "CONTRACT_1".into(),
            blocks: vec![],
            signature_ok: true,
            status: "sent".into(),
            sender_fpr: Some("a".repeat(40)),
            channel: Some("relay".into()),
            endpoint_id: None,
            created_at: 2000,
        };

        // Negative cases: invalid direction, invalid channel, invalid status, non-room with endpoint_id,
        // outbound offline/null + sending/queued, inbound sending/failed
        assert!(message_add(
            &conn,
            &Message {
                direction: "sideways".into(),
                ..base_msg.clone()
            }
        )
        .unwrap_err()
        .contains("无效的消息方向"));

        assert!(message_add(
            &conn,
            &Message {
                channel: Some("bogus".into()),
                ..base_msg.clone()
            }
        )
        .unwrap_err()
        .contains("无效的消息通道"));

        assert!(message_add(
            &conn,
            &Message {
                status: "bogus".into(),
                ..base_msg.clone()
            }
        )
        .unwrap_err()
        .contains("无效的消息状态"));

        for bad_ch in [Some("relay".into()), Some("offline".into()), None] {
            assert!(
                message_add(
                    &conn,
                    &Message {
                        channel: bad_ch,
                        endpoint_id: Some("ep-forbidden".into()),
                        ..base_msg.clone()
                    }
                )
                .unwrap_err()
                .contains("非 room 通道禁止写入非空 endpointId")
            );
        }

        for (bad_ch, bad_st) in [
            (Some("offline".into()), "sending"),
            (Some("offline".into()), "queued"),
            (None, "sending"),
            (None, "queued"),
        ] {
            assert!(
                message_add(
                    &conn,
                    &Message {
                        direction: "out".into(),
                        channel: bad_ch,
                        status: bad_st.into(),
                        ..base_msg.clone()
                    }
                )
                .unwrap_err()
                .contains("非法的出站通道与状态配对")
            );
        }

        for bad_in_st in ["sending", "queued", "failed", "partial"] {
            assert!(
                message_add(
                    &conn,
                    &Message {
                        direction: "in".into(),
                        channel: Some("relay".into()),
                        status: bad_in_st.into(),
                        ..base_msg.clone()
                    }
                )
                .unwrap_err()
                .contains("入站消息不允许状态")
            );
        }

        // Positive cases: legitimate inbound local+relay, local+room+ep, local+offline, local+null
        for (idx, (ch, ep)) in [
            (Some("relay".into()), None),
            (Some("room".into()), Some("ep-room-ok".into())),
            (Some("offline".into()), None),
            (None, None),
        ]
        .into_iter()
        .enumerate()
        {
            let inserted = message_add(
                &conn,
                &Message {
                    direction: "in".into(),
                    channel: ch.clone(),
                    endpoint_id: ep.clone(),
                    status: "local".into(),
                    msg_id: format!("IN_LOCAL_OK_{idx}"),
                    ..base_msg.clone()
                },
            )
            .unwrap();
            assert_eq!(inserted.channel, ch);
            assert_eq!(inserted.endpoint_id, ep);
            assert_eq!(inserted.status, "local");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
