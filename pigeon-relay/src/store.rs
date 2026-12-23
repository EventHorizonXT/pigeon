// SQLite 存储层：账号、群组、离线队列、会话令牌
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

pub struct Store(pub Connection);

pub type QueuedDeliveryRow = (i64, String, String, Option<String>, String, String, String);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRow {
    pub fingerprint: String,
    pub device_id: String,
    pub device_name: String,
    pub created_at: i64,
    pub last_seen_at: i64,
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
    let has_discoverable: bool = {
        let mut stmt = conn
            .prepare("PRAGMA table_info(accounts)")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let mut found = false;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let col_name: String = row.get(1).map_err(|e| e.to_string())?;
            if col_name == "discoverable" {
                found = true;
                break;
            }
        }
        found
    };
    if !has_discoverable {
        conn.execute(
            "ALTER TABLE accounts ADD COLUMN discoverable INTEGER NOT NULL DEFAULT 1",
            [],
        )
        .map_err(|e| e.to_string())?;
    }
    // 幂等补齐旧版 queue 表的 notify_sender 列（默认 0，仅离线排队消息置 1）
    {
        let mut has_notify_sender = false;
        let mut stmt = conn
            .prepare("PRAGMA table_info(queue)")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let name: String = row.get(1).map_err(|e| e.to_string())?;
            if name == "notify_sender" {
                has_notify_sender = true;
                break;
            }
        }
        drop(rows);
        drop(stmt);
        if !has_notify_sender {
            conn.execute(
                "ALTER TABLE queue ADD COLUMN notify_sender INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .map_err(|e| e.to_string())?;
        }
    }

    // 幂等迁移 v4：devices 表、sessions.device_id、queue 多设备列与索引
    conn.execute_batch(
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
        "#,
    )
    .map_err(|e| e.to_string())?;

    let ensure_column = |table: &str, col: &str, ddl: &str| -> Result<(), String> {
        let mut found = false;
        let pragma = format!("PRAGMA table_info({table})");
        let mut stmt = conn.prepare(&pragma).map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let name: String = row.get(1).map_err(|e| e.to_string())?;
            if name == col {
                found = true;
                break;
            }
        }
        drop(rows);
        drop(stmt);
        if !found {
            conn.execute(ddl, []).map_err(|e| e.to_string())?;
        }
        Ok(())
    };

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

    conn.execute_batch(
        r#"
        DROP INDEX IF EXISTS idx_queue_dedup;
        DROP INDEX IF EXISTS idx_queue_dedup_v4;
        CREATE UNIQUE INDEX IF NOT EXISTS idx_queue_dedup_v5 ON queue(to_fpr, to_device_id, from_fpr, kind, msg_id);
        CREATE INDEX IF NOT EXISTS idx_queue_to_dev ON queue(to_fpr, to_device_id, id);
        "#,
    )
    .map_err(|e| e.to_string())?;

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

    // ---------- 设备登记 ----------

    pub fn device_list(&self, fpr: &str) -> Result<Vec<DeviceRow>, String> {
        let mut stmt = self
            .0
            .prepare(
                "SELECT fingerprint, device_id, device_name, created_at, last_seen_at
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
                "SELECT fingerprint, device_id, device_name, created_at, last_seen_at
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
                    })
                },
            )
            .optional()
            .map_err(|e| e.to_string())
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
            Dup { to_fpr: String, to_device_id: String, id: i64 },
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
            let existing: Option<i64> = tx
                .query_row(
                    "SELECT id FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2 AND from_fpr = ?3 AND kind = ?4 AND msg_id = ?5",
                    params![item.to_fpr, item.to_device_id, item.from_fpr, item.kind, item.msg_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some(id) = existing {
                plans.push(Plan::Dup {
                    to_fpr: item.to_fpr.clone(),
                    to_device_id: item.to_device_id.clone(),
                    id,
                });
                *accepted_by_recipient.entry(item.to_fpr.as_str()).or_insert(0) += 1;
                continue;
            }
            let cnt: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM queue WHERE to_fpr = ?1 AND to_device_id = ?2 AND expires_at >= ?3",
                    params![item.to_fpr, item.to_device_id, now],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())?;
            if cnt >= queue_max {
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
                Plan::Dup { to_fpr, to_device_id, id } => {
                    results.push(QueueBatchPushed {
                        to_fpr,
                        to_device_id,
                        id,
                        duplicate: true,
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
                "SELECT id, from_fpr, from_device_id, group_id, msg_id, blocks, kind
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
}
