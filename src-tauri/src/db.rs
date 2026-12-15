use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;

pub struct Db(pub Mutex<Connection>);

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
                created_at INTEGER NOT NULL
            );
            "#,
        )
        .map_err(|e| e.to_string())?;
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
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub id: String,
    pub name: String,
    pub creator: String,
    /// JSON: ["fpr", ...]
    pub members: Vec<String>,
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
        created_at: row.get(10)?,
    })
}

const MSG_COLS: &str =
    "id, contact_id, group_id, direction, body, msg_id, blocks, signature_ok, status, sender_fpr, created_at";

// ---------- 命令实现 ----------

pub fn identity_get(conn: &Connection) -> Result<Option<Identity>, String> {
    conn.query_row(
        "SELECT name, email, public_key, private_key, fingerprint, curve, has_passphrase, created_at, pq_keys, revoked_at FROM identity WHERE id = 1",
        [],
        row_identity,
    )
    .optional()
    .map_err(|e| e.to_string())
}

pub fn identity_save(conn: &Connection, identity: &Identity) -> Result<Identity, String> {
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
    Ok(identity.clone())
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

pub fn contact_add(conn: &Connection, c: &Contact) -> Result<Contact, String> {
    conn.execute(
        "INSERT INTO contacts (name, public_key, fingerprint, verified, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![c.name, c.public_key, c.fingerprint, c.verified as i64, c.created_at],
    )
    .map_err(|e| e.to_string())?;
    let id = conn.last_insert_rowid();
    Ok(Contact { id, ..c.clone() })
}

pub fn contact_update(conn: &Connection, c: &Contact) -> Result<Contact, String> {
    conn.execute(
        "UPDATE contacts SET name = ?1, public_key = ?2, fingerprint = ?3, verified = ?4 WHERE id = ?5",
        params![c.name, c.public_key, c.fingerprint, c.verified as i64, c.id],
    )
    .map_err(|e| e.to_string())?;
    Ok(c.clone())
}

pub fn contact_delete(conn: &Connection, id: i64) -> Result<(), String> {
    conn.execute("DELETE FROM messages WHERE contact_id = ?1", params![id])
        .map_err(|e| e.to_string())?;
    conn.execute("DELETE FROM contacts WHERE id = ?1", params![id])
        .map_err(|e| e.to_string())?;
    Ok(())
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
                .prepare(&format!("SELECT {MSG_COLS} FROM messages WHERE contact_id = ?1 ORDER BY created_at"))
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![cid], row_message as fn(&Row) -> rusqlite::Result<Message>)
                .map_err(|e| e.to_string())?;
            collect(rows)
        }
        None => {
            let mut stmt = conn
                .prepare(&format!("SELECT {MSG_COLS} FROM messages WHERE contact_id IS NULL ORDER BY created_at"))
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
            "SELECT {MSG_COLS} FROM messages WHERE group_id = ?1 ORDER BY created_at"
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

pub fn message_add(conn: &Connection, m: &Message) -> Result<Message, String> {
    let blocks_json = serde_json::to_string(&m.blocks).map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO messages (contact_id, group_id, direction, body, msg_id, blocks, signature_ok, status, sender_fpr, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            m.contact_id,
            m.group_id,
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
    let id = conn.last_insert_rowid();
    Ok(Message { id, ..m.clone() })
}

/// 更新消息投递状态（网络发送确认）
pub fn message_set_status(conn: &Connection, id: i64, status: &str) -> Result<(), String> {
    conn.execute("UPDATE messages SET status = ?1 WHERE id = ?2", params![status, id])
        .map_err(|e| e.to_string())?;
    Ok(())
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
    })
}

const GROUP_COLS: &str = "id, name, creator, members, created_at";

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

pub fn group_upsert(conn: &Connection, g: &Group) -> Result<Group, String> {
    let members_json = serde_json::to_string(&g.members).map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO groups (id, name, creator, members, created_at) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(id) DO UPDATE SET name = ?2, creator = ?3, members = ?4",
        params![g.id, g.name, g.creator, members_json, g.created_at],
    )
    .map_err(|e| e.to_string())?;
    Ok(g.clone())
}

pub fn group_get(conn: &Connection, id: &str) -> Result<Option<Group>, String> {
    conn.query_row(
        &format!("SELECT {GROUP_COLS} FROM groups WHERE id = ?1"),
        params![id],
        row_group,
    )
    .optional()
    .map_err(|e| e.to_string())
}

pub fn group_delete(conn: &Connection, id: &str) -> Result<(), String> {
    conn.execute("DELETE FROM messages WHERE group_id = ?1", params![id])
        .map_err(|e| e.to_string())?;
    conn.execute("DELETE FROM groups WHERE id = ?1", params![id])
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn message_exists_by_msg_id(conn: &Connection, msg_id: &str) -> Result<bool, String> {
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM messages WHERE msg_id = ?1", params![msg_id], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    Ok(n > 0)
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

pub fn partial_upsert(conn: &Connection, p: &PartialMessage) -> Result<(), String> {
    conn.execute(
        "INSERT INTO partial_messages (msg_id, total, received, context_contact_id, created_at) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(msg_id) DO UPDATE SET total = ?2, received = ?3, context_contact_id = ?4",
        params![p.msg_id, p.total, p.received, p.context_contact_id, p.created_at],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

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

pub fn partial_delete(conn: &Connection, msg_id: &str) -> Result<(), String> {
    conn.execute("DELETE FROM partial_messages WHERE msg_id = ?1", params![msg_id])
        .map_err(|e| e.to_string())?;
    Ok(())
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

pub fn wipe_all(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "BEGIN IMMEDIATE;
         DELETE FROM identity;
         DELETE FROM contacts;
         DELETE FROM groups;
         DELETE FROM messages;
         DELETE FROM partial_messages;
         DELETE FROM settings;
         COMMIT;",
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// 将 `file://...` URI 解码为本地文件系统路径（兼容 iOS/macOS 文件对话框返回的 URL）
fn normalize_fs_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("file://") {
        let path_part = rest.strip_prefix("localhost").unwrap_or(rest);
        percent_decode_path(path_part)
    } else {
        trimmed.to_string()
    }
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
    let bytes = contents.as_bytes();
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&resolved)
        .map_err(|e| format!("无法打开导出文件 ({resolved}): {e}"))?;
    file.write_all(bytes)
        .map_err(|e| format!("写入导出文件失败: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("刷新导出文件到磁盘失败: {e}"))?;
    let meta = std::fs::metadata(&resolved)
        .map_err(|e| format!("校验导出文件失败: {e}"))?;
    if meta.len() != bytes.len() as u64 {
        return Err(format!(
            "导出文件校验失败：预期 {} 字节，实际 {} 字节",
            bytes.len(),
            meta.len()
        ));
    }
    Ok(())
}

// ---------- 二进制附件流式存储与安全覆写销毁 ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentInfo {
    pub exists: bool,
    pub size: u64,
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

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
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

fn b64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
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
    for chunk in bytes.chunks_exact(4) {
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

fn shred_file(path: &std::path::Path) -> Result<(), String> {
    use std::io::{Seek, SeekFrom, Write};
    if !path.is_file() {
        return Ok(());
    }
    if let Ok(meta) = std::fs::metadata(path) {
        let len = meta.len();
        if len > 0 {
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path) {
                let mut state: u64 = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0x9e37_79b9_7f4a_7c15)
                    ^ len.wrapping_mul(0x517c_c1b7_2722_0a95);
                if state == 0 {
                    state = 0xa076_1d64_78bd_642f;
                }
                let mut buf = vec![0u8; STREAM_BUF_BYTES];
                let _ = f.seek(SeekFrom::Start(0));
                let mut rem = len;
                while rem > 0 {
                    let take = (rem as usize).min(buf.len());
                    for byte in &mut buf[..take] {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        *byte = (state & 0xff) as u8;
                    }
                    if f.write_all(&buf[..take]).is_err() {
                        break;
                    }
                    rem -= take as u64;
                }
                let _ = f.sync_all();
            }
        }
    }
    std::fs::remove_file(path).map_err(|e| format!("删除附件文件失败: {e}"))
}

fn shred_dir_recursive(dir: &std::path::Path) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    let entries = std::fs::read_dir(dir).map_err(|e| format!("遍历附件目录失败: {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("读取目录项失败: {e}"))?;
        let path = entry.path();
        if path.is_dir() {
            shred_dir_recursive(&path)?;
            let _ = std::fs::remove_dir(&path);
        } else {
            shred_file(&path)?;
        }
    }
    Ok(())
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

    std::fs::rename(&staging, &final_path).map_err(|e| format!("重命名附件失败: {e}"))?;
    let _ = shred_dir_recursive(&tmp_dir);
    let _ = std::fs::remove_dir(&tmp_dir);
    Ok(total_bytes)
}

pub fn attachment_info(app_dir: &std::path::Path, file_id: &str) -> Result<AttachmentInfo, String> {
    let fid = validate_file_id(file_id)?;
    let path = attachments_root(app_dir).join(format!("{fid}.bin"));
    match std::fs::metadata(&path) {
        Ok(m) if m.is_file() => Ok(AttachmentInfo { exists: true, size: m.len() }),
        _ => Ok(AttachmentInfo { exists: false, size: 0 }),
    }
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
    let mut src = std::fs::File::open(&src_path).map_err(|_| "本地附件文件不存在".to_string())?;
    let expected = src.metadata().map_err(|e| format!("读取附件大小失败: {e}"))?.len();
    let mut dst = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&resolved)
        .map_err(|e| format!("无法创建目标文件 ({resolved}): {e}"))?;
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
}

pub fn attachment_delete(app_dir: &std::path::Path, file_id: &str) -> Result<(), String> {
    let fid = validate_file_id(file_id)?;
    let root = attachments_root(app_dir);
    let bin = root.join(format!("{fid}.bin"));
    let _ = shred_file(&bin);
    let tmp_dir = root.join(format!(".tmp_{fid}"));
    let _ = shred_dir_recursive(&tmp_dir);
    let _ = std::fs::remove_dir(&tmp_dir);
    Ok(())
}

/// 不可逆加密销毁：先覆盖敏感字段、删除全部记录、覆写并删空所有附件，最后执行 secure_delete + VACUUM
pub fn secure_shred_all(conn: &Connection, app_dir: &std::path::Path) -> Result<(), String> {
    let noise = "0".repeat(4096);
    conn.execute_batch("PRAGMA secure_delete = ON;").map_err(|e| e.to_string())?;
    conn.execute("UPDATE identity SET private_key = ?1, pq_keys = ?1, public_key = ''", params![noise])
        .map_err(|e| e.to_string())?;
    conn.execute("UPDATE messages SET body = '', blocks = '[]'", [])
        .map_err(|e| e.to_string())?;
    conn.execute("UPDATE partial_messages SET received = '{}'", [])
        .map_err(|e| e.to_string())?;
    conn.execute("UPDATE settings SET value = ''", [])
        .map_err(|e| e.to_string())?;
    wipe_all(conn)?;
    conn.execute_batch("VACUUM;").map_err(|e| e.to_string())?;
    let att_root = attachments_root(app_dir);
    shred_dir_recursive(&att_root)?;
    let _ = std::fs::remove_dir(&att_root);
    Ok(())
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
        identity_save(&conn, &id).unwrap();
        let got = identity_get(&conn).unwrap().unwrap();
        assert_eq!(got.name, "测试");
        assert!(got.has_passphrase);
        // 覆盖保存
        identity_save(&conn, &Identity { name: "改名".into(), ..id }).unwrap();
        assert_eq!(identity_get(&conn).unwrap().unwrap().name, "改名");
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
        assert!(!message_exists_by_msg_id(&conn, "ABCDEFGH").unwrap());
    }

    #[test]
    fn group_crud_and_group_messages() {
        let conn = memory_db();
        let g = Group {
            id: "g_abc".into(),
            name: "项目群".into(),
            creator: "aa".into(),
            members: vec!["aa".into(), "bb".into()],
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
        )
        .unwrap();
        secure_shred_all(&conn, &dir).unwrap();
        assert!(identity_get(&conn).unwrap().is_none());
        assert!(!attachment_info(&dir, fid).unwrap().exists);
        let raw_db = std::fs::read(dir.join("test.db")).unwrap();
        assert!(!raw_db.windows(16).any(|w| w == b"TOP-SECRET-PRIV-"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
