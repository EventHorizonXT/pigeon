// 密鸽中继服务端核心：协议处理、路由、群组、离线队列
//
// 安全模型：服务端不可信。所有消息负载都是端到端加密的 OpenPGP 密文块，
// 服务端只按指纹路由，无法读取任何消息内容；群组成员列表对服务端可见（元数据）。
mod auth;
pub mod push;
pub mod store;

use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

// ---------- 配置 ----------

#[derive(Clone, Debug)]
pub struct Config {
    pub server_name: String,
    pub data_dir: PathBuf,
    /// 离线消息保留时长（秒）
    pub queue_ttl_secs: i64,
    /// 单用户离线队列上限（条）
    pub queue_max: i64,
    /// 单用户离线队列总字节上限（默认 64 MiB，与 Cloudflare Workers 中继对齐）
    pub max_queue_bytes_per_recipient: usize,
    /// 单条消息密文块上限
    pub max_blocks: usize,
    /// 单个密文块文本上限（字节）
    pub max_block_bytes: usize,
    /// 群成员上限
    pub max_group_members: usize,
    /// 是否开放同中继成员目录查询
    pub allow_directory: bool,
    /// 是否启用本地磁盘加密大对象旁路（默认开启，可通过 --disable-blobs 关闭）
    pub blob_enabled: bool,
    /// 单个加密大对象上限（字节，默认 64 MiB）
    pub blob_max_bytes: usize,
    /// 中继全局加密大对象总暂存上限（字节，默认 2 GiB）
    pub blob_max_total_bytes: u64,
    /// 加密大对象保留时长（秒，默认 7 天）
    pub blob_ttl_secs: i64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            server_name: "pigeon-relay".into(),
            data_dir: PathBuf::from("./pigeon-relay-data"),
            queue_ttl_secs: 7 * 24 * 3600,
            queue_max: 2000,
            max_queue_bytes_per_recipient: 64 * 1024 * 1024,
            max_blocks: 128,
            max_block_bytes: 8192,
            max_group_members: 128,
            allow_directory: true,
            blob_enabled: true,
            blob_max_bytes: 64 * 1024 * 1024,
            blob_max_total_bytes: 2 * 1024 * 1024 * 1024,
            blob_ttl_secs: 7 * 24 * 3600,
        }
    }
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct QueueStatsSummary {
    pub count: usize,
    pub max_count: usize,
    pub bytes: usize,
    pub max_bytes: usize,
}

// ---------- 协议帧 ----------

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct DirectoryMember {
    pub fingerprint: String,
    pub display_name: String,
    pub has_bundle: bool,
    pub online: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct DeviceSummary {
    pub device_id: String,
    pub device_name: String,
    pub online: bool,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub is_current: bool,
}

pub const MAX_DEVICES_PER_ACCOUNT: usize = 16;
const MAX_MSG_ID_LEN: usize = 128;

pub fn is_valid_device_id(raw: &str) -> bool {
    let len = raw.len();
    (8..=64).contains(&len)
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn sanitize_device_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out.trim().chars().take(64).collect()
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientFrame {
    /// 首次注册：证明持有公钥对应私钥
    Register {
        fingerprint: String,
        public_key: String,
        #[serde(default)]
        bundle: Option<String>,
        sig_b64: String,
        #[serde(default)]
        discoverable: Option<bool>,
        #[serde(default)]
        device_id: Option<String>,
        #[serde(default)]
        device_name: Option<String>,
    },
    /// 已注册用户登录（可选附带更新后的密钥束）
    Auth {
        fingerprint: String,
        sig_b64: String,
        #[serde(default)]
        bundle: Option<String>,
        #[serde(default)]
        discoverable: Option<bool>,
        #[serde(default)]
        device_id: Option<String>,
        #[serde(default)]
        device_name: Option<String>,
    },
    /// 断线重连（令牌会话）
    Resume {
        token: String,
        #[serde(default)]
        discoverable: Option<bool>,
        #[serde(default)]
        device_id: Option<String>,
        #[serde(default)]
        device_name: Option<String>,
    },
    /// 已认证会话刷新密钥束
    UpdateBundle { bundle: String },
    /// 发送消息（to = 指纹 或 g_ 群 ID）
    Send { to: String, msg_id: String, blocks: Vec<String> },
    /// 同账号多设备自同步密文消息
    SyncSend {
        msg_id: String,
        blocks: Vec<String>,
        #[serde(default)]
        target_device_id: Option<String>,
    },
    /// 建群（members 含创建者，全部必须是已注册账号）
    GroupCreate { name: String, members: Vec<String> },
    GroupAdd { group_id: String, fpr: String },
    GroupLeave { group_id: String },
    /// 在线状态查询
    Presence { fprs: Vec<String> },
    KeyLookup { fingerprint: String },
    /// 更新本账号在同中继成员目录中的可见性
    SetDiscoverable { discoverable: bool },
    /// 查询同中继可发现成员目录
    DirectoryList {
        #[serde(default)]
        req_id: Option<String>,
        #[serde(default)]
        query: Option<String>,
        #[serde(default)]
        limit: Option<i64>,
        #[serde(default)]
        offset: Option<i64>,
    },
    /// 列出当前账号已登记设备
    DeviceList {
        #[serde(default)]
        req_id: Option<String>,
    },
    /// 重命名指定设备（默认当前设备）
    DeviceRename {
        #[serde(default)]
        req_id: Option<String>,
        #[serde(default)]
        device_id: Option<String>,
        device_name: String,
    },
    /// 移除其他已登记设备并吊销其会话与待投递队列
    DeviceRevoke {
        #[serde(default)]
        req_id: Option<String>,
        device_id: String,
    },
    /// 设置或清除当前设备的零明文离线唤醒推送 Webhook（Bark / ntfy / 通用 Webhook）
    SetPushWebhook {
        #[serde(default)]
        req_id: Option<String>,
        url: Option<String>,
        #[serde(default)]
        kind: Option<String>,
    },
    /// 查询当前设备的离线队列水位与加密大对象旁路状态
    QueueStats {
        #[serde(default)]
        req_id: Option<String>,
    },
    /// P0-11: 显式确认离线队列消息已本地可靠落库，服务端据此删除队列行
    Ack { ids: Vec<i64> },
}

#[derive(Serialize, Clone, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerFrame {
    Hello { server_name: String, nonce: String },
    RegisterOk {
        token: String,
        discoverable: bool,
        directory_enabled: bool,
        device_sync_enabled: bool,
        push_wakeup_enabled: bool,
        push_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        push_kind: Option<String>,
        blob_bypass_enabled: bool,
        blob_max_bytes: usize,
        queue_stats: QueueStatsSummary,
        device_id: String,
        device_count: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        bundle_gen: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        bundle_hash: Option<String>,
    },
    AuthOk {
        token: String,
        queued: usize,
        discoverable: bool,
        directory_enabled: bool,
        device_sync_enabled: bool,
        push_wakeup_enabled: bool,
        push_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        push_kind: Option<String>,
        blob_bypass_enabled: bool,
        blob_max_bytes: usize,
        queue_stats: QueueStatsSummary,
        device_id: String,
        device_count: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        bundle_gen: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        bundle_hash: Option<String>,
    },
    PushWebhookOk {
        #[serde(skip_serializing_if = "Option::is_none")]
        req_id: Option<String>,
        enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        kind: Option<String>,
    },
    QueueStatsOk {
        #[serde(skip_serializing_if = "Option::is_none")]
        req_id: Option<String>,
        count: usize,
        max_count: usize,
        bytes: usize,
        max_bytes: usize,
        blob_bypass_enabled: bool,
        blob_max_bytes: usize,
    },
    VisibilityOk {
        discoverable: bool,
    },
    Directory {
        #[serde(skip_serializing_if = "Option::is_none")]
        req_id: Option<String>,
        enabled: bool,
        members: Vec<DirectoryMember>,
        total: usize,
        has_more: bool,
    },
    Devices {
        #[serde(skip_serializing_if = "Option::is_none")]
        req_id: Option<String>,
        devices: Vec<DeviceSummary>,
    },
    DeviceOk {
        #[serde(skip_serializing_if = "Option::is_none")]
        req_id: Option<String>,
        op: String,
        device_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        device_name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        device_count: Option<usize>,
    },
    DevicesChanged {
        device_count: usize,
    },
    BundleOk { generation: u32, hash: String },
    Error {
        code: String,
        message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        op: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        req_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        msg_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        target_device_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        group_id: Option<String>,
    },
    SentAck { msg_id: String, to: String, queued: bool },
    SyncAck { msg_id: String, delivered: usize, queued: usize },
    Delivered { msg_id: String, to: String },
    Message {
        from: String,
        group_id: Option<String>,
        msg_id: String,
        blocks: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        queue_id: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        created_at: Option<i64>,
    },
    SyncMessage {
        from_device_id: String,
        msg_id: String,
        blocks: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        queue_id: Option<i64>,
    },
    AckOk { deleted: usize },
    GroupState { group_id: String, name: String, creator: String, members: Vec<String> },
    Presence { online: Vec<String> },
    Key { fingerprint: String, public_key: Option<String>, #[serde(skip_serializing_if = "Option::is_none")] bundle: Option<String> },
}

/// 测试用验证器旁路（仅在 testing feature 下存在，生产恒为 Pgp）
#[derive(Clone, Copy, PartialEq)]
pub enum Verifier {
    Pgp,
    #[cfg(feature = "testing")]
    AcceptAll,
}

// ---------- 会话路由（P0-11: 有界通道背压，写满自动转离线持久化队列） ----------

const OUTBOUND_CHANNEL_CAP: usize = 256;
const QUEUE_PAGE_SIZE: usize = 64;

type Sink = mpsc::Sender<Outbound>;

#[derive(Debug, Clone)]
pub enum Outbound {
    Frame(ServerFrame),
    Ping,
    Pong(Vec<u8>),
    Close(u16, String),
}

#[derive(Default, Debug)]
pub struct ConnDeliveryState {
    pub in_flight: HashSet<i64>,
    pub last_flushed_id: i64,
    pub ready_for_delivery: bool,
}

#[derive(Clone)]
struct SessionEntry {
    conn_id: u64,
    sink: Sink,
    delivery: Arc<Mutex<ConnDeliveryState>>,
}

struct AppStateInner {
    db: Mutex<store::Store>,
    sessions: Mutex<HashMap<(String, String), Vec<SessionEntry>>>,
    blob_rate: Mutex<HashMap<String, (std::time::Instant, u32)>>,
    active_blob_uploads: Mutex<HashSet<String>>,
    config: Config,
    verifier: Verifier,
    nonce_counter: AtomicU64,
    conn_counter: AtomicU64,
}

#[derive(Clone)]
pub struct AppState(Arc<AppStateInner>);

impl AppState {
    pub fn new(config: Config, verifier: Verifier) -> Result<Self, String> {
        std::fs::create_dir_all(&config.data_dir).map_err(|e| e.to_string())?;
        let db = store::open(&config.data_dir.join("relay.db"))?;
        Ok(AppState(Arc::new(AppStateInner {
            db: Mutex::new(db),
            sessions: Mutex::new(HashMap::new()),
            blob_rate: Mutex::new(HashMap::new()),
            active_blob_uploads: Mutex::new(HashSet::new()),
            config,
            verifier,
            nonce_counter: AtomicU64::new(0),
            conn_counter: AtomicU64::new(1),
        })))
    }

    pub fn effective_blob_max_bytes(&self) -> usize {
        if !self.0.config.blob_enabled {
            return 0;
        }
        (self.0.config.blob_max_bytes as u64).min(self.0.config.blob_max_total_bytes) as usize
    }

    pub fn next_conn_id(&self) -> u64 {
        self.0.conn_counter.fetch_add(1, Ordering::Relaxed)
    }

    pub fn new_nonce(&self) -> String {
        let mut buf = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut buf);
        let n = self.0.nonce_counter.fetch_add(1, Ordering::Relaxed);
        hex::encode(buf) + &format!("{n:04x}")
    }

    fn route(&self, fpr: &str, out: Outbound) -> bool {
        let entries: Vec<SessionEntry> = {
            let sessions = self.0.sessions.lock().unwrap();
            let mut out_entries = Vec::new();
            for ((f, _), list) in sessions.iter() {
                if f == fpr {
                    out_entries.extend(list.iter().cloned());
                }
            }
            out_entries
        };
        let mut delivered = false;
        for entry in entries {
            if entry.sink.try_send(out.clone()).is_ok() {
                delivered = true;
            }
        }
        delivered
    }

    fn deliver_live_message(
        &self,
        recipient_fpr: &str,
        target_device_id: &str,
        queue_id: i64,
        frame: ServerFrame,
    ) -> bool {
        let entries: Vec<SessionEntry> = {
            let sessions = self.0.sessions.lock().unwrap();
            sessions
                .get(&(recipient_fpr.to_string(), target_device_id.to_string()))
                .cloned()
                .unwrap_or_default()
        };
        let mut delivered = false;
        for entry in entries {
            let mut delivery = entry.delivery.lock().unwrap();
            if !delivery.ready_for_delivery {
                continue;
            }
            reconcile_in_flight_locked(self, &mut delivery, recipient_fpr, target_device_id);
            // 保留在途窗口上限，避免单连接堆积无限未确认帧；满窗时留在队列等待 ACK 后补发（P1-11）
            if delivery.in_flight.len() >= QUEUE_PAGE_SIZE || delivery.in_flight.contains(&queue_id) {
                continue;
            }
            // 严禁实时消息越过尚未冲刷的积压行（防止 last_flushed_id 跳过旧队列导致漏发）
            let has_backlog = {
                let db = self.0.db.lock().unwrap();
                db.queue_has_between_dev(
                    recipient_fpr,
                    target_device_id,
                    delivery.last_flushed_id,
                    queue_id,
                )
                .unwrap_or(false)
            };
            if has_backlog {
                let _ = flush_queue_locked(self, &mut delivery, recipient_fpr, target_device_id, &entry.sink);
                if delivery.in_flight.contains(&queue_id) {
                    delivered = true;
                }
                continue;
            }
            if entry.sink.try_send(Outbound::Frame(frame.clone())).is_ok() {
                delivery.in_flight.insert(queue_id);
                if queue_id > delivery.last_flushed_id {
                    delivery.last_flushed_id = queue_id;
                }
                delivered = true;
            }
        }
        delivered
    }

    fn has_online_legacy(&self, fpr: &str) -> bool {
        let sessions = self.0.sessions.lock().unwrap();
        sessions
            .get(&(fpr.to_string(), String::new()))
            .is_some_and(|v| !v.is_empty())
    }

    fn online_device_ids(&self, fpr: &str) -> HashSet<String> {
        let sessions = self.0.sessions.lock().unwrap();
        sessions
            .iter()
            .filter_map(|((f, d), entries)| {
                if f == fpr && !d.is_empty() && !entries.is_empty() {
                    Some(d.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    fn broadcast_devices_changed(&self, fpr: &str, device_count: usize, exclude_conn_id: Option<u64>) {
        let entries: Vec<SessionEntry> = {
            let sessions = self.0.sessions.lock().unwrap();
            let mut out = Vec::new();
            for ((f, _), list) in sessions.iter() {
                if f == fpr {
                    out.extend(list.iter().cloned());
                }
            }
            out
        };
        let frame = ServerFrame::DevicesChanged { device_count };
        for entry in entries {
            if exclude_conn_id.is_some_and(|ex| entry.conn_id == ex) {
                continue;
            }
            let _ = entry.sink.try_send(Outbound::Frame(frame.clone()));
        }
    }

    fn disconnect_device_sockets(&self, fpr: &str, device_id: &str) {
        let removed = {
            let mut sessions = self.0.sessions.lock().unwrap();
            sessions.remove(&(fpr.to_string(), device_id.to_string()))
        };
        if let Some(entries) = removed {
            let err_frame = err("device_revoked", "该设备已被其他设备移除");
            for entry in entries {
                let _ = entry.sink.try_send(Outbound::Frame(err_frame.clone()));
                let _ = entry.sink.try_send(Outbound::Close(4002, "device_revoked".into()));
            }
        }
    }

    fn broadcast_group(&self, members: &[String], except: Option<&str>, frame: ServerFrame) {
        for m in members {
            if Some(m.as_str()) == except {
                continue;
            }
            self.route(m, Outbound::Frame(frame.clone()));
        }
    }

    fn remove_session_conn(&self, conn_id: u64) {
        let mut sessions = self.0.sessions.lock().unwrap();
        sessions.retain(|_, list| {
            list.retain(|e| e.conn_id != conn_id);
            !list.is_empty()
        });
    }
}

fn err(code: &str, message: impl Into<String>) -> ServerFrame {
    ServerFrame::Error {
        code: code.into(),
        message: message.into(),
        op: None,
        req_id: None,
        msg_id: None,
        target: None,
        target_device_id: None,
        group_id: None,
    }
}

fn err_ctx(
    code: &str,
    message: impl Into<String>,
    op: Option<&str>,
    msg_id: Option<&str>,
    target: Option<&str>,
    group_id: Option<&str>,
) -> ServerFrame {
    err_ctx_req(code, message, op, None, msg_id, target, group_id)
}

fn err_ctx_req(
    code: &str,
    message: impl Into<String>,
    op: Option<&str>,
    req_id: Option<&str>,
    msg_id: Option<&str>,
    target: Option<&str>,
    group_id: Option<&str>,
) -> ServerFrame {
    ServerFrame::Error {
        code: code.into(),
        message: message.into(),
        op: op.map(str::to_string),
        req_id: req_id.map(str::to_string),
        msg_id: msg_id.map(str::to_string),
        target: target.map(str::to_string),
        target_device_id: None,
        group_id: group_id.map(str::to_string),
    }
}

fn err_sync(
    code: &str,
    message: impl Into<String>,
    msg_id: Option<&str>,
    target_device_id: Option<&str>,
) -> ServerFrame {
    ServerFrame::Error {
        code: code.into(),
        message: message.into(),
        op: Some("sync_send".into()),
        req_id: None,
        msg_id: msg_id.map(str::to_string),
        target: None,
        target_device_id: target_device_id.map(str::to_string),
        group_id: None,
    }
}

// ---------- 帧处理 ----------

static TEST_CONN_ID_SEQ: AtomicU64 = AtomicU64::new(1 << 48);

pub struct ConnCtx {
    pub conn_id: u64,
    pub nonce: String,
    pub authed_fpr: Option<String>,
    pub device_id: String,
    pub frames_this_sec: u32,
    pub acks_this_sec: u32,
    pub frames_window_started: std::time::Instant,
    /// P1-11: 与路由层共享的每连接有界在途队列窗口及单调游标
    pub delivery: Arc<Mutex<ConnDeliveryState>>,
}

impl ConnCtx {
    pub fn new(nonce: String) -> Self {
        Self {
            conn_id: TEST_CONN_ID_SEQ.fetch_add(1, Ordering::Relaxed),
            nonce,
            authed_fpr: None,
            device_id: String::new(),
            frames_this_sec: 0,
            acks_this_sec: 0,
            frames_window_started: std::time::Instant::now(),
            delivery: Arc::new(Mutex::new(ConnDeliveryState::default())),
        }
    }
}

pub enum FrameOutcome {
    Reply(ServerFrame),
    /// 认证成功或 ACK 释放窗口后按需补填新消息
    ReplyWithFlush(ServerFrame),
    None,
}

const RATE_LIMIT: u32 = 30;
const ACK_RATE_LIMIT: u32 = 300;
const MAX_RELAY_PUBLIC_KEY_BYTES: usize = pigeon_core::pgp::MAX_PGP_ARMOR_BYTES;
const MAX_RELAY_BUNDLE_BYTES: usize = pigeon_core::pgp::MAX_PGP_ARMOR_BYTES;
const MAX_RELAY_SIG_BYTES: usize = pigeon_core::pgp::MAX_PGP_SIGNATURE_BYTES;

fn sanitize_display_name(raw: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            cleaned.push(ch);
            prev_space = false;
        }
    }
    cleaned.trim().chars().take(max_chars).collect()
}

fn display_name_from_public_key(public_key: &str, fingerprint: &str) -> String {
    let fallback: String = fingerprint
        .chars()
        .rev()
        .take(16)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<String>()
        .to_ascii_uppercase();
    let Ok(info) = pigeon_core::pgp::inspect_public_key(public_key) else {
        return fallback;
    };
    let candidate = if !info.name.trim().is_empty() {
        info.name
    } else {
        info.email
    };
    let sanitized = sanitize_display_name(&candidate, 64);
    if sanitized.is_empty() {
        fallback
    } else {
        sanitized
    }
}

fn validate_register_bundle(
    raw_bundle: &str,
    expected_fpr: &str,
) -> Result<store::BundleMeta, String> {
    if raw_bundle.len() > MAX_RELAY_BUNDLE_BYTES {
        return Err("密钥束数据超过长度上限".to_string());
    }
    if raw_bundle
        .to_ascii_lowercase()
        .contains("begin pgp private key block")
    {
        return Err("密钥束禁止包含私钥块".to_string());
    }
    let parsed_bundle = match pigeon_core::bundle::inspect_key_material_structural(Some(raw_bundle))
    {
        pigeon_core::bundle::KeyMaterialInspection::BundleV2(b) => b,
        pigeon_core::bundle::KeyMaterialInspection::Invalid { reason } => return Err(reason),
        _ => return Err("注册密钥束必须为有效的自签名 BundleV2 JSON".to_string()),
    };
    if let Some(ref b_fpr) = parsed_bundle.pgp_fpr {
        if pigeon_core::bundle::normalize_fpr(b_fpr) != expected_fpr {
            return Err("密钥束 pgpFpr 与注册指纹不匹配".to_string());
        }
    }
    let embedded_info = pigeon_core::pgp::inspect_public_key(&parsed_bundle.pgp)
        .map_err(|e| format!("密钥束内嵌公钥无效: {e}"))?;
    if embedded_info.fingerprint != expected_fpr {
        return Err("密钥束内嵌公钥指纹与注册指纹不匹配".to_string());
    }
    if let Some(ref pgp_sig_b64) = parsed_bundle.pgp_sig {
        if !pgp_sig_b64.is_empty() {
            let binding_payload = pigeon_core::bundle::bundle_pgp_binding_payload(
                parsed_bundle.v,
                expected_fpr,
                &parsed_bundle.ed_pk,
                &parsed_bundle.mldsa_pk,
                &parsed_bundle.kem_pk,
                &parsed_bundle.x_pk,
                parsed_bundle.gen.unwrap_or(1),
            )
            .map_err(|e| format!("构造密钥束绑定载荷失败: {e}"))?;
            let sig_bytes = decode_b64(pgp_sig_b64)?;
            auth::verify_detached(&parsed_bundle.pgp, &sig_bytes, &binding_payload)
                .map_err(|e| format!("密钥束 PGP 交叉签名无效: {e}"))?;
        }
    }
    store::inspect_stored_bundle_meta(raw_bundle)
        .ok_or_else(|| "提取已验证密钥束元数据失败".to_string())
}

fn validate_incoming_bundle_for_verifier(
    verifier: Verifier,
    raw_bundle: &str,
    expected_fpr: &str,
) -> Result<store::BundleMeta, String> {
    if verifier == Verifier::Pgp {
        validate_register_bundle(raw_bundle, expected_fpr)
    } else if let Some(meta) = store::inspect_stored_bundle_meta(raw_bundle) {
        Ok(meta)
    } else {
        let h = sha256_hex(raw_bundle.as_bytes());
        Ok(store::BundleMeta {
            generation: 1,
            hash: h.clone(),
            anchor: String::new(),
            material_hash: h,
            certs: std::collections::BTreeSet::new(),
            revocations: std::collections::BTreeSet::new(),
        })
    }
}

/// 处理一个客户端帧（同步、无 IO 阻塞；路由通过 state 完成）
pub fn handle_frame(state: &AppState, ctx: &mut ConnCtx, raw: &str, sink: &Sink) -> FrameOutcome {
    // 限速窗口重置
    if ctx.frames_window_started.elapsed().as_secs() >= 1 {
        ctx.frames_window_started = std::time::Instant::now();
        ctx.frames_this_sec = 0;
        ctx.acks_this_sec = 0;
    }

    // 在强类型反序列化与限速前先提取原始包络 op/req_id/msg_id（用于 directory_list / device_* / sync_send 错误关联）
    let raw_obj = serde_json::from_str::<serde_json::Value>(raw)
        .ok()
        .and_then(|v| v.as_object().cloned());
    let env_type = raw_obj
        .as_ref()
        .and_then(|o| o.get("type"))
        .and_then(|v| v.as_str());
    let env_op = match env_type {
        Some("directory_list")
        | Some("device_list")
        | Some("device_rename")
        | Some("device_revoke")
        | Some("set_push_webhook")
        | Some("queue_stats")
        | Some("send")
        | Some("sync_send") => env_type,
        _ => None,
    };
    let env_is_dir = env_type == Some("directory_list");
    let env_req_id = if matches!(env_op, Some("directory_list") | Some("device_list") | Some("device_rename") | Some("device_revoke") | Some("set_push_webhook") | Some("queue_stats")) {
        raw_obj
            .as_ref()
            .and_then(|o| o.get("req_id"))
            .and_then(|v| v.as_str())
            .filter(|s| s.chars().count() <= 64)
            .map(str::to_string)
    } else {
        None
    };
    let env_msg_id = if matches!(env_op, Some("send") | Some("sync_send")) {
        raw_obj
            .as_ref()
            .and_then(|o| o.get("msg_id"))
            .and_then(|v| v.as_str())
            .filter(|s| s.chars().count() <= MAX_MSG_ID_LEN)
            .map(str::to_string)
    } else {
        None
    };

    if env_is_dir {
        if let Some(obj) = raw_obj.as_ref() {
            for field in ["req_id", "query", "limit", "offset"] {
                if obj.get(field).is_some_and(serde_json::Value::is_null) {
                    ctx.frames_this_sec += 1;
                    if ctx.frames_this_sec > RATE_LIMIT {
                        return FrameOutcome::Reply(err_ctx_req(
                            "rate_limited",
                            "发送过于频繁",
                            Some("directory_list"),
                            env_req_id.as_deref(),
                            None,
                            None,
                            None,
                        ));
                    }
                    return FrameOutcome::Reply(err_ctx_req(
                        "bad_frame",
                        format!("{field} 不允许为 null"),
                        Some("directory_list"),
                        env_req_id.as_deref(),
                        None,
                        None,
                        None,
                    ));
                }
            }
        }
    }

    // P2-02: 严格区分属性省略与显式传入 null / 空字符串 / 非法值，杜绝 target_device_id / device_id 静默拓宽投递或误改本机
    if let Some(obj) = raw_obj.as_ref() {
        if env_type == Some("sync_send") {
            if let Some(val) = obj.get("target_device_id") {
                let valid = val.as_str().is_some_and(is_valid_device_id);
                if !valid {
                    ctx.frames_this_sec += 1;
                    if ctx.frames_this_sec > RATE_LIMIT {
                        return FrameOutcome::Reply(err_sync(
                            "rate_limited",
                            "发送过于频繁",
                            env_msg_id.as_deref(),
                            None,
                        ));
                    }
                    if ctx.authed_fpr.is_none() {
                        return FrameOutcome::Reply(err_sync(
                            "not_authed",
                            "请先认证",
                            env_msg_id.as_deref(),
                            None,
                        ));
                    }
                    return FrameOutcome::Reply(err_sync(
                        "bad_frame",
                        "target_device_id 格式无效",
                        env_msg_id.as_deref(),
                        None,
                    ));
                }
            }
        } else if matches!(env_type, Some("device_rename") | Some("device_revoke")) {
            let op_name = env_type.unwrap();
            if let Some(val) = obj.get("device_id") {
                let valid = val.as_str().is_some_and(is_valid_device_id);
                if !valid {
                    ctx.frames_this_sec += 1;
                    if ctx.frames_this_sec > RATE_LIMIT {
                        return FrameOutcome::Reply(err_ctx_req(
                            "rate_limited",
                            "发送过于频繁",
                            Some(op_name),
                            env_req_id.as_deref(),
                            None,
                            None,
                            None,
                        ));
                    }
                    if ctx.authed_fpr.is_none() {
                        return FrameOutcome::Reply(err_ctx_req(
                            "not_authed",
                            "请先认证",
                            Some(op_name),
                            env_req_id.as_deref(),
                            None,
                            None,
                            None,
                        ));
                    }
                    return FrameOutcome::Reply(err_ctx_req(
                        "bad_frame",
                        "device_id 格式无效",
                        Some(op_name),
                        env_req_id.as_deref(),
                        None,
                        None,
                        None,
                    ));
                }
            }
        } else if matches!(env_type, Some("register") | Some("auth") | Some("resume")) {
            let op_name = env_type.unwrap();
            if let Some(val) = obj.get("device_id") {
                let valid = val.as_str().is_some_and(is_valid_device_id);
                if !valid {
                    ctx.frames_this_sec += 1;
                    if ctx.frames_this_sec > RATE_LIMIT {
                        return FrameOutcome::Reply(err_ctx(
                            "rate_limited",
                            "发送过于频繁",
                            Some(op_name),
                            None,
                            None,
                            None,
                        ));
                    }
                    return FrameOutcome::Reply(err_ctx(
                        "bad_frame",
                        "device_id 须为 8–64 位字母、数字、下划线或连字符",
                        Some(op_name),
                        None,
                        None,
                        None,
                    ));
                }
            }
        }
    }

    let frame: ClientFrame = match serde_json::from_str(raw) {
        Ok(f) => f,
        Err(e) => {
            ctx.frames_this_sec += 1;
            if ctx.frames_this_sec > RATE_LIMIT {
                if env_op.is_some() {
                    return FrameOutcome::Reply(err_ctx_req(
                        "rate_limited",
                        "发送过于频繁",
                        env_op,
                        env_req_id.as_deref(),
                        env_msg_id.as_deref(),
                        None,
                        None,
                    ));
                }
                return FrameOutcome::Reply(err("rate_limited", "发送过于频繁"));
            }
            if env_op.is_some() {
                return FrameOutcome::Reply(err_ctx_req(
                    "bad_frame",
                    format!("无法解析: {e}"),
                    env_op,
                    env_req_id.as_deref(),
                    env_msg_id.as_deref(),
                    None,
                    None,
                ));
            }
            return FrameOutcome::Reply(err("bad_frame", format!("无法解析: {e}")));
        }
    };

    // NEW-P1-01: Ack 使用独立宽裕限速预算，不与普通发消息争抢每秒 30 帧额度
    if matches!(frame, ClientFrame::Ack { .. }) {
        ctx.acks_this_sec += 1;
        if ctx.acks_this_sec > ACK_RATE_LIMIT {
            return FrameOutcome::Reply(err("rate_limited", "确认帧过于频繁"));
        }
    } else {
        ctx.frames_this_sec += 1;
        if ctx.frames_this_sec > RATE_LIMIT {
            if env_op.is_some() {
                return FrameOutcome::Reply(err_ctx_req(
                    "rate_limited",
                    "发送过于频繁",
                    env_op,
                    env_req_id.as_deref(),
                    env_msg_id.as_deref(),
                    None,
                    None,
                ));
            }
            return FrameOutcome::Reply(err("rate_limited", "发送过于频繁"));
        }
    }

    match frame {
        ClientFrame::Register { fingerprint, public_key, bundle, sig_b64, discoverable, device_id, device_name } => {
            if ctx.authed_fpr.is_some() {
                return FrameOutcome::Reply(err_ctx(
                    "already_authed",
                    "当前连接已完成认证，禁止重复握手",
                    Some("register"),
                    None,
                    None,
                    None,
                ));
            }
            if ctx.nonce.is_empty() {
                return FrameOutcome::Reply(err_ctx(
                    "bad_nonce",
                    "挑战已失效，请重新连接",
                    Some("register"),
                    None,
                    None,
                    None,
                ));
            }
            let parsed_dev_id = match device_id.as_deref() {
                None => String::new(),
                Some(d) if is_valid_device_id(d) => d.to_string(),
                Some(_) => return FrameOutcome::Reply(err_ctx("bad_frame", "device_id 须为 8–64 位字母、数字、下划线或连字符", Some("register"), None, None, None)),
            };
            let parsed_dev_name = device_name.as_deref().map(sanitize_device_name).unwrap_or_default();
            if public_key.len() > MAX_RELAY_PUBLIC_KEY_BYTES {
                return FrameOutcome::Reply(err("bad_key", "公钥数据超过长度上限"));
            }
            let trimmed_bundle = bundle.as_deref().map(str::trim).filter(|s| !s.is_empty());
            if let Some(raw_bundle) = trimmed_bundle {
                if raw_bundle.len() > MAX_RELAY_BUNDLE_BYTES {
                    return FrameOutcome::Reply(err("bad_bundle", "密钥束数据超过长度上限"));
                }
            }
            // Pgp 模式：从公钥派生指纹（永不信任自报）；testing 旁路：直接使用自报指纹
            let (fpr, normalized_key) = if state.0.verifier == Verifier::Pgp {
                match auth::parse_public_key(&public_key) {
                    Ok(v) => v,
                    Err(e) => return FrameOutcome::Reply(err("bad_key", e)),
                }
            } else {
                (store::normalize_fpr(&fingerprint), public_key)
            };
            if fpr != store::normalize_fpr(&fingerprint) {
                return FrameOutcome::Reply(err("fpr_mismatch", "指纹与公钥不符"));
            }
            let incoming_bundle_meta: Option<store::BundleMeta> = if let Some(raw_bundle) = trimmed_bundle {
                match validate_incoming_bundle_for_verifier(state.0.verifier, raw_bundle, &fpr) {
                    Ok(m) => Some(m),
                    Err(e) => return FrameOutcome::Reply(err("bad_bundle", e)),
                }
            } else {
                None
            };
            let sig = match decode_b64(&sig_b64) {
                Ok(s) => s,
                Err(e) => return FrameOutcome::Reply(err("bad_sig", e)),
            };
            if state.0.verifier == Verifier::Pgp {
                let data = auth::auth_payload("pigeon-register", &fpr, &ctx.nonce);
                if let Err(e) = auth::verify_detached(&normalized_key, &sig, &data) {
                    return FrameOutcome::Reply(err("bad_sig", e));
                }
            }
            // P2-01 & P1-05: 预生成令牌哈希并在单一 SQLite 事务内原子提交设备、账号、单调密钥束与会话
            let (token, token_hash) = generate_session_token();
            let incoming_pair = trimmed_bundle
                .zip(incoming_bundle_meta.as_ref());
            let commit_res = {
                let db = state.0.db.lock().unwrap();
                db.register_commit_atomic(
                    &fpr,
                    &normalized_key,
                    incoming_pair,
                    discoverable,
                    &parsed_dev_id,
                    &parsed_dev_name,
                    MAX_DEVICES_PER_ACCOUNT,
                    &token_hash,
                )
            };
            let outcome = match commit_res {
                Ok(Ok(o)) => o,
                Ok(Err(store::AuthCommitError::TooManyDevices)) => {
                    return FrameOutcome::Reply(err_ctx(
                        "too_many_devices",
                        format!("当前账号已登记设备数量达到上限（最多 {MAX_DEVICES_PER_ACCOUNT} 台），请先在设置中移除旧设备"),
                        Some("register"),
                        None,
                        None,
                        None,
                    ));
                }
                Ok(Err(store::AuthCommitError::BadBundle(reason))) => {
                    return FrameOutcome::Reply(err_ctx("bad_bundle", reason, Some("register"), None, None, None));
                }
                Ok(Err(_)) => return FrameOutcome::Reply(err("internal", "注册提交失败")),
                Err(e) => return FrameOutcome::Reply(err("internal", e)),
            };
            mark_authed(state, ctx, &fpr, &outcome.device_id, sink);
            if outcome.device_created {
                state.broadcast_devices_changed(&fpr, outcome.device_count, Some(ctx.conn_id));
            }
            let ((push_enabled, push_kind), queue_stats) = {
                let db = state.0.db.lock().unwrap();
                let push_info = if outcome.device_id.is_empty() {
                    (false, None)
                } else {
                    match db.device_get(&fpr, &outcome.device_id).ok().flatten() {
                        Some(d) if !d.push_url.is_empty() => (
                            true,
                            Some(if d.push_kind.is_empty() { "webhook".to_string() } else { d.push_kind }),
                        ),
                        _ => (false, None),
                    }
                };
                let (cnt, bytes) = db.queue_usage(&fpr, &outcome.device_id).unwrap_or((0, 0));
                (
                    push_info,
                    QueueStatsSummary {
                        count: cnt,
                        max_count: state.0.config.queue_max.max(0) as usize,
                        bytes,
                        max_bytes: state.0.config.max_queue_bytes_per_recipient,
                    },
                )
            };
            let reply = ServerFrame::RegisterOk {
                token,
                discoverable: outcome.discoverable,
                directory_enabled: state.0.config.allow_directory,
                device_sync_enabled: true,
                push_wakeup_enabled: true,
                push_enabled,
                push_kind,
                blob_bypass_enabled: state.0.config.blob_enabled,
                blob_max_bytes: state.effective_blob_max_bytes(),
                queue_stats,
                device_id: outcome.device_id,
                device_count: outcome.device_count,
                bundle_gen: outcome.bundle_meta.as_ref().map(|m| m.generation),
                bundle_hash: outcome.bundle_meta.map(|m| m.hash),
            };
            // P1-12: 始终通过 ReplyWithFlush 路径在首次 flush 前推送群组权威状态
            FrameOutcome::ReplyWithFlush(reply)
        }
        ClientFrame::Auth { fingerprint, sig_b64, bundle, discoverable, device_id, device_name } => {
            if ctx.authed_fpr.is_some() {
                return FrameOutcome::Reply(err_ctx(
                    "already_authed",
                    "当前连接已完成认证，禁止重复握手",
                    Some("auth"),
                    None,
                    None,
                    None,
                ));
            }
            if ctx.nonce.is_empty() {
                return FrameOutcome::Reply(err_ctx(
                    "bad_nonce",
                    "挑战已失效，请重新连接",
                    Some("auth"),
                    None,
                    None,
                    None,
                ));
            }
            let parsed_dev_id = match device_id.as_deref() {
                None => String::new(),
                Some(d) if is_valid_device_id(d) => d.to_string(),
                Some(_) => return FrameOutcome::Reply(err_ctx("bad_frame", "device_id 须为 8–64 位字母、数字、下划线或连字符", Some("auth"), None, None, None)),
            };
            let parsed_dev_name = device_name.as_deref().map(sanitize_device_name).unwrap_or_default();
            let fpr = store::normalize_fpr(&fingerprint);
            let stored_key = {
                let db = state.0.db.lock().unwrap();
                db.account_get(&fpr)
            };
            let stored_key = match stored_key {
                Ok(Some(k)) => k,
                Ok(None) => return FrameOutcome::Reply(err_ctx("unknown_account", "账号不存在，请先注册", Some("auth"), None, None, None)),
                Err(e) => return FrameOutcome::Reply(err("internal", e)),
            };
            let sig = match decode_b64(&sig_b64) {
                Ok(s) => s,
                Err(e) => return FrameOutcome::Reply(err("bad_sig", e)),
            };
            if state.0.verifier == Verifier::Pgp {
                let data = auth::auth_payload("pigeon-auth", &fpr, &ctx.nonce);
                if let Err(e) = auth::verify_detached(&stored_key, &sig, &data) {
                    return FrameOutcome::Reply(err("bad_sig", e));
                }
            }
            let trimmed_bundle = bundle.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let incoming_bundle_meta: Option<store::BundleMeta> = if let Some(trimmed) = trimmed_bundle {
                match validate_incoming_bundle_for_verifier(state.0.verifier, trimmed, &fpr) {
                    Ok(m) => Some(m),
                    Err(e) => return FrameOutcome::Reply(err_ctx("bad_bundle", e, Some("auth"), None, None, None)),
                }
            } else {
                None
            };
            // P2-01 & P1-05: 预生成会话令牌哈希并在单事务内原子完成设备校验/入库、单调密钥束/可见性更新及会话写入
            let (token, token_hash) = generate_session_token();
            let incoming_pair = trimmed_bundle.zip(incoming_bundle_meta.as_ref());
            let commit_res = {
                let db = state.0.db.lock().unwrap();
                db.auth_commit_atomic(
                    &fpr,
                    incoming_pair,
                    discoverable,
                    &parsed_dev_id,
                    &parsed_dev_name,
                    MAX_DEVICES_PER_ACCOUNT,
                    &token_hash,
                )
            };
            let outcome = match commit_res {
                Ok(Ok(o)) => o,
                Ok(Err(store::AuthCommitError::UnknownAccount)) => {
                    return FrameOutcome::Reply(err_ctx("unknown_account", "账号不存在，请先注册", Some("auth"), None, None, None));
                }
                Ok(Err(store::AuthCommitError::TooManyDevices)) => {
                    return FrameOutcome::Reply(err_ctx(
                        "too_many_devices",
                        format!("当前账号已登记设备数量达到上限（最多 {MAX_DEVICES_PER_ACCOUNT} 台），请先在设置中移除旧设备"),
                        Some("auth"),
                        None,
                        None,
                        None,
                    ));
                }
                Ok(Err(store::AuthCommitError::BadBundle(reason))) => {
                    return FrameOutcome::Reply(err_ctx("bad_bundle", reason, Some("auth"), None, None, None));
                }
                Ok(Err(_)) => return FrameOutcome::Reply(err("internal", "认证提交失败")),
                Err(e) => return FrameOutcome::Reply(err("internal", e)),
            };
            mark_authed(state, ctx, &fpr, &outcome.device_id, sink);
            if outcome.device_created {
                state.broadcast_devices_changed(&fpr, outcome.device_count, Some(ctx.conn_id));
            }
            let ((push_enabled, push_kind), queue_stats) = {
                let db = state.0.db.lock().unwrap();
                let push_info = if outcome.device_id.is_empty() {
                    (false, None)
                } else {
                    match db.device_get(&fpr, &outcome.device_id).ok().flatten() {
                        Some(d) if !d.push_url.is_empty() => (
                            true,
                            Some(if d.push_kind.is_empty() { "webhook".to_string() } else { d.push_kind }),
                        ),
                        _ => (false, None),
                    }
                };
                let (cnt, bytes) = db.queue_usage(&fpr, &outcome.device_id).unwrap_or((outcome.queued, 0));
                (
                    push_info,
                    QueueStatsSummary {
                        count: cnt,
                        max_count: state.0.config.queue_max.max(0) as usize,
                        bytes,
                        max_bytes: state.0.config.max_queue_bytes_per_recipient,
                    },
                )
            };
            FrameOutcome::ReplyWithFlush(ServerFrame::AuthOk {
                token,
                queued: outcome.queued,
                discoverable: outcome.discoverable,
                directory_enabled: state.0.config.allow_directory,
                device_sync_enabled: true,
                push_wakeup_enabled: true,
                push_enabled,
                push_kind,
                blob_bypass_enabled: state.0.config.blob_enabled,
                blob_max_bytes: state.effective_blob_max_bytes(),
                queue_stats,
                device_id: outcome.device_id,
                device_count: outcome.device_count,
                bundle_gen: outcome.bundle_meta.as_ref().map(|m| m.generation),
                bundle_hash: outcome.bundle_meta.map(|m| m.hash),
            })
        }
        ClientFrame::UpdateBundle { bundle } => {
            let Some(fpr) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err("not_authed", "请先认证"));
            };
            let trimmed = bundle.trim();
            if trimmed.is_empty() {
                return FrameOutcome::Reply(err_ctx("bad_bundle", "缺少密钥束内容", Some("update_bundle"), None, None, None));
            }
            let incoming_meta = match validate_incoming_bundle_for_verifier(state.0.verifier, trimmed, &fpr) {
                Ok(m) => m,
                Err(e) => return FrameOutcome::Reply(err_ctx("bad_bundle", e, Some("update_bundle"), None, None, None)),
            };
            let update_res = {
                let db = state.0.db.lock().unwrap();
                db.account_update_bundle_monotonic(&fpr, trimmed, &incoming_meta)
            };
            match update_res {
                Ok(Ok(meta)) => FrameOutcome::Reply(ServerFrame::BundleOk {
                    generation: meta.generation,
                    hash: meta.hash,
                }),
                Ok(Err(reason)) => FrameOutcome::Reply(err_ctx(
                    "bad_bundle",
                    reason,
                    Some("update_bundle"),
                    None,
                    None,
                    None,
                )),
                Err(e) => FrameOutcome::Reply(err("internal", e)),
            }
        }
        ClientFrame::Resume { token, discoverable, device_id, device_name } => {
            if ctx.authed_fpr.is_some() {
                return FrameOutcome::Reply(err_ctx(
                    "already_authed",
                    "当前连接已完成认证，禁止重复握手",
                    Some("resume"),
                    None,
                    None,
                    None,
                ));
            }
            let requested_dev_id = match device_id.as_deref() {
                None => String::new(),
                Some(d) if is_valid_device_id(d) => d.to_string(),
                Some(_) => return FrameOutcome::Reply(err_ctx("bad_frame", "device_id 须为 8–64 位字母、数字、下划线或连字符", Some("resume"), None, None, None)),
            };
            let parsed_dev_name = device_name.as_deref().map(sanitize_device_name).unwrap_or_default();
            let token_hash = sha256_hex(token.as_bytes());
            let lookup = {
                let db = state.0.db.lock().unwrap();
                match db.session_get(&token_hash) {
                    Ok(Some((fpr, sess_dev_id))) => match db.account_get(&fpr) {
                        Ok(Some(stored_key)) => Ok(Some((fpr, sess_dev_id, Some(stored_key)))),
                        Ok(None) => Ok(Some((fpr, sess_dev_id, None))),
                        Err(e) => Err(e),
                    },
                    Ok(None) => Ok(None),
                    Err(e) => Err(e),
                }
            };
            match lookup {
                Ok(Some((fpr, sess_dev_id, Some(stored_key)))) => {
                    if state.0.verifier == Verifier::Pgp {
                        match auth::validate_public_key_active(&stored_key) {
                            Ok(key_fpr) if key_fpr == fpr => {}
                            Ok(_) => {
                                let db = state.0.db.lock().unwrap();
                                let _ = db.session_delete(&token_hash);
                                let _ = db.session_delete_for_fpr(&fpr);
                                return FrameOutcome::Reply(err(
                                    "bad_token",
                                    "存储公钥与会话指纹不匹配，请重新认证",
                                ));
                            }
                            Err(reason) => {
                                let db = state.0.db.lock().unwrap();
                                let _ = db.session_delete(&token_hash);
                                let _ = db.session_delete_for_fpr(&fpr);
                                return FrameOutcome::Reply(err("bad_token", reason));
                            }
                        }
                    }
                    let commit_res = {
                        let db = state.0.db.lock().unwrap();
                        db.resume_commit_atomic(
                            &token_hash,
                            &fpr,
                            &sess_dev_id,
                            &requested_dev_id,
                            &parsed_dev_name,
                            discoverable,
                            MAX_DEVICES_PER_ACCOUNT,
                        )
                    };
                    let outcome = match commit_res {
                        Ok(Ok(o)) => o,
                        Ok(Err(store::AuthCommitError::TooManyDevices)) => {
                            return FrameOutcome::Reply(err_ctx(
                                "too_many_devices",
                                format!("当前账号已登记设备数量达到上限（最多 {MAX_DEVICES_PER_ACCOUNT} 台），请先在设置中移除旧设备"),
                                Some("resume"),
                                None,
                                None,
                                None,
                            ));
                        }
                        Ok(Err(store::AuthCommitError::BadToken(reason))) => {
                            return FrameOutcome::Reply(err("bad_token", reason));
                        }
                        Ok(Err(_)) => return FrameOutcome::Reply(err("internal", "会话恢复失败")),
                        Err(e) => return FrameOutcome::Reply(err("internal", e)),
                    };
                    mark_authed(state, ctx, &fpr, &outcome.device_id, sink);
                    if outcome.device_created {
                        state.broadcast_devices_changed(&fpr, outcome.device_count, Some(ctx.conn_id));
                    }
                    let ((push_enabled, push_kind), queue_stats) = {
                        let db = state.0.db.lock().unwrap();
                        let push_info = if outcome.device_id.is_empty() {
                            (false, None)
                        } else {
                            match db.device_get(&fpr, &outcome.device_id).ok().flatten() {
                                Some(d) if !d.push_url.is_empty() => (
                                    true,
                                    Some(if d.push_kind.is_empty() { "webhook".to_string() } else { d.push_kind }),
                                ),
                                _ => (false, None),
                            }
                        };
                        let (cnt, bytes) = db.queue_usage(&fpr, &outcome.device_id).unwrap_or((outcome.queued, 0));
                        (
                            push_info,
                            QueueStatsSummary {
                                count: cnt,
                                max_count: state.0.config.queue_max.max(0) as usize,
                                bytes,
                                max_bytes: state.0.config.max_queue_bytes_per_recipient,
                            },
                        )
                    };
                    FrameOutcome::ReplyWithFlush(ServerFrame::AuthOk {
                        token,
                        queued: outcome.queued,
                        discoverable: outcome.discoverable,
                        directory_enabled: state.0.config.allow_directory,
                        device_sync_enabled: true,
                        push_wakeup_enabled: true,
                        push_enabled,
                        push_kind,
                        blob_bypass_enabled: state.0.config.blob_enabled,
                        blob_max_bytes: state.effective_blob_max_bytes(),
                        queue_stats,
                        device_id: outcome.device_id,
                        device_count: outcome.device_count,
                        bundle_gen: outcome.bundle_meta.as_ref().map(|m| m.generation),
                        bundle_hash: outcome.bundle_meta.map(|m| m.hash),
                    })
                }
                Ok(Some((fpr, _, None))) => {
                    let db = state.0.db.lock().unwrap();
                    let _ = db.session_delete(&token_hash);
                    let _ = db.session_delete_for_fpr(&fpr);
                    FrameOutcome::Reply(err("bad_token", "会话关联账号不存在，请重新认证"))
                }
                Ok(None) => FrameOutcome::Reply(err("bad_token", "会话已失效，请重新认证")),
                Err(e) => FrameOutcome::Reply(err("internal", e)),
            }
        }
        ClientFrame::Send { to, msg_id, blocks } => {
            let Some(from) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err("not_authed", "请先认证"));
            };
            if blocks.is_empty() || blocks.len() > state.0.config.max_blocks {
                return FrameOutcome::Reply(err_ctx(
                    "bad_blocks",
                    format!("密文块数量须在 1–{} 之间", state.0.config.max_blocks),
                    Some("send"),
                    Some(&msg_id),
                    None,
                    None,
                ));
            }
            if blocks.iter().any(|b| b.len() > state.0.config.max_block_bytes) {
                return FrameOutcome::Reply(err_ctx(
                    "bad_blocks",
                    "单个密文块过大",
                    Some("send"),
                    Some(&msg_id),
                    None,
                    None,
                ));
            }
            let to_raw = to.trim().to_lowercase();
            let is_group = to_raw.starts_with("g_");
            let to_norm = if is_group {
                to_raw.clone()
            } else {
                store::normalize_fpr(&to_raw)
            };
            if !is_group && to_norm.len() != 40 && to_norm.len() != 64 {
                return FrameOutcome::Reply(err_ctx(
                    "bad_target",
                    "目标指纹格式错误",
                    Some("send"),
                    Some(&msg_id),
                    Some(&to_norm),
                    None,
                ));
            }

            let group_members: Option<Vec<String>> = if is_group {
                let db = state.0.db.lock().unwrap();
                match db.group_get(&to_norm) {
                    Ok(Some((_, _))) => match db.group_members(&to_norm) {
                        Ok(m) if m.contains(&from) => Some(m),
                        Ok(_) => {
                            return FrameOutcome::Reply(err_ctx(
                                "not_member",
                                "你不是群成员",
                                Some("send"),
                                Some(&msg_id),
                                Some(&to_norm),
                                None,
                            ))
                        }
                        Err(e) => return FrameOutcome::Reply(err("internal", e)),
                    },
                    Ok(None) => {
                        return FrameOutcome::Reply(err_ctx(
                            "unknown_group",
                            "群组不存在",
                            Some("send"),
                            Some(&msg_id),
                            Some(&to_norm),
                            None,
                        ))
                    }
                    Err(e) => return FrameOutcome::Reply(err("internal", e)),
                }
            } else {
                None
            };

            // 校验目标账号存在（DM）
            if !is_group {
                let exists = {
                    let db = state.0.db.lock().unwrap();
                    db.account_get(&to_norm)
                };
                match exists {
                    Ok(Some(_)) => {}
                    Ok(None) => return FrameOutcome::Reply(err_ctx("target_unknown_account", "对方未在此服务器注册", Some("send"), Some(&msg_id), Some(&to_norm), None)),
                    Err(e) => return FrameOutcome::Reply(err("internal", e)),
                }
            }

            let recipients: Vec<String> = match &group_members {
                Some(members) => members.iter().filter(|m| *m != &from).cloned().collect(),
                None => vec![to_norm.clone()],
            };

            // 按收件人解析全部目标设备槽并原子批量入队（单设备满队即整批回滚，确保一致性）
            let blocks_json = serde_json::to_string(&blocks).unwrap_or_default();
            let mut items: Vec<store::QueuePushItem> = Vec::new();
            {
                let db = state.0.db.lock().unwrap();
                for recipient in &recipients {
                    let reg_devices = db.device_list(recipient).unwrap_or_default();
                    let has_legacy = state.has_online_legacy(recipient);
                    let target_devices: Vec<String> = if reg_devices.is_empty() {
                        vec![String::new()]
                    } else {
                        let mut v: Vec<String> = reg_devices.into_iter().map(|d| d.device_id).collect();
                        if has_legacy {
                            v.push(String::new());
                        }
                        v
                    };
                    for dev_id in target_devices {
                        items.push(store::QueuePushItem {
                            to_fpr: recipient.clone(),
                            to_device_id: dev_id,
                            from_fpr: from.clone(),
                            from_device_id: ctx.device_id.clone(),
                            group_id: group_members.as_ref().map(|_| to_norm.clone()),
                            msg_id: msg_id.clone(),
                            blocks_json: blocks_json.clone(),
                            kind: "msg".into(),
                        });
                    }
                }
            }
            let pushed_res = {
                let db = state.0.db.lock().unwrap();
                db.queue_push_batch_atomic(
                    &items,
                    state.0.config.queue_max,
                    state.0.config.max_queue_bytes_per_recipient,
                    state.0.config.queue_ttl_secs,
                    true,
                )
            };
            let pushed_rows = match pushed_res {
                Ok(Ok(rows)) => rows,
                Ok(Err((_full_fpr, _full_dev))) => {
                    return FrameOutcome::Reply(err_ctx(
                        "queue_full",
                        "对方离线消息队列已满",
                        Some("send"),
                        Some(&msg_id),
                        Some(&to_norm),
                        None,
                    ));
                }
                Err(_) => return FrameOutcome::Reply(err("internal", "队列持久化失败")),
            };

            let mut live_by_recipient: HashMap<String, bool> = recipients
                .iter()
                .map(|r| (r.clone(), false))
                .collect();
            for pushed in &pushed_rows {
                let msg = ServerFrame::Message {
                    from: from.clone(),
                    group_id: group_members.as_ref().map(|_| to_norm.clone()),
                    msg_id: msg_id.clone(),
                    blocks: blocks.clone(),
                    queue_id: Some(pushed.id),
                    created_at: (pushed.created_at > 0).then_some(pushed.created_at),
                };
                if state.deliver_live_message(&pushed.to_fpr, &pushed.to_device_id, pushed.id, msg) {
                    live_by_recipient.insert(pushed.to_fpr.clone(), true);
                } else if !pushed.to_device_id.is_empty() && !pushed.duplicate {
                    // 仅在真实 "msg" 首次离线入队且目标设备未在线收件时，按 15s 原子冷却触发零明文唤醒推送
                    let wakeup = {
                        let db = state.0.db.lock().unwrap();
                        db.device_claim_push_wakeup(
                            &pushed.to_fpr,
                            &pushed.to_device_id,
                            push::PUSH_COOLDOWN_MS,
                        )
                        .ok()
                        .flatten()
                    };
                    if let Some((push_url, push_kind_str)) = wakeup {
                        let kind = push::PushKind::parse_optional(Some(&push_kind_str))
                            .unwrap_or(push::PushKind::Webhook);
                        if let Ok(handle) = tokio::runtime::Handle::try_current() {
                            let state_for_push = state.clone();
                            let target_fpr = pushed.to_fpr.clone();
                            let target_dev = pushed.to_device_id.clone();
                            handle.spawn(async move {
                                let outcome =
                                    push::dispatch_zero_plaintext_wakeup_detailed(push_url.clone(), kind)
                                        .await;
                                if outcome == push::PushDispatchOutcome::Gone {
                                    let db = state_for_push.0.db.lock().unwrap();
                                    let _ = db.device_clear_push_if_url_matches(
                                        &target_fpr,
                                        &target_dev,
                                        &push_url,
                                        Some(push_kind_str.as_str()),
                                    );
                                }
                            });
                        }
                    }
                }
            }
            let unreached: HashSet<String> = live_by_recipient
                .into_iter()
                .filter_map(|(r, ok)| if ok { None } else { Some(r) })
                .collect();
            let any_queued = !unreached.is_empty();
            if any_queued {
                let notify_ids: Vec<i64> = pushed_rows
                    .iter()
                    .filter(|r| unreached.contains(&r.to_fpr))
                    .map(|r| r.id)
                    .collect();
                let db = state.0.db.lock().unwrap();
                let _ = db.queue_mark_notify_sender(&notify_ids);
            }
            FrameOutcome::Reply(ServerFrame::SentAck {
                msg_id,
                to: to_norm,
                queued: any_queued,
            })
        }
        ClientFrame::SyncSend { msg_id, blocks, target_device_id } => {
            let Some(from) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err_sync("not_authed", "请先认证", Some(&msg_id), None));
            };
            if ctx.device_id.is_empty() {
                return FrameOutcome::Reply(err_sync(
                    "device_required",
                    "当前会话未绑定设备 ID，无法发送多端同步帧",
                    Some(&msg_id),
                    None,
                ));
            }
            let msg_id = msg_id.trim().to_string();
            if msg_id.is_empty() || msg_id.len() > MAX_MSG_ID_LEN {
                return FrameOutcome::Reply(err_sync("bad_msg_id", "消息 ID 格式无效", None, None));
            }
            if blocks.is_empty() || blocks.len() > state.0.config.max_blocks {
                return FrameOutcome::Reply(err_sync(
                    "bad_blocks",
                    format!("密文块数量须在 1–{} 之间", state.0.config.max_blocks),
                    Some(&msg_id),
                    None,
                ));
            }
            if blocks.iter().any(|b| b.len() > state.0.config.max_block_bytes) {
                return FrameOutcome::Reply(err_sync("bad_blocks", "单个密文块过大", Some(&msg_id), None));
            }
            let targets: Vec<String> = if let Some(ref target_id) = target_device_id {
                if !is_valid_device_id(target_id) {
                    return FrameOutcome::Reply(err_sync(
                        "bad_frame",
                        "target_device_id 格式无效",
                        Some(&msg_id),
                        Some(target_id),
                    ));
                }
                if target_id == &ctx.device_id {
                    return FrameOutcome::Reply(err_sync(
                        "bad_target",
                        "不能向当前设备自身发送同步帧",
                        Some(&msg_id),
                        Some(target_id),
                    ));
                }
                let exists = {
                    let db = state.0.db.lock().unwrap();
                    db.device_get(&from, target_id).ok().flatten().is_some()
                };
                if !exists {
                    return FrameOutcome::Reply(err_sync(
                        "unknown_device",
                        "目标设备不存在或已被移除",
                        Some(&msg_id),
                        Some(target_id),
                    ));
                }
                vec![target_id.clone()]
            } else {
                let db = state.0.db.lock().unwrap();
                db.device_list(&from)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|d| d.device_id)
                    .filter(|d| d != &ctx.device_id)
                    .collect()
            };
            if targets.is_empty() {
                return FrameOutcome::Reply(ServerFrame::SyncAck {
                    msg_id,
                    delivered: 0,
                    queued: 0,
                });
            }
            let blocks_json = serde_json::to_string(&blocks).unwrap_or_default();
            let items: Vec<store::QueuePushItem> = targets
                .into_iter()
                .map(|dev_id| store::QueuePushItem {
                    to_fpr: from.clone(),
                    to_device_id: dev_id,
                    from_fpr: from.clone(),
                    from_device_id: ctx.device_id.clone(),
                    group_id: None,
                    msg_id: msg_id.clone(),
                    blocks_json: blocks_json.clone(),
                    kind: "sync".into(),
                })
                .collect();
            let allow_partial = target_device_id.is_none() && items.len() >= 2;
            let pushed_res = {
                let db = state.0.db.lock().unwrap();
                db.queue_push_batch_atomic(
                    &items,
                    state.0.config.queue_max,
                    state.0.config.max_queue_bytes_per_recipient,
                    state.0.config.queue_ttl_secs,
                    allow_partial,
                )
            };
            let pushed_rows = match pushed_res {
                Ok(Ok(rows)) => rows,
                Ok(Err((_f, full_dev))) => {
                    return FrameOutcome::Reply(err_sync(
                        "queue_full",
                        "目标设备同步队列已满",
                        Some(&msg_id),
                        Some(&full_dev),
                    ));
                }
                Err(_) => return FrameOutcome::Reply(err_sync("internal", "队列持久化失败", Some(&msg_id), None)),
            };
            let mut delivered = 0usize;
            let mut queued = 0usize;
            for pushed in pushed_rows {
                let frame = ServerFrame::SyncMessage {
                    from_device_id: ctx.device_id.clone(),
                    msg_id: msg_id.clone(),
                    blocks: blocks.clone(),
                    queue_id: Some(pushed.id),
                };
                if state.deliver_live_message(&from, &pushed.to_device_id, pushed.id, frame) {
                    delivered += 1;
                } else {
                    queued += 1;
                }
            }
            FrameOutcome::Reply(ServerFrame::SyncAck {
                msg_id,
                delivered,
                queued,
            })
        }
        ClientFrame::GroupCreate { name, members } => {
            let Some(from) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err("not_authed", "请先认证"));
            };
            let name = name.trim().to_string();
            if name.is_empty() || name.chars().count() > 64 {
                return FrameOutcome::Reply(err("bad_name", "群名长度须为 1–64"));
            }
            if members.len() + 1 > state.0.config.max_group_members {
                return FrameOutcome::Reply(err("too_many_members", "成员数量超出上限"));
            }
            let mut all: Vec<String> = std::iter::once(from.clone())
                .chain(members.iter().map(|f| store::normalize_fpr(f)))
                .collect();
            all.sort();
            all.dedup();
            // 全部成员必须已注册
            {
                let db = state.0.db.lock().unwrap();
                for m in &all {
                    if matches!(db.account_get(m), Ok(None) | Err(_)) {
                        return FrameOutcome::Reply(err_ctx("target_unknown_account", format!("{m} 未在此服务器注册"), Some("group_create"), None, Some(m), None));
                    }
                }
            }
            let group_id = format!("g_{}", hex::encode({
                let mut buf = [0u8; 6];
                rand::thread_rng().fill_bytes(&mut buf);
                buf
            }));
            {
                let db = state.0.db.lock().unwrap();
                if let Err(e) = db.group_create(&group_id, &name, &from, &all) {
                    return FrameOutcome::Reply(err("internal", e));
                }
            }
            let frame = ServerFrame::GroupState {
                group_id: group_id.clone(),
                name,
                creator: from.clone(),
                members: all.clone(),
            };
            state.broadcast_group(&all, None, frame.clone());
            FrameOutcome::None
        }
        ClientFrame::GroupAdd { group_id, fpr } => {
            let Some(from) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err("not_authed", "请先认证"));
            };
            let group_id = group_id.trim().to_lowercase();
            let new_member = store::normalize_fpr(&fpr);
            let (name, creator) = {
                let db = state.0.db.lock().unwrap();
                match db.group_get(&group_id) {
                    Ok(Some((name, creator))) => match db.group_members(&group_id) {
                        Ok(members) if members.contains(&from) => (name, creator),
                        Ok(_) => return FrameOutcome::Reply(err("not_member", "你不是群成员")),
                        Err(e) => return FrameOutcome::Reply(err("internal", e)),
                    },
                    Ok(None) => return FrameOutcome::Reply(err("unknown_group", "群组不存在")),
                    Err(e) => return FrameOutcome::Reply(err("internal", e)),
                }
            };
            let members = {
                let db = state.0.db.lock().unwrap();
                match db.account_get(&new_member) {
                    Ok(Some(_)) => {}
                    _ => {
                        return FrameOutcome::Reply(err_ctx(
                            "target_unknown_account",
                            "对方未在此服务器注册",
                            Some("group_add"),
                            None,
                            Some(&new_member),
                            Some(&group_id),
                        ));
                    }
                }
                match db.group_member_add_bounded(
                    &group_id,
                    &new_member,
                    state.0.config.max_group_members,
                ) {
                    Ok(Ok(next)) => next,
                    Ok(Err("too_many_members")) => {
                        return FrameOutcome::Reply(err_ctx(
                            "too_many_members",
                            "成员数量超出上限",
                            Some("group_add"),
                            None,
                            Some(&new_member),
                            Some(&group_id),
                        ));
                    }
                    Ok(Err(code)) => return FrameOutcome::Reply(err(code, "无法添加群成员")),
                    Err(e) => return FrameOutcome::Reply(err("internal", e)),
                }
            };
            let frame = ServerFrame::GroupState { group_id, name, creator, members: members.clone() };
            state.broadcast_group(&members, None, frame);
            FrameOutcome::None
        }
        ClientFrame::GroupLeave { group_id } => {
            let Some(from) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err("not_authed", "请先认证"));
            };
            let group_id = group_id.trim().to_lowercase();
            let (name, creator, mut members) = {
                let db = state.0.db.lock().unwrap();
                match db.group_get(&group_id) {
                    Ok(Some((name, creator))) => match db.group_members(&group_id) {
                        Ok(members) if members.contains(&from) => (name, creator, members),
                        Ok(_) => return FrameOutcome::Reply(err("not_member", "你不是群成员")),
                        Err(e) => return FrameOutcome::Reply(err("internal", e)),
                    },
                    Ok(None) => return FrameOutcome::Reply(err("unknown_group", "群组不存在")),
                    Err(e) => return FrameOutcome::Reply(err("internal", e)),
                }
            };
            {
                let db = state.0.db.lock().unwrap();
                if let Err(e) = db.group_member_remove(&group_id, &from) {
                    return FrameOutcome::Reply(err("internal", e));
                }
            }
            members.retain(|m| m != &from);
            let frame = ServerFrame::GroupState { group_id, name, creator, members: members.clone() };
            // 离开者也会收到最终状态（前端据此关闭会话）
            state.broadcast_group(&members, None, frame.clone());
            state.route(&from, Outbound::Frame(frame));
            FrameOutcome::None
        }
        ClientFrame::Presence { fprs } => {
            let Some(_) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err("not_authed", "请先认证"));
            };
            let online: Vec<String> = {
                let sessions = state.0.sessions.lock().unwrap();
                let online_fprs: HashSet<&str> = sessions.keys().map(|(f, _)| f.as_str()).collect();
                fprs.iter()
                    .map(|f| store::normalize_fpr(f))
                    .filter(|f| online_fprs.contains(f.as_str()))
                    .collect()
            };
            FrameOutcome::Reply(ServerFrame::Presence { online })
        }
        ClientFrame::KeyLookup { fingerprint } => {
            let fpr = store::normalize_fpr(&fingerprint);
            let key = {
                let db = state.0.db.lock().unwrap();
                db.account_get_full(&fpr)
            };
            match key {
                Ok(Some((public_key, bundle))) => FrameOutcome::Reply(ServerFrame::Key { fingerprint: fpr, public_key: Some(public_key), bundle }),
                Ok(None) => FrameOutcome::Reply(ServerFrame::Key { fingerprint: fpr, public_key: None, bundle: None }),
                Err(e) => FrameOutcome::Reply(err("internal", e)),
            }
        }
        ClientFrame::SetDiscoverable { discoverable } => {
            let Some(from) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err("not_authed", "请先认证"));
            };
            let updated = {
                let db = state.0.db.lock().unwrap();
                db.account_set_discoverable(&from, discoverable)
            };
            match updated {
                Ok(true) => FrameOutcome::Reply(ServerFrame::VisibilityOk { discoverable }),
                Ok(false) => FrameOutcome::Reply(err_ctx(
                    "unknown_account",
                    "账号不存在",
                    Some("set_discoverable"),
                    None,
                    None,
                    None,
                )),
                Err(e) => FrameOutcome::Reply(err("internal", e)),
            }
        }
        ClientFrame::DirectoryList { req_id, query, limit, offset } => {
            if let Some(ref r) = req_id {
                if r.chars().count() > 64 {
                    return FrameOutcome::Reply(err_ctx(
                        "bad_frame",
                        "req_id 格式无效",
                        Some("directory_list"),
                        None,
                        None,
                        None,
                    ));
                }
            }
            let safe_req_id = req_id.as_deref();
            let Some(from) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err_ctx_req(
                    "not_authed",
                    "请先认证",
                    Some("directory_list"),
                    safe_req_id,
                    None,
                    None,
                    None,
                ));
            };
            if let Some(ref q) = query {
                if q.chars().count() > 128 {
                    return FrameOutcome::Reply(err_ctx_req(
                        "bad_frame",
                        "query 格式无效",
                        Some("directory_list"),
                        safe_req_id,
                        None,
                        None,
                        None,
                    ));
                }
            }
            if !state.0.config.allow_directory {
                return FrameOutcome::Reply(ServerFrame::Directory {
                    req_id,
                    enabled: false,
                    members: Vec::new(),
                    total: 0,
                    has_more: false,
                });
            }
            let norm_query = query.as_deref().unwrap_or("").trim().to_lowercase();
            let cap = limit.unwrap_or(50).clamp(1, 100) as usize;
            let start = offset.unwrap_or(0).max(0) as usize;
            let online_set: HashSet<String> = {
                let sessions = state.0.sessions.lock().unwrap();
                sessions.keys().map(|(f, _)| f.clone()).collect()
            };
            let rows = {
                let db = state.0.db.lock().unwrap();
                match db.account_list_discoverable() {
                    Ok(r) => r,
                    Err(e) => {
                        return FrameOutcome::Reply(err_ctx_req(
                            "internal",
                            e,
                            Some("directory_list"),
                            safe_req_id,
                            None,
                            None,
                            None,
                        ));
                    }
                }
            };
            let mut entries: Vec<DirectoryMember> = rows
                .into_iter()
                .filter(|r| r.fingerprint != from)
                .filter_map(|r| {
                    if state.0.verifier == Verifier::Pgp {
                        match auth::validate_public_key_active(&r.public_key) {
                            Ok(derived_fpr) if derived_fpr == r.fingerprint => {}
                            _ => return None,
                        }
                    }
                    let display_name = display_name_from_public_key(&r.public_key, &r.fingerprint);
                    if !norm_query.is_empty()
                        && !display_name.to_lowercase().contains(&norm_query)
                        && !r.fingerprint.contains(&norm_query)
                    {
                        return None;
                    }
                    let online = online_set.contains(&r.fingerprint);
                    Some(DirectoryMember {
                        fingerprint: r.fingerprint,
                        display_name,
                        has_bundle: r.has_bundle,
                        online,
                    })
                })
                .collect();
            entries.sort_by(|a, b| {
                b.online
                    .cmp(&a.online)
                    .then_with(|| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()))
                    .then_with(|| a.fingerprint.cmp(&b.fingerprint))
            });
            let total = entries.len();
            let page: Vec<DirectoryMember> = entries.into_iter().skip(start).take(cap).collect();
            let has_more = start.saturating_add(page.len()) < total;
            FrameOutcome::Reply(ServerFrame::Directory {
                req_id,
                enabled: true,
                members: page,
                total,
                has_more,
            })
        }
        ClientFrame::DeviceList { req_id } => {
            if let Some(ref r) = req_id {
                if r.chars().count() > 64 {
                    return FrameOutcome::Reply(err_ctx("bad_frame", "req_id 格式无效", Some("device_list"), None, None, None));
                }
            }
            let Some(from) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err_ctx_req("not_authed", "请先认证", Some("device_list"), req_id.as_deref(), None, None, None));
            };
            let online_ids = state.online_device_ids(&from);
            let rows = {
                let db = state.0.db.lock().unwrap();
                match db.device_list(&from) {
                    Ok(r) => r,
                    Err(e) => return FrameOutcome::Reply(err_ctx_req("internal", e, Some("device_list"), req_id.as_deref(), None, None, None)),
                }
            };
            let mut devices: Vec<DeviceSummary> = rows
                .into_iter()
                .map(|d| {
                    let is_current = !ctx.device_id.is_empty() && d.device_id == ctx.device_id;
                    let online = online_ids.contains(&d.device_id);
                    DeviceSummary {
                        device_id: d.device_id,
                        device_name: d.device_name,
                        online,
                        created_at: d.created_at,
                        last_seen_at: d.last_seen_at,
                        is_current,
                    }
                })
                .collect();
            devices.sort_by(|a, b| {
                b.is_current
                    .cmp(&a.is_current)
                    .then_with(|| b.online.cmp(&a.online))
                    .then_with(|| b.last_seen_at.cmp(&a.last_seen_at))
                    .then_with(|| a.device_id.cmp(&b.device_id))
            });
            FrameOutcome::Reply(ServerFrame::Devices { req_id, devices })
        }
        ClientFrame::DeviceRename { req_id, device_id, device_name } => {
            if let Some(ref r) = req_id {
                if r.chars().count() > 64 {
                    return FrameOutcome::Reply(err_ctx("bad_frame", "req_id 格式无效", Some("device_rename"), None, None, None));
                }
            }
            let Some(from) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err_ctx_req("not_authed", "请先认证", Some("device_rename"), req_id.as_deref(), None, None, None));
            };
            let target_id = match device_id {
                Some(id) => {
                    if !is_valid_device_id(&id) {
                        return FrameOutcome::Reply(err_ctx_req("bad_frame", "device_id 格式无效", Some("device_rename"), req_id.as_deref(), None, None, None));
                    }
                    id
                }
                None => ctx.device_id.clone(),
            };
            if target_id.is_empty() {
                return FrameOutcome::Reply(err_ctx_req("device_required", "当前会话未绑定设备 ID", Some("device_rename"), req_id.as_deref(), None, None, None));
            }
            let clean_name = sanitize_device_name(&device_name);
            let ok = {
                let db = state.0.db.lock().unwrap();
                match db.device_rename(&from, &target_id, &clean_name) {
                    Ok(v) => v,
                    Err(e) => return FrameOutcome::Reply(err_ctx_req("internal", e, Some("device_rename"), req_id.as_deref(), None, None, None)),
                }
            };
            if !ok {
                return FrameOutcome::Reply(err_ctx_req("unknown_device", "目标设备不存在", Some("device_rename"), req_id.as_deref(), None, None, None));
            }
            FrameOutcome::Reply(ServerFrame::DeviceOk {
                req_id,
                op: "device_rename".into(),
                device_id: target_id,
                device_name: Some(clean_name),
                device_count: None,
            })
        }
        ClientFrame::DeviceRevoke { req_id, device_id } => {
            if let Some(ref r) = req_id {
                if r.chars().count() > 64 {
                    return FrameOutcome::Reply(err_ctx("bad_frame", "req_id 格式无效", Some("device_revoke"), None, None, None));
                }
            }
            let Some(from) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err_ctx_req("not_authed", "请先认证", Some("device_revoke"), req_id.as_deref(), None, None, None));
            };
            if !is_valid_device_id(&device_id) {
                return FrameOutcome::Reply(err_ctx_req("bad_frame", "device_id 格式无效", Some("device_revoke"), req_id.as_deref(), None, None, None));
            }
            if !ctx.device_id.is_empty() && device_id == ctx.device_id {
                return FrameOutcome::Reply(err_ctx_req("cannot_revoke_self", "不能移除当前正在使用的设备", Some("device_revoke"), req_id.as_deref(), None, None, None));
            }
            let (ok, device_count) = {
                let db = state.0.db.lock().unwrap();
                match db.device_revoke_atomic(&from, &device_id) {
                    Ok(v) => v,
                    Err(e) => return FrameOutcome::Reply(err_ctx_req("internal", e, Some("device_revoke"), req_id.as_deref(), None, None, None)),
                }
            };
            if !ok {
                return FrameOutcome::Reply(err_ctx_req("unknown_device", "目标设备不存在或已被移除", Some("device_revoke"), req_id.as_deref(), None, None, None));
            }
            state.disconnect_device_sockets(&from, &device_id);
            state.broadcast_devices_changed(&from, device_count, Some(ctx.conn_id));
            FrameOutcome::Reply(ServerFrame::DeviceOk {
                req_id,
                op: "device_revoke".into(),
                device_id,
                device_name: None,
                device_count: Some(device_count),
            })
        }
        ClientFrame::SetPushWebhook { req_id, url, kind } => {
            if let Some(ref r) = req_id {
                if r.chars().count() > 64 {
                    return FrameOutcome::Reply(err_ctx(
                        "bad_frame",
                        "req_id 格式无效",
                        Some("set_push_webhook"),
                        None,
                        None,
                        None,
                    ));
                }
            }
            let Some(from) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err_ctx_req(
                    "not_authed",
                    "请先认证",
                    Some("set_push_webhook"),
                    req_id.as_deref(),
                    None,
                    None,
                    None,
                ));
            };
            if ctx.device_id.is_empty() {
                return FrameOutcome::Reply(err_ctx_req(
                    "device_required",
                    "当前会话未绑定设备 ID，无法配置离线唤醒推送",
                    Some("set_push_webhook"),
                    req_id.as_deref(),
                    None,
                    None,
                    None,
                ));
            }
            let clean_url = url.as_deref().map(str::trim).unwrap_or("");
            if clean_url.is_empty() {
                let updated = {
                    let db = state.0.db.lock().unwrap();
                    match db.device_set_push_webhook(&from, &ctx.device_id, "", "") {
                        Ok(v) => v,
                        Err(e) => {
                            return FrameOutcome::Reply(err_ctx_req(
                                "internal",
                                e,
                                Some("set_push_webhook"),
                                req_id.as_deref(),
                                None,
                                None,
                                None,
                            ));
                        }
                    }
                };
                if !updated {
                    return FrameOutcome::Reply(err_ctx_req(
                        "unknown_device",
                        "当前设备不存在",
                        Some("set_push_webhook"),
                        req_id.as_deref(),
                        None,
                        None,
                        None,
                    ));
                }
                return FrameOutcome::Reply(ServerFrame::PushWebhookOk {
                    req_id,
                    enabled: false,
                    kind: None,
                });
            }
            let parsed_kind = match push::PushKind::parse_optional(kind.as_deref()) {
                Ok(k) => k,
                Err(msg) => {
                    return FrameOutcome::Reply(err_ctx_req(
                        "bad_frame",
                        msg,
                        Some("set_push_webhook"),
                        req_id.as_deref(),
                        None,
                        None,
                        None,
                    ));
                }
            };
            let validated_url = match push::validate_push_webhook_url(clean_url) {
                Ok(u) => u,
                Err(msg) => {
                    return FrameOutcome::Reply(err_ctx_req(
                        "bad_push_url",
                        msg,
                        Some("set_push_webhook"),
                        req_id.as_deref(),
                        None,
                        None,
                        None,
                    ));
                }
            };
            let updated = {
                let db = state.0.db.lock().unwrap();
                match db.device_set_push_webhook(
                    &from,
                    &ctx.device_id,
                    validated_url.as_str(),
                    parsed_kind.as_str(),
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        return FrameOutcome::Reply(err_ctx_req(
                            "internal",
                            e,
                            Some("set_push_webhook"),
                            req_id.as_deref(),
                            None,
                            None,
                            None,
                        ));
                    }
                }
            };
            if !updated {
                return FrameOutcome::Reply(err_ctx_req(
                    "unknown_device",
                    "当前设备不存在",
                    Some("set_push_webhook"),
                    req_id.as_deref(),
                    None,
                    None,
                    None,
                ));
            }
            FrameOutcome::Reply(ServerFrame::PushWebhookOk {
                req_id,
                enabled: true,
                kind: Some(parsed_kind.as_str().to_string()),
            })
        }
        ClientFrame::QueueStats { req_id } => {
            if let Some(ref r) = req_id {
                if r.chars().count() > 64 {
                    return FrameOutcome::Reply(err_ctx(
                        "bad_frame",
                        "req_id 格式无效",
                        Some("queue_stats"),
                        None,
                        None,
                        None,
                    ));
                }
            }
            let Some(from) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err_ctx_req(
                    "not_authed",
                    "请先认证",
                    Some("queue_stats"),
                    req_id.as_deref(),
                    None,
                    None,
                    None,
                ));
            };
            let (count, bytes) = {
                let db = state.0.db.lock().unwrap();
                db.queue_usage(&from, &ctx.device_id).unwrap_or((0, 0))
            };
            FrameOutcome::Reply(ServerFrame::QueueStatsOk {
                req_id,
                count,
                max_count: state.0.config.queue_max.max(0) as usize,
                bytes,
                max_bytes: state.0.config.max_queue_bytes_per_recipient,
                blob_bypass_enabled: state.0.config.blob_enabled,
                blob_max_bytes: state.effective_blob_max_bytes(),
            })
        }
        ClientFrame::Ack { ids } => {
            let Some(from) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err("not_authed", "请先认证"));
            };
            let (deleted, receipts, should_flush) = {
                let mut delivery = ctx.delivery.lock().unwrap();
                let reconciled_freed = reconcile_in_flight_locked(state, &mut delivery, &from, &ctx.device_id);
                let before_len = delivery.in_flight.len();
                for &id in &ids {
                    delivery.in_flight.remove(&id);
                }
                let removed_from_in_flight = before_len.saturating_sub(delivery.in_flight.len());
                let (deleted, receipts) = {
                    let db = state.0.db.lock().unwrap();
                    match db.queue_ack_with_receipts_dev(&from, &ctx.device_id, &ids) {
                        Ok(res) => res,
                        Err(e) => return FrameOutcome::Reply(err("internal", e)),
                    }
                };
                // P1-11: 只要在途窗口未满且存在槽位释放（含过期/已删行回收使 deleted==0）或原有空位，均尝试补填
                let should_flush = delivery.in_flight.len() < QUEUE_PAGE_SIZE
                    && (deleted > 0
                        || removed_from_in_flight > 0
                        || reconciled_freed > 0
                        || before_len < QUEUE_PAGE_SIZE);
                (deleted, receipts, should_flush)
            };
            for receipt in receipts {
                let _ = state.route(
                    &receipt.from_fpr,
                    Outbound::Frame(ServerFrame::Delivered {
                        msg_id: receipt.msg_id,
                        to: receipt.to,
                    }),
                );
            }
            let reply = ServerFrame::AckOk { deleted };
            if should_flush {
                FrameOutcome::ReplyWithFlush(reply)
            } else {
                FrameOutcome::Reply(reply)
            }
        }
    }
}

const MAX_RELAY_SIG_B64_LEN: usize = MAX_RELAY_SIG_BYTES.div_ceil(3) * 4;

fn decode_b64(s: &str) -> Result<Vec<u8>, String> {
    if s.is_empty() {
        return Err("签名 base64 不能为空".to_string());
    }
    if s != s.trim() {
        return Err("签名 base64 不允许包含首尾空白字符".to_string());
    }
    if s.len() > MAX_RELAY_SIG_B64_LEN {
        return Err("签名 base64 长度超过上限".to_string());
    }
    if (s.len() & 3) != 0
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return Err("签名 base64 格式无效或包含非法空白/字符".to_string());
    }
    let bytes =
        pigeon_core::pgp::decode_strict_b64_bounded(s, "签名 base64", MAX_RELAY_SIG_BYTES)
            .map_err(|e| format!("签名 base64 无效: {e}"))?;
    if base64::engine::general_purpose::STANDARD.encode(&bytes) != s {
        return Err("签名 base64 必须为严格规范编码".to_string());
    }
    Ok(bytes)
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn generate_session_token() -> (String, String) {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    let token = hex::encode(buf);
    let token_hash = sha256_hex(token.as_bytes());
    (token, token_hash)
}

/// 登记会话路由（单连接去重并作废挑战 nonce，P1-13）
fn mark_authed(state: &AppState, ctx: &mut ConnCtx, fpr: &str, device_id: &str, sink: &Sink) {
    ctx.nonce.clear();
    ctx.authed_fpr = Some(fpr.to_string());
    ctx.device_id = device_id.to_string();
    {
        let mut delivery = ctx.delivery.lock().unwrap();
        delivery.in_flight.clear();
        delivery.last_flushed_id = 0;
        delivery.ready_for_delivery = false;
    }
    let mut sessions = state.0.sessions.lock().unwrap();
    sessions.retain(|_, list| {
        list.retain(|e| e.conn_id != ctx.conn_id);
        !list.is_empty()
    });
    sessions
        .entry((fpr.to_string(), device_id.to_string()))
        .or_default()
        .push(SessionEntry {
            conn_id: ctx.conn_id,
            sink: sink.clone(),
            delivery: Arc::clone(&ctx.delivery),
        });
}

fn reconcile_in_flight_locked(
    state: &AppState,
    delivery: &mut ConnDeliveryState,
    fpr: &str,
    device_id: &str,
) -> usize {
    if delivery.in_flight.is_empty() {
        return 0;
    }
    let ids: Vec<i64> = delivery.in_flight.iter().copied().collect();
    let live = {
        let db = state.0.db.lock().unwrap();
        match db.queue_existing_ids_dev(fpr, device_id, &ids) {
            Ok(set) => set,
            Err(_) => return 0,
        }
    };
    let before = delivery.in_flight.len();
    delivery.in_flight.retain(|id| live.contains(id));
    before.saturating_sub(delivery.in_flight.len())
}

fn flush_queue_locked(
    state: &AppState,
    delivery: &mut ConnDeliveryState,
    fpr: &str,
    device_id: &str,
    sink: &Sink,
) -> bool {
    reconcile_in_flight_locked(state, delivery, fpr, device_id);
    let free_slots = QUEUE_PAGE_SIZE.saturating_sub(delivery.in_flight.len());
    if free_slots == 0 {
        return true;
    }
    let peeked = {
        let db = state.0.db.lock().unwrap();
        db.queue_peek_after_dev(fpr, device_id, delivery.last_flushed_id, free_slots)
    };
    if let Ok(messages) = peeked {
        for (queue_id, from, from_device_id, group_id, msg_id, blocks_json, kind, created_at) in messages {
            if delivery.in_flight.contains(&queue_id) {
                continue;
            }
            let blocks: Vec<String> = serde_json::from_str(&blocks_json).unwrap_or_default();
            let frame = if kind == "sync" {
                ServerFrame::SyncMessage {
                    from_device_id,
                    msg_id,
                    blocks,
                    queue_id: Some(queue_id),
                }
            } else {
                ServerFrame::Message {
                    from,
                    group_id,
                    msg_id,
                    blocks,
                    queue_id: Some(queue_id),
                    created_at: (created_at > 0).then_some(created_at),
                }
            };
            match sink.try_send(Outbound::Frame(frame)) {
                Ok(()) => {
                    delivery.in_flight.insert(queue_id);
                    if queue_id > delivery.last_flushed_id {
                        delivery.last_flushed_id = queue_id;
                    }
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return false;
                }
            }
        }
    }
    true
}

/// P1-12: 登录/重连成功后在首次队列冲刷前推送所属全部群组的权威 GroupState
async fn push_group_states(state: &AppState, fpr: &str, sink: &Sink) -> bool {
    let groups = {
        let db = state.0.db.lock().unwrap();
        db.groups_for_member(fpr).unwrap_or_default()
    };
    for g in groups {
        let frame = ServerFrame::GroupState {
            group_id: g.group_id,
            name: g.name,
            creator: g.creator,
            members: g.members,
        };
        if sink.send(Outbound::Frame(frame)).await.is_err() {
            return false;
        }
    }
    true
}

/// P0-11 & P1-11: 按目标设备、在途窗口空位与单调游标增量投递队列消息（与实时投递共用同一调度器）
pub async fn flush_queue(state: &AppState, ctx: &mut ConnCtx, fpr: &str, sink: &Sink) -> bool {
    let mut delivery = ctx.delivery.lock().unwrap();
    delivery.ready_for_delivery = true;
    flush_queue_locked(state, &mut delivery, fpr, &ctx.device_id, sink)
}

// ---------- HTTP/WS 服务 ----------

pub struct ServerHandle {
    pub port: u16,
    pub shutdown: tokio::sync::watch::Sender<bool>,
}

const MAX_BLOBS_PER_UPLOADER: usize = 100;
const MAX_BLOB_BYTES_PER_UPLOADER: u64 = 512 * 1024 * 1024;
const BLOB_HTTP_RATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
const BLOB_HTTP_RATE_LIMIT: u32 = 30;
const BLOB_RESERVATION_TTL_MS: i64 = 120_000;
const BLOB_STREAM_CHUNK_BYTES: usize = 64 * 1024;

fn is_valid_blob_id(raw: &str) -> bool {
    raw.len() == 32 && raw.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn ensure_blob_dir(data_dir: &std::path::Path) -> Result<PathBuf, String> {
    let dir = data_dir.join("blobs");
    if let Ok(meta) = std::fs::symlink_metadata(&dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err("blobs 目录路径非法（禁止符号链接）".into());
        }
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建 blobs 目录失败: {e}"))?;
    Ok(dir)
}

fn remove_file_confirmed(path: &std::path::Path) -> bool {
    match std::fs::remove_file(path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

/// RUST-1 & RUST-2: 上传预占与活跃集 RAII 守卫；若请求 Future 被取消/drop（含 rename 瞬间），
/// 先尝试清理残余 `.part`/`.bin` 文件，仅确认磁盘文件已移除后才删除 SQLite 预占行，
/// 否则将索引过期置 0 交由后台 `purge_expired_blobs_on_disk` 重试，杜绝孤立 `.bin` 泄露
struct BlobUploadGuard {
    state: AppState,
    blob_id: String,
    temp_path: Option<PathBuf>,
    final_path: Option<PathBuf>,
    disarmed: bool,
}

impl BlobUploadGuard {
    fn new(state: AppState, blob_id: String) -> Self {
        state.0.active_blob_uploads.lock().unwrap().insert(blob_id.clone());
        Self {
            state,
            blob_id,
            temp_path: None,
            final_path: None,
            disarmed: false,
        }
    }

    fn set_temp_path(&mut self, path: PathBuf) {
        self.temp_path = Some(path);
    }

    fn set_final_path(&mut self, path: PathBuf) {
        self.final_path = Some(path);
    }

    fn disarm(&mut self) {
        if !self.disarmed {
            self.disarmed = true;
            self.state.0.active_blob_uploads.lock().unwrap().remove(&self.blob_id);
        }
    }

    fn spawn_cleanup_task(
        state: AppState,
        blob_id: String,
        temp: Option<std::path::PathBuf>,
        final_p: Option<std::path::PathBuf>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let finish_cleanup = move || {
            let mut disk_clean = true;
            if let Some(p) = temp {
                disk_clean &= remove_file_confirmed(&p);
            }
            if let Some(p) = final_p {
                disk_clean &= remove_file_confirmed(&p);
            }
            {
                let db = state.0.db.lock().unwrap();
                if disk_clean {
                    let _ = db.blob_delete(&blob_id);
                } else {
                    // 磁盘删除暂时失败：保留已过期预占索引供后台定期重试清理，防止孤立 .bin 永留磁盘
                    let _ = db.blob_touch_reservation(&blob_id, 0);
                }
            }
            state.0.active_blob_uploads.lock().unwrap().remove(&blob_id);
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            Some(handle.spawn_blocking(finish_cleanup))
        } else {
            finish_cleanup();
            None
        }
    }

    async fn cleanup_now(&mut self) {
        if self.disarmed {
            return;
        }
        self.disarmed = true;
        // I1: 删盘、SQLite 索引回收与 active_blob_uploads 移除作为一个整体交由独立后台任务执行，
        // 即使当前 HTTP 请求在等待期间被取消，后台任务仍会完成索引与活跃标记收尾，绝不遗留永久锁死 ID。
        let handle = Self::spawn_cleanup_task(
            self.state.clone(),
            self.blob_id.clone(),
            self.temp_path.take(),
            self.final_path.take(),
        );
        if let Some(h) = handle {
            let _ = h.await;
        }
    }
}

impl Drop for BlobUploadGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        self.disarmed = true;
        let _ = Self::spawn_cleanup_task(
            self.state.clone(),
            self.blob_id.clone(),
            self.temp_path.take(),
            self.final_path.take(),
        );
    }
}

async fn purge_expired_blobs_on_disk(state: &AppState) {
    const BATCH: usize = 128;
    const MAX_ROUNDS: usize = 16;
    let dir = state.0.config.data_dir.join("blobs");
    for _ in 0..MAX_ROUNDS {
        let active_snapshot: HashSet<String> = state.0.active_blob_uploads.lock().unwrap().clone();
        let expired: Vec<String> = {
            let db = state.0.db.lock().unwrap();
            db.blob_list_expired(BATCH.saturating_add(active_snapshot.len()))
                .unwrap_or_default()
        }
        .into_iter()
        .filter(|id| !active_snapshot.contains(id))
        .take(BATCH)
        .collect();
        if expired.is_empty() {
            break;
        }
        let batch_len = expired.len();
        let dir_for_io = dir.clone();
        let removable = tokio::task::spawn_blocking(move || -> Vec<String> {
            let mut ok_ids = Vec::with_capacity(expired.len());
            for id in expired {
                if !is_valid_blob_id(&id) {
                    ok_ids.push(id);
                    continue;
                }
                let bin_path = dir_for_io.join(format!("{id}.bin"));
                let part_path = dir_for_io.join(format!("{id}.part"));
                let _ = std::fs::remove_file(&part_path);
                match std::fs::remove_file(&bin_path) {
                    Ok(()) => ok_ids.push(id),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => ok_ids.push(id),
                    Err(_) => {
                        // 磁盘删除失败时保留 SQLite 元数据供后续周期重试，防止孤儿磁盘文件
                    }
                }
            }
            ok_ids
        })
        .await
        .unwrap_or_default();
        if removable.is_empty() {
            break;
        }
        let removed_count = removable.len();
        {
            let db = state.0.db.lock().unwrap();
            for id in removable {
                let _ = db.blob_delete(&id);
            }
        }
        if batch_len < BATCH || removed_count == 0 {
            break;
        }
    }
}

/// 扫描清理过久残余 `.part` 文件以及数据库已无索引记录的孤立 `.bin` 文件（按年龄阈值与活跃上传集双重避让）
async fn sweep_orphan_blob_files(state: &AppState, min_age: std::time::Duration) {
    let data_dir = state.0.config.data_dir.clone();
    let state_clone = state.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let dir = data_dir.join("blobs");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return;
        };
        let now = std::time::SystemTime::now();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            if ext != "part" && ext != "bin" {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if ext == "bin" && !is_valid_blob_id(stem) {
                continue;
            }
            if state_clone.0.active_blob_uploads.lock().unwrap().contains(stem) {
                continue;
            }
            if let Ok(meta) = std::fs::symlink_metadata(&path) {
                if !meta.file_type().is_file() {
                    continue;
                }
                let stale = meta
                    .modified()
                    .ok()
                    .and_then(|m| now.duration_since(m).ok())
                    .is_some_and(|age| age >= min_age);
                if !stale {
                    continue;
                }
                if ext == "part" {
                    if !state_clone.0.active_blob_uploads.lock().unwrap().contains(stem) {
                        let _ = std::fs::remove_file(&path);
                    }
                    continue;
                }
                // `.bin` 对账：仅当 SQLite 明确返回 Ok(None) 且仍不在活跃上传集中时才安全回收孤立文件
                let is_orphan = {
                    let db = state_clone.0.db.lock().unwrap();
                    matches!(db.blob_get(stem), Ok(None))
                };
                if is_orphan && !state_clone.0.active_blob_uploads.lock().unwrap().contains(stem) {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    })
    .await;
}

#[cfg(any(test, feature = "testing"))]
pub async fn reconcile_orphan_blobs_for_test(state: &AppState) {
    sweep_orphan_blob_files(state, std::time::Duration::ZERO).await;
}

fn check_blob_rate_limit(state: &AppState, fpr: &str) -> Result<(), u64> {
    let mut map = state.0.blob_rate.lock().unwrap();
    let now = std::time::Instant::now();
    if let Some(entry) = map.get_mut(fpr) {
        let elapsed = now.duration_since(entry.0);
        if elapsed >= BLOB_HTTP_RATE_WINDOW {
            *entry = (now, 1);
            return Ok(());
        }
        if entry.1 >= BLOB_HTTP_RATE_LIMIT {
            let remaining = BLOB_HTTP_RATE_WINDOW.saturating_sub(elapsed);
            let secs = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
            return Err(secs.max(1));
        }
        entry.1 += 1;
        return Ok(());
    }
    if map.len() >= 2048 {
        map.retain(|_, (ts, _)| now.duration_since(*ts) < BLOB_HTTP_RATE_WINDOW);
        // 硬上限：60s 窗口内若仍达到 2048 活跃账号，淘汰最旧条目，防止无限增长与反复 O(N) 扫描
        if map.len() >= 2048 {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
    }
    map.insert(fpr.to_string(), (now, 1));
    Ok(())
}

fn parse_bearer_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())?
        .trim();
    if raw.len() < 7 || !raw[..6].eq_ignore_ascii_case("bearer") || !raw.as_bytes()[6].is_ascii_whitespace() {
        return None;
    }
    let token = raw[7..].trim();
    if token.is_empty() || token.len() > 256 || token.chars().any(char::is_whitespace) {
        return None;
    }
    Some(token)
}

async fn authenticate_http_bearer(
    headers: &axum::http::HeaderMap,
    state: &AppState,
) -> Result<(String, String), (axum::http::StatusCode, &'static str, String, Option<u64>)> {
    let Some(token) = parse_bearer_token(headers) else {
        return Err((
            axum::http::StatusCode::UNAUTHORIZED,
            "not_authed",
            "缺少有效的 Bearer 会话令牌".to_string(),
            None,
        ));
    };
    let token_hash = sha256_hex(token.as_bytes());
    let (fpr, device_id, stored_key) = {
        let db = state.0.db.lock().unwrap();
        let Some((fpr, device_id)) = db.session_get(&token_hash).ok().flatten() else {
            return Err((
                axum::http::StatusCode::UNAUTHORIZED,
                "bad_token",
                "会话令牌无效或已失效".to_string(),
                None,
            ));
        };
        if !device_id.is_empty() && db.device_get(&fpr, &device_id).ok().flatten().is_none() {
            let _ = db.session_delete(&token_hash);
            return Err((
                axum::http::StatusCode::UNAUTHORIZED,
                "bad_token",
                "关联设备已被移除，请重新认证".to_string(),
                None,
            ));
        }
        let stored_key = db.account_get(&fpr).ok().flatten();
        (fpr, device_id, stored_key)
    };
    // RUST-3 & I7: 先按账号限流再做 CPU 密集型 OpenPGP 公钥校验，并返回 Retry-After 覆盖剩余窗口秒数
    if let Err(retry_after_secs) = check_blob_rate_limit(state, &fpr) {
        return Err((
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "加密大对象请求过于频繁，请稍后再试".to_string(),
            Some(retry_after_secs),
        ));
    }
    let Some(stored_key) = stored_key else {
        let db = state.0.db.lock().unwrap();
        let _ = db.session_delete(&token_hash);
        let _ = db.session_delete_for_fpr(&fpr);
        return Err((
            axum::http::StatusCode::UNAUTHORIZED,
            "bad_token",
            "会话关联账号不存在，请重新认证".to_string(),
            None,
        ));
    };
    // F-02 对齐：在 spawn_blocking 线程池复检 OpenPGP 公钥活性，绝不阻塞 Tokio 异步工作线程
    if state.0.verifier == Verifier::Pgp {
        let validation = tokio::task::spawn_blocking(move || auth::validate_public_key_active(&stored_key))
            .await
            .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string(), None))?;
        match validation {
            Ok(key_fpr) if key_fpr == fpr => {}
            Ok(_) => {
                let db = state.0.db.lock().unwrap();
                let _ = db.session_delete(&token_hash);
                let _ = db.session_delete_for_fpr(&fpr);
                return Err((
                    axum::http::StatusCode::UNAUTHORIZED,
                    "bad_token",
                    "存储公钥与会话指纹不匹配，请重新认证".to_string(),
                    None,
                ));
            }
            Err(reason) => {
                let db = state.0.db.lock().unwrap();
                let _ = db.session_delete(&token_hash);
                let _ = db.session_delete_for_fpr(&fpr);
                return Err((axum::http::StatusCode::UNAUTHORIZED, "bad_token", reason, None));
            }
        }
    }
    Ok((fpr, device_id))
}

fn with_cors_headers(mut resp: axum::response::Response) -> axum::response::Response {
    use axum::http::HeaderValue;
    let h = resp.headers_mut();
    h.insert(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    h.insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    h.insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type"),
    );
    h.insert(
        axum::http::header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("X-Pigeon-Blob-Sha256, Retry-After"),
    );
    resp
}

fn json_cors_response(status: axum::http::StatusCode, body: serde_json::Value) -> axum::response::Response {
    use axum::response::IntoResponse;
    with_cors_headers((status, axum::Json(body)).into_response())
}

fn json_cors_response_with_retry_after(
    status: axum::http::StatusCode,
    body: serde_json::Value,
    retry_after_secs: Option<u64>,
) -> axum::response::Response {
    let mut resp = json_cors_response(status, body);
    if let Some(secs) = retry_after_secs {
        if let Ok(val) = axum::http::HeaderValue::from_str(&secs.max(1).to_string()) {
            resp.headers_mut().insert(axum::http::header::RETRY_AFTER, val);
        }
    }
    resp
}

/// 启动服务（供 main 与集成测试使用；port = 0 表示随机端口）
pub async fn serve(state: AppState, port: u16) -> Result<ServerHandle, String> {
    serve_on(state, std::net::Ipv4Addr::UNSPECIFIED, port).await
}

pub async fn serve_on(
    state: AppState,
    address: std::net::Ipv4Addr,
    port: u16,
) -> Result<ServerHandle, String> {
    use axum::body::Body;
    use axum::extract::ws::WebSocketUpgrade;
    use axum::extract::{DefaultBodyLimit, Path as AxPath, State};
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::Json as AxJson;

    async fn cors_preflight() -> axum::response::Response {
        with_cors_headers(StatusCode::NO_CONTENT.into_response())
    }

    async fn health(State(state): State<AppState>) -> axum::response::Response {
        json_cors_response(
            StatusCode::OK,
            json!({
                "ok": true,
                "server": state.0.config.server_name,
                "protocol": 1,
                "directory_enabled": state.0.config.allow_directory,
                "device_sync_enabled": true,
                "push_wakeup_enabled": true,
                "blob_bypass_enabled": state.0.config.blob_enabled,
                "blob_max_bytes": state.effective_blob_max_bytes(),
                "limits": {
                    "max_blocks": state.0.config.max_blocks,
                    "max_block_bytes": state.0.config.max_block_bytes,
                    "max_group_members": state.0.config.max_group_members,
                    "queue_max": state.0.config.queue_max,
                    "max_queue_bytes_per_recipient": state.0.config.max_queue_bytes_per_recipient,
                }
            }),
        )
    }

    async fn upload_blob(
        State(state): State<AppState>,
        headers: HeaderMap,
        body: Body,
    ) -> axum::response::Response {
        use futures_util::StreamExt;
        use sha2::{Digest, Sha256};

        if !state.0.config.blob_enabled {
            return json_cors_response(
                StatusCode::NOT_IMPLEMENTED,
                json!({ "error": { "code": "blob_disabled", "message": "当前中继已禁用加密大对象旁路" } }),
            );
        }
        let (fpr, _device_id) = match authenticate_http_bearer(&headers, &state).await {
            Ok(v) => v,
            Err((code, err_code, msg, retry_after)) => {
                return json_cors_response_with_retry_after(
                    code,
                    json!({ "error": { "code": err_code, "message": msg } }),
                    retry_after,
                );
            }
        };
        purge_expired_blobs_on_disk(&state).await;

        let max_bytes = (state.0.config.blob_max_bytes as u64).min(state.0.config.blob_max_total_bytes);
        let requested_cl: Option<u64> = match headers.get(axum::http::header::CONTENT_LENGTH) {
            None => None,
            Some(v) => match v.to_str().ok().and_then(|s| s.trim().parse::<u64>().ok()) {
                Some(0) => {
                    return json_cors_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": { "code": "bad_request", "message": "请求体不能为空" } }),
                    );
                }
                Some(cl) if cl > max_bytes => {
                    return json_cors_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        json!({ "error": { "code": "blob_too_large", "message": format!("加密大对象超过上限（{max_bytes} B）") } }),
                    );
                }
                Some(cl) => Some(cl),
                None => {
                    return json_cors_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": { "code": "bad_request", "message": "Content-Length 格式无效" } }),
                    );
                }
            },
        };

        let mut id_raw = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut id_raw);
        let blob_id = hex::encode(id_raw);

        // 在读取请求体前先原子预占配额并武装 Drop 守卫，防止慢上传被清理或客户端断连泄漏配额与 .part
        let allowed_max = {
            let db = state.0.db.lock().unwrap();
            match db.blob_reserve_quota(
                &blob_id,
                &fpr,
                requested_cl,
                max_bytes,
                MAX_BLOBS_PER_UPLOADER,
                MAX_BLOB_BYTES_PER_UPLOADER,
                state.0.config.blob_max_total_bytes,
                BLOB_RESERVATION_TTL_MS,
            ) {
                Ok(Some(budget)) => budget,
                Ok(None) => {
                    return json_cors_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        json!({ "error": { "code": "blob_quota_exceeded", "message": "中继加密大对象暂存配额已满，请稍后再试" } }),
                    );
                }
                Err(e) => {
                    return json_cors_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({ "error": { "code": "internal", "message": format!("预占配额失败: {e}") } }),
                    );
                }
            }
        };
        let mut upload_guard = BlobUploadGuard::new(state.clone(), blob_id.clone());

        let data_dir = state.0.config.data_dir.clone();
        let blob_dir = match tokio::task::spawn_blocking(move || ensure_blob_dir(&data_dir)).await {
            Ok(Ok(d)) => d,
            Ok(Err(msg)) => {
                return json_cors_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": { "code": "internal", "message": msg } }),
                );
            }
            Err(e) => {
                return json_cors_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": { "code": "internal", "message": e.to_string() } }),
                );
            }
        };

        let temp_path = blob_dir.join(format!("{blob_id}.part"));
        upload_guard.set_temp_path(temp_path.clone());
        let final_path = blob_dir.join(format!("{blob_id}.bin"));
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(4);
        let temp_for_disk = temp_path.clone();
        let writer_handle = tokio::task::spawn_blocking(move || -> Result<(), String> {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&temp_for_disk).map_err(|e| e.to_string())?;
            while let Some(chunk) = rx.blocking_recv() {
                f.write_all(&chunk).map_err(|e| e.to_string())?;
            }
            f.flush().map_err(|e| e.to_string())?;
            Ok(())
        });

        let mut stream = body.into_data_stream();
        let mut hasher = Sha256::new();
        let mut total_size: u64 = 0;
        let mut last_touch = std::time::Instant::now();
        let mut stream_err: Option<(StatusCode, &'static str, String)> = None;

        while let Some(item) = stream.next().await {
            match item {
                Ok(chunk) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    total_size = total_size.saturating_add(chunk.len() as u64);
                    if total_size > allowed_max {
                        stream_err = Some((
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "blob_too_large",
                            format!("加密大对象超过上限（{allowed_max} B）"),
                        ));
                        break;
                    }
                    hasher.update(&chunk);
                    if tx.send(chunk.to_vec()).await.is_err() {
                        stream_err = Some((
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal",
                            "写入加密大对象磁盘通道中断".to_string(),
                        ));
                        break;
                    }
                    if last_touch.elapsed() >= std::time::Duration::from_secs(30) {
                        last_touch = std::time::Instant::now();
                        let db = state.0.db.lock().unwrap();
                        let _ = db.blob_touch_reservation(
                            &blob_id,
                            store::now_ms().saturating_add(BLOB_RESERVATION_TTL_MS),
                        );
                    }
                }
                Err(e) => {
                    stream_err = Some((
                        StatusCode::BAD_REQUEST,
                        "bad_request",
                        format!("读取上传请求体失败: {e}"),
                    ));
                    break;
                }
            }
        }
        drop(tx);

        let writer_res = writer_handle
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r);

        if let Some((code, err_code, msg)) = stream_err {
            upload_guard.cleanup_now().await;
            return json_cors_response(code, json!({ "error": { "code": err_code, "message": msg } }));
        }
        if let Err(e) = writer_res {
            upload_guard.cleanup_now().await;
            return json_cors_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": { "code": "internal", "message": format!("写入加密大对象失败: {e}") } }),
            );
        }
        if total_size == 0 {
            upload_guard.cleanup_now().await;
            return json_cors_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": { "code": "bad_request", "message": "请求体不能为空" } }),
            );
        }

        upload_guard.set_final_path(final_path.clone());
        let temp_rename = temp_path.clone();
        let final_rename = final_path.clone();
        let rename_res = tokio::task::spawn_blocking(move || std::fs::rename(&temp_rename, &final_rename))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r.map_err(|e| e.to_string()));
        if let Err(e) = rename_res {
            upload_guard.cleanup_now().await;
            return json_cors_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": { "code": "internal", "message": format!("提交加密大对象文件失败: {e}") } }),
            );
        }

        let sha256 = hex::encode(hasher.finalize());
        let now = store::now_ms();
        let expires_at = now.saturating_add(state.0.config.blob_ttl_secs.saturating_mul(1000));
        let db_res = {
            let db = state.0.db.lock().unwrap();
            db.blob_finalize(&blob_id, total_size, &sha256, expires_at)
        };
        match db_res {
            Ok(true) => {
                upload_guard.disarm();
            }
            Ok(false) => {
                upload_guard.cleanup_now().await;
                return json_cors_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": { "code": "internal", "message": "大对象预占元数据已丢失，请重试上传" } }),
                );
            }
            Err(e) => {
                upload_guard.cleanup_now().await;
                return json_cors_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": { "code": "internal", "message": format!("保存大对象元数据失败: {e}") } }),
                );
            }
        }

        json_cors_response(
            StatusCode::CREATED,
            json!({
                "blob_id": blob_id,
                "size": total_size,
                "sha256": sha256,
                "expires_at": expires_at,
            }),
        )
    }

    async fn download_blob(
        State(state): State<AppState>,
        headers: HeaderMap,
        AxPath(blob_id): AxPath<String>,
    ) -> axum::response::Response {
        if !state.0.config.blob_enabled {
            return json_cors_response(
                StatusCode::NOT_IMPLEMENTED,
                json!({ "error": { "code": "blob_disabled", "message": "当前中继已禁用加密大对象旁路" } }),
            );
        }
        if let Err((code, err_code, msg, retry_after)) = authenticate_http_bearer(&headers, &state).await {
            return json_cors_response_with_retry_after(
                code,
                json!({ "error": { "code": err_code, "message": msg } }),
                retry_after,
            );
        }
        if !is_valid_blob_id(&blob_id) {
            return json_cors_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": { "code": "bad_blob_id", "message": "无效的大对象 ID" } }),
            );
        }
        let meta_res = {
            let db = state.0.db.lock().unwrap();
            db.blob_get(&blob_id)
        };
        let meta = match meta_res {
            Ok(Some(m)) => m,
            Ok(None) => {
                return json_cors_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": { "code": "not_found", "message": "加密大对象不存在或已过期" } }),
                );
            }
            Err(e) => {
                tracing::warn!("查询加密大对象索引 {blob_id} 失败: {e}");
                return json_cors_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({ "error": { "code": "storage_error", "message": "大对象索引暂时不可用，请稍后重试" } }),
                );
            }
        };
        if meta.sha256.is_empty() {
            return json_cors_response(
                StatusCode::NOT_FOUND,
                json!({ "error": { "code": "not_found", "message": "加密大对象尚未就绪" } }),
            );
        }
        let file_path = state.0.config.data_dir.join("blobs").join(format!("{blob_id}.bin"));
        if meta.expires_at <= store::now_ms() {
            let p = file_path.clone();
            let removed = tokio::task::spawn_blocking(move || match std::fs::remove_file(&p) {
                Ok(()) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                Err(_) => false,
            })
            .await
            .unwrap_or(false);
            if removed {
                let db = state.0.db.lock().unwrap();
                let _ = db.blob_delete(&blob_id);
            }
            return json_cors_response(
                StatusCode::NOT_FOUND,
                json!({ "error": { "code": "not_found", "message": "加密大对象已过期" } }),
            );
        }
        // 流式打开并按 64 KiB 块泵送，绝不将 64 MiB 整文件读入内存；严格区分 NotFound 与瞬态 I/O / 线程错误
        enum BlobOpenError {
            NotFound,
            InvalidType,
            SizeMismatch,
            Io(String),
        }
        let map_io = |e: std::io::Error| {
            if e.kind() == std::io::ErrorKind::NotFound {
                BlobOpenError::NotFound
            } else {
                BlobOpenError::Io(e.to_string())
            }
        };
        let file_path_open = file_path.clone();
        let expected_size = meta.size;
        let open_res = tokio::task::spawn_blocking(move || -> Result<(std::fs::File, u64), BlobOpenError> {
            let fs_meta = std::fs::symlink_metadata(&file_path_open).map_err(map_io)?;
            if fs_meta.file_type().is_symlink() || !fs_meta.file_type().is_file() {
                return Err(BlobOpenError::InvalidType);
            }
            let f = std::fs::File::open(&file_path_open).map_err(map_io)?;
            let f_meta = f.metadata().map_err(map_io)?;
            if !f_meta.is_file() {
                return Err(BlobOpenError::InvalidType);
            }
            if f_meta.len() != expected_size {
                return Err(BlobOpenError::SizeMismatch);
            }
            Ok((f, f_meta.len()))
        })
        .await;
        let (mut file, actual_len) = match open_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(BlobOpenError::NotFound)) => {
                let db = state.0.db.lock().unwrap();
                let _ = db.blob_delete(&blob_id);
                return json_cors_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": { "code": "not_found", "message": "加密大对象文件已缺失" } }),
                );
            }
            Ok(Err(BlobOpenError::InvalidType)) => {
                return json_cors_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": { "code": "not_found", "message": "加密大对象文件类型非法" } }),
                );
            }
            Ok(Err(BlobOpenError::SizeMismatch)) => {
                return json_cors_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": { "code": "internal", "message": "加密大对象文件尺寸与元数据不一致" } }),
                );
            }
            Ok(Err(BlobOpenError::Io(err))) => {
                tracing::warn!("读取加密大对象 {blob_id} 遇到 I/O 错误（保留索引供重试）: {err}");
                return json_cors_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({ "error": { "code": "io_error", "message": "加密大对象暂时不可读，请稍后重试" } }),
                );
            }
            Err(join_err) => {
                tracing::warn!("读取加密大对象 {blob_id} 后台任务异常（保留索引供重试）: {join_err}");
                return json_cors_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({ "error": { "code": "io_error", "message": "加密大对象读取任务暂时繁忙，请稍后重试" } }),
                );
            }
        };
        let (tx, rx) = mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(4);
        tokio::task::spawn_blocking(move || {
            use std::io::Read;
            let mut buf = vec![0u8; BLOB_STREAM_CHUNK_BYTES];
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx
                            .blocking_send(Ok(axum::body::Bytes::copy_from_slice(&buf[..n])))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.blocking_send(Err(e));
                        break;
                    }
                }
            }
        });
        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        let mut resp = (StatusCode::OK, Body::from_stream(stream)).into_response();
        let h = resp.headers_mut();
        h.insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        if let Ok(hv) = HeaderValue::from_str(&actual_len.to_string()) {
            h.insert(axum::http::header::CONTENT_LENGTH, hv);
        }
        h.insert(axum::http::header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        h.insert(
            axum::http::header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        if let Ok(hv) = HeaderValue::from_str(&meta.sha256) {
            h.insert(axum::http::HeaderName::from_static("x-pigeon-blob-sha256"), hv);
        }
        with_cors_headers(resp)
    }

    async fn key_http(State(state): State<AppState>, AxPath(fpr): AxPath<String>) -> AxJson<serde_json::Value> {
        let fpr = store::normalize_fpr(&fpr);
        let key = {
            let db = state.0.db.lock().unwrap();
            db.account_get_full(&fpr)
        };
        match key {
            Ok(Some((public_key, bundle))) => AxJson(json!({ "fingerprint": fpr, "publicKey": public_key, "bundle": bundle })),
            _ => AxJson(json!({ "fingerprint": fpr, "publicKey": null, "bundle": null })),
        }
    }

    async fn ws_handler(
        ws: WebSocketUpgrade,
        State(state): State<AppState>,
    ) -> axum::response::Response {
        ws.on_upgrade(move |socket| handle_socket(socket, state))
    }

    let body_cap = state.0.config.blob_max_bytes.saturating_add(4096);
    let app = axum::Router::new()
        .route("/ws", get(ws_handler))
        .route("/health", get(health).options(cors_preflight))
        .route("/blobs", post(upload_blob).options(cors_preflight))
        .route("/blobs/{blob_id}", get(download_blob).options(cors_preflight))
        .route("/keys/{fpr}", get(key_http))
        .layer(DefaultBodyLimit::max(body_cap))
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind((address, port))
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    // 后台定时清理过期加密大对象及异常残余 .part 文件（非阻塞 spawn_blocking，不阻塞 Tokio 主线程）
    if state.0.config.blob_enabled {
        let state_bg = state.clone();
        let mut bg_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let stale_age = std::time::Duration::from_secs(600);
            sweep_orphan_blob_files(&state_bg, stale_age).await;
            purge_expired_blobs_on_disk(&state_bg).await;
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(300));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        purge_expired_blobs_on_disk(&state_bg).await;
                        sweep_orphan_blob_files(&state_bg, stale_age).await;
                    }
                    _ = bg_shutdown.changed() => {
                        break;
                    }
                }
            }
        });
    }
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.changed().await;
            })
            .await
            .ok();
    });

    Ok(ServerHandle { port, shutdown: shutdown_tx })
}

async fn handle_socket(
    socket: axum::extract::ws::WebSocket,
    state: AppState,
) {
    use axum::extract::ws::Message;
    use futures_util::{SinkExt, StreamExt};

    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = mpsc::channel::<Outbound>(OUTBOUND_CHANNEL_CAP);

    let nonce = state.new_nonce();
    let mut ctx = ConnCtx {
        conn_id: state.next_conn_id(),
        nonce: nonce.clone(),
        authed_fpr: None,
        device_id: String::new(),
        frames_this_sec: 0,
        acks_this_sec: 0,
        frames_window_started: std::time::Instant::now(),
        delivery: Arc::new(Mutex::new(ConnDeliveryState::default())),
    };
    let hello = ServerFrame::Hello {
        server_name: state.0.config.server_name.clone(),
        nonce,
    };
    let _ = tx.send(Outbound::Frame(hello)).await;

    // 写任务：写入失败立即结束并释放 rx，促使读循环感知连接断开
    let writer = tokio::spawn(async move {
        while let Some(out) = rx.recv().await {
            let msg = match out {
                Outbound::Frame(f) => match serde_json::to_string(&f) {
                    Ok(s) => Message::Text(s.into()),
                    Err(_) => continue,
                },
                Outbound::Ping => Message::Ping(vec![].into()),
                Outbound::Pong(p) => Message::Pong(p.into()),
                Outbound::Close(code, reason) => {
                    let _ = sink
                        .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                            code,
                            reason: reason.into(),
                        })))
                        .await;
                    break;
                }
            };
            if sink.send(msg).await.is_err() {
                break;
            }
        }
    });

    // 保活：30s 一次 ping
    let keepalive_tx = tx.clone();
    let keepalive = tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        tick.tick().await; // 首个立即返回，跳过
        loop {
            tick.tick().await;
            if keepalive_tx.send(Outbound::Ping).await.is_err() {
                break;
            }
        }
    });

    // 读循环
    while let Some(Ok(msg)) = stream.next().await {
        match msg {
            Message::Text(text) => {
                match handle_frame(&state, &mut ctx, text.as_str(), &tx) {
                    FrameOutcome::Reply(f) => {
                        if tx.send(Outbound::Frame(f)).await.is_err() {
                            break;
                        }
                    }
                    FrameOutcome::ReplyWithFlush(f) => {
                        let push_groups =
                            matches!(f, ServerFrame::RegisterOk { .. } | ServerFrame::AuthOk { .. });
                        let fpr = ctx.authed_fpr.clone();
                        if tx.send(Outbound::Frame(f)).await.is_err() {
                            break;
                        }
                        if let Some(fpr) = fpr {
                            if push_groups && !push_group_states(&state, &fpr, &tx).await {
                                break;
                            }
                            if !flush_queue(&state, &mut ctx, &fpr, &tx).await {
                                break;
                            }
                        }
                    }
                    FrameOutcome::None => {}
                }
            }
            Message::Ping(payload) => {
                if tx.send(Outbound::Pong(payload.to_vec())).await.is_err() {
                    break;
                }
            }
            Message::Binary(_) => {
                if tx.send(Outbound::Frame(err("bad_frame", "仅支持 JSON 文本帧"))).await.is_err() {
                    break;
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    // 清理会话路由
    state.remove_session_conn(ctx.conn_id);
    keepalive.abort();
    writer.abort();
}
