// 密鸽中继服务端核心：协议处理、路由、群组、离线队列
//
// 安全模型：服务端不可信。所有消息负载都是端到端加密的 OpenPGP 密文块，
// 服务端只按指纹路由，无法读取任何消息内容；群组成员列表对服务端可见（元数据）。
mod auth;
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
    /// 单条消息密文块上限
    pub max_blocks: usize,
    /// 单个密文块文本上限（字节）
    pub max_block_bytes: usize,
    /// 群成员上限
    pub max_group_members: usize,
    /// 是否开放同中继成员目录查询
    pub allow_directory: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            server_name: "pigeon-relay".into(),
            data_dir: PathBuf::from("./pigeon-relay-data"),
            queue_ttl_secs: 7 * 24 * 3600,
            queue_max: 500,
            max_blocks: 128,
            max_block_bytes: 8192,
            max_group_members: 128,
            allow_directory: true,
        }
    }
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
        device_id: String,
        device_count: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        bundle_gen: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        bundle_hash: Option<String>,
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

struct AppStateInner {
    db: Mutex<store::Store>,
    sessions: Mutex<HashMap<(String, String), Vec<Sink>>>,
    config: Config,
    verifier: Verifier,
    nonce_counter: AtomicU64,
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
            config,
            verifier,
            nonce_counter: AtomicU64::new(0),
        })))
    }

    pub fn new_nonce(&self) -> String {
        let mut buf = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut buf);
        let n = self.0.nonce_counter.fetch_add(1, Ordering::Relaxed);
        hex::encode(buf) + &format!("{n:04x}")
    }

    fn route_device(&self, fpr: &str, device_id: &str, out: Outbound) -> bool {
        let sessions = self.0.sessions.lock().unwrap();
        let key = (fpr.to_string(), device_id.to_string());
        if let Some(sinks) = sessions.get(&key) {
            let mut delivered = false;
            for s in sinks {
                if s.try_send(out.clone()).is_ok() {
                    delivered = true;
                }
            }
            delivered
        } else {
            false
        }
    }

    fn route(&self, fpr: &str, out: Outbound) -> bool {
        let sessions = self.0.sessions.lock().unwrap();
        let mut delivered = false;
        for ((f, _), sinks) in sessions.iter() {
            if f != fpr {
                continue;
            }
            for s in sinks {
                if s.try_send(out.clone()).is_ok() {
                    delivered = true;
                }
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
            .filter_map(|((f, d), sinks)| {
                if f == fpr && !d.is_empty() && !sinks.is_empty() {
                    Some(d.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    fn broadcast_devices_changed(&self, fpr: &str, device_count: usize, exclude: Option<&Sink>) {
        let sessions = self.0.sessions.lock().unwrap();
        let frame = ServerFrame::DevicesChanged { device_count };
        for ((f, _), sinks) in sessions.iter() {
            if f != fpr {
                continue;
            }
            for s in sinks {
                if exclude.is_some_and(|ex| s.same_channel(ex)) {
                    continue;
                }
                let _ = s.try_send(Outbound::Frame(frame.clone()));
            }
        }
    }

    fn disconnect_device_sockets(&self, fpr: &str, device_id: &str) {
        let removed = {
            let mut sessions = self.0.sessions.lock().unwrap();
            sessions.remove(&(fpr.to_string(), device_id.to_string()))
        };
        if let Some(sinks) = removed {
            let err_frame = err("device_revoked", "该设备已被其他设备移除");
            for s in sinks {
                let _ = s.try_send(Outbound::Frame(err_frame.clone()));
                let _ = s.try_send(Outbound::Close(4002, "device_revoked".into()));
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

pub struct ConnCtx {
    pub nonce: String,
    pub authed_fpr: Option<String>,
    pub device_id: String,
    pub frames_this_sec: u32,
    pub acks_this_sec: u32,
    pub frames_window_started: std::time::Instant,
    /// NEW-P1-01: 每连接有界在途队列窗口，避免单条 ACK 触发全页重发风暴
    pub in_flight: HashSet<i64>,
    pub last_flushed_id: i64,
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

fn validate_register_bundle(raw_bundle: &str, expected_fpr: &str) -> Result<(u32, String), String> {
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
    let hash = pigeon_core::bundle::bundle_canonical_hash(&parsed_bundle)
        .map_err(|e| format!("计算密钥束摘要失败: {e}"))?;
    Ok((parsed_bundle.gen.unwrap_or(1), hash))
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
        Some("directory_list") | Some("device_list") | Some("device_rename") | Some("device_revoke") | Some("sync_send") => env_type,
        _ => None,
    };
    let env_is_dir = env_type == Some("directory_list");
    let env_req_id = if matches!(env_op, Some("directory_list") | Some("device_list") | Some("device_rename") | Some("device_revoke")) {
        raw_obj
            .as_ref()
            .and_then(|o| o.get("req_id"))
            .and_then(|v| v.as_str())
            .filter(|s| s.chars().count() <= 64)
            .map(str::to_string)
    } else {
        None
    };
    let env_msg_id = if env_op == Some("sync_send") {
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
            let parsed_dev_id = match device_id.as_deref() {
                None | Some("") => String::new(),
                Some(d) if is_valid_device_id(d) => d.to_string(),
                Some(_) => return FrameOutcome::Reply(err_ctx("bad_frame", "device_id 须为 8–64 位字母、数字、下划线或连字符", Some("register"), None, None, None)),
            };
            let parsed_dev_name = device_name.as_deref().map(sanitize_device_name).unwrap_or_default();
            if public_key.len() > MAX_RELAY_PUBLIC_KEY_BYTES {
                return FrameOutcome::Reply(err("bad_key", "公钥数据超过长度上限"));
            }
            if let Some(ref raw_bundle) = bundle {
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
            let mut bundle_meta: Option<(u32, String)> = None;
            if state.0.verifier == Verifier::Pgp {
                if let Some(ref raw_bundle) = bundle {
                    match validate_register_bundle(raw_bundle, &fpr) {
                        Ok(m) => bundle_meta = Some(m),
                        Err(e) => return FrameOutcome::Reply(err("bad_bundle", e)),
                    }
                }
            }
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
            let (effective_discoverable, device_count, device_created) = {
                let db = state.0.db.lock().unwrap();
                let mut dev_count = db.device_count(&fpr).unwrap_or(0);
                let mut dev_created = false;
                if !parsed_dev_id.is_empty() {
                    match db.device_upsert(&fpr, &parsed_dev_id, &parsed_dev_name, MAX_DEVICES_PER_ACCOUNT) {
                        Ok(store::DeviceUpsertResult::Upserted { created, device_count }) => {
                            dev_created = created;
                            dev_count = device_count;
                        }
                        Ok(store::DeviceUpsertResult::TooManyDevices) => {
                            return FrameOutcome::Reply(err_ctx(
                                "too_many_devices",
                                format!("当前账号已登记设备数量达到上限（最多 {MAX_DEVICES_PER_ACCOUNT} 台），请先在设置中移除旧设备"),
                                Some("register"),
                                None,
                                None,
                                None,
                            ));
                        }
                        Err(e) => return FrameOutcome::Reply(err("internal", e)),
                    }
                }
                if let Err(e) = db.account_upsert(&fpr, &normalized_key, bundle.as_deref(), discoverable) {
                    return FrameOutcome::Reply(err("internal", e));
                }
                let eff_disc = db
                    .account_get_discoverable(&fpr)
                    .ok()
                    .flatten()
                    .unwrap_or(discoverable.unwrap_or(true));
                (eff_disc, dev_count, dev_created)
            };
            let token = match issue_token(state, &fpr, &parsed_dev_id) {
                Ok(t) => t,
                Err(e) => return FrameOutcome::Reply(err("internal", e)),
            };
            let queued = mark_authed(state, ctx, &fpr, &parsed_dev_id, sink);
            if device_created {
                state.broadcast_devices_changed(&fpr, device_count, Some(sink));
            }
            let reply = ServerFrame::RegisterOk {
                token,
                discoverable: effective_discoverable,
                directory_enabled: state.0.config.allow_directory,
                device_sync_enabled: true,
                device_id: parsed_dev_id,
                device_count,
                bundle_gen: bundle_meta.as_ref().map(|m| m.0),
                bundle_hash: bundle_meta.map(|m| m.1),
            };
            if queued > 0 {
                FrameOutcome::ReplyWithFlush(reply)
            } else {
                FrameOutcome::Reply(reply)
            }
        }
        ClientFrame::Auth { fingerprint, sig_b64, bundle, discoverable, device_id, device_name } => {
            let parsed_dev_id = match device_id.as_deref() {
                None | Some("") => String::new(),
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
            let mut bundle_meta: Option<(u32, String)> = None;
            let trimmed_bundle = bundle.as_deref().map(str::trim).filter(|s| !s.is_empty());
            if let Some(trimmed) = trimmed_bundle {
                if state.0.verifier == Verifier::Pgp {
                    match validate_register_bundle(trimmed, &fpr) {
                        Ok(m) => bundle_meta = Some(m),
                        Err(e) => return FrameOutcome::Reply(err_ctx("bad_bundle", e, Some("auth"), None, None, None)),
                    }
                } else {
                    bundle_meta = Some((1, sha256_hex(trimmed.as_bytes())));
                }
            }
            // P2-01: 先完成设备登记上限校验，再写入 bundle / discoverable，确保 too_many_devices 零副作用
            let (effective_discoverable, device_count, device_created) = {
                let db = state.0.db.lock().unwrap();
                let mut dev_count = db.device_count(&fpr).unwrap_or(0);
                let mut dev_created = false;
                if !parsed_dev_id.is_empty() {
                    match db.device_upsert(&fpr, &parsed_dev_id, &parsed_dev_name, MAX_DEVICES_PER_ACCOUNT) {
                        Ok(store::DeviceUpsertResult::Upserted { created, device_count }) => {
                            dev_created = created;
                            dev_count = device_count;
                        }
                        Ok(store::DeviceUpsertResult::TooManyDevices) => {
                            return FrameOutcome::Reply(err_ctx(
                                "too_many_devices",
                                format!("当前账号已登记设备数量达到上限（最多 {MAX_DEVICES_PER_ACCOUNT} 台），请先在设置中移除旧设备"),
                                Some("auth"),
                                None,
                                None,
                                None,
                            ));
                        }
                        Err(e) => return FrameOutcome::Reply(err("internal", e)),
                    }
                }
                if let Some(trimmed) = trimmed_bundle {
                    if let Err(e) = db.account_update_bundle(&fpr, Some(trimmed)) {
                        return FrameOutcome::Reply(err("internal", e));
                    }
                }
                if let Some(d) = discoverable {
                    if let Err(e) = db.account_set_discoverable(&fpr, d) {
                        return FrameOutcome::Reply(err("internal", e));
                    }
                }
                let eff_disc = db.account_get_discoverable(&fpr).ok().flatten().unwrap_or(true);
                (eff_disc, dev_count, dev_created)
            };
            let token = match issue_token(state, &fpr, &parsed_dev_id) {
                Ok(t) => t,
                Err(e) => return FrameOutcome::Reply(err("internal", e)),
            };
            let queued = mark_authed(state, ctx, &fpr, &parsed_dev_id, sink);
            if device_created {
                state.broadcast_devices_changed(&fpr, device_count, Some(sink));
            }
            FrameOutcome::ReplyWithFlush(ServerFrame::AuthOk {
                token,
                queued,
                discoverable: effective_discoverable,
                directory_enabled: state.0.config.allow_directory,
                device_sync_enabled: true,
                device_id: parsed_dev_id,
                device_count,
                bundle_gen: bundle_meta.as_ref().map(|m| m.0),
                bundle_hash: bundle_meta.map(|m| m.1),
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
            let (generation, hash) = if state.0.verifier == Verifier::Pgp {
                match validate_register_bundle(trimmed, &fpr) {
                    Ok(m) => m,
                    Err(e) => return FrameOutcome::Reply(err_ctx("bad_bundle", e, Some("update_bundle"), None, None, None)),
                }
            } else {
                let gen = serde_json::from_str::<serde_json::Value>(trimmed)
                    .ok()
                    .and_then(|v| v.get("gen").and_then(|g| g.as_u64()))
                    .and_then(|g| u32::try_from(g).ok())
                    .unwrap_or(1);
                (gen, sha256_hex(trimmed.as_bytes()))
            };
            let db = state.0.db.lock().unwrap();
            if let Err(e) = db.account_update_bundle(&fpr, Some(trimmed)) {
                return FrameOutcome::Reply(err("internal", e));
            }
            FrameOutcome::Reply(ServerFrame::BundleOk { generation, hash })
        }
        ClientFrame::Resume { token, discoverable, device_id, device_name } => {
            let requested_dev_id = match device_id.as_deref() {
                None | Some("") => String::new(),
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
                    let (effective_dev_id, effective_discoverable, device_count, device_created) = {
                        let db = state.0.db.lock().unwrap();
                        let mut eff_dev = String::new();
                        let mut dev_count = db.device_count(&fpr).unwrap_or(0);
                        let mut dev_created = false;
                        if !sess_dev_id.is_empty() {
                            if !requested_dev_id.is_empty() && sess_dev_id != requested_dev_id {
                                return FrameOutcome::Reply(err("bad_token", "会话令牌与设备不匹配，请重新认证"));
                            }
                            match db.device_get(&fpr, &sess_dev_id) {
                                Ok(Some(_)) => {
                                    eff_dev = sess_dev_id.clone();
                                    let _ = db.device_upsert(&fpr, &eff_dev, &parsed_dev_name, MAX_DEVICES_PER_ACCOUNT);
                                }
                                _ => {
                                    let _ = db.session_delete(&token_hash);
                                    return FrameOutcome::Reply(err("bad_token", "会话关联设备已被移除，请重新认证"));
                                }
                            }
                        } else if !requested_dev_id.is_empty() {
                            match db.device_upsert(&fpr, &requested_dev_id, &parsed_dev_name, MAX_DEVICES_PER_ACCOUNT) {
                                Ok(store::DeviceUpsertResult::Upserted { created, device_count }) => {
                                    dev_created = created;
                                    dev_count = device_count;
                                    eff_dev = requested_dev_id.clone();
                                }
                                Ok(store::DeviceUpsertResult::TooManyDevices) => {
                                    return FrameOutcome::Reply(err_ctx(
                                        "too_many_devices",
                                        format!("当前账号已登记设备数量达到上限（最多 {MAX_DEVICES_PER_ACCOUNT} 台），请先在设置中移除旧设备"),
                                        Some("resume"),
                                        None,
                                        None,
                                        None,
                                    ));
                                }
                                Err(e) => return FrameOutcome::Reply(err("internal", e)),
                            }
                            let _ = db.session_update_device(&token_hash, &eff_dev);
                        }
                        if let Some(d) = discoverable {
                            if let Err(e) = db.account_set_discoverable(&fpr, d) {
                                return FrameOutcome::Reply(err("internal", e));
                            }
                        }
                        let eff_disc = db.account_get_discoverable(&fpr).ok().flatten().unwrap_or(true);
                        (eff_dev, eff_disc, dev_count, dev_created)
                    };
                    let queued = mark_authed(state, ctx, &fpr, &effective_dev_id, sink);
                    if device_created {
                        state.broadcast_devices_changed(&fpr, device_count, Some(sink));
                    }
                    FrameOutcome::ReplyWithFlush(ServerFrame::AuthOk {
                        token,
                        queued,
                        discoverable: effective_discoverable,
                        directory_enabled: state.0.config.allow_directory,
                        device_sync_enabled: true,
                        device_id: effective_dev_id,
                        device_count,
                        bundle_gen: None,
                        bundle_hash: None,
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
                db.queue_push_batch_atomic(&items, state.0.config.queue_max, state.0.config.queue_ttl_secs, true)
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
                };
                if state.route_device(&pushed.to_fpr, &pushed.to_device_id, Outbound::Frame(msg)) {
                    live_by_recipient.insert(pushed.to_fpr.clone(), true);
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
                db.queue_push_batch_atomic(&items, state.0.config.queue_max, state.0.config.queue_ttl_secs, allow_partial)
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
                if state.route_device(&from, &pushed.to_device_id, Outbound::Frame(frame)) {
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
            state.broadcast_devices_changed(&from, device_count, Some(sink));
            FrameOutcome::Reply(ServerFrame::DeviceOk {
                req_id,
                op: "device_revoke".into(),
                device_id,
                device_name: None,
                device_count: Some(device_count),
            })
        }
        ClientFrame::Ack { ids } => {
            let Some(from) = ctx.authed_fpr.clone() else {
                return FrameOutcome::Reply(err("not_authed", "请先认证"));
            };
            for &id in &ids {
                ctx.in_flight.remove(&id);
            }
            let (deleted, receipts, remaining) = {
                let db = state.0.db.lock().unwrap();
                match db.queue_ack_with_receipts_dev(&from, &ctx.device_id, &ids) {
                    Ok((d, r)) => (d, r, db.queue_count_dev(&from, &ctx.device_id).unwrap_or(0)),
                    Err(e) => return FrameOutcome::Reply(err("internal", e)),
                }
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
            // NEW-P1-01: 仅当数据库内还有尚未推进到当前游标之后的消息时才补填窗口空位
            if deleted > 0 && remaining > (ctx.in_flight.len() as i64) {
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

fn issue_token(state: &AppState, fpr: &str, device_id: &str) -> Result<String, String> {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    let token = hex::encode(buf);
    let db = state.0.db.lock().unwrap();
    db.session_put_device(&sha256_hex(token.as_bytes()), fpr, device_id)?;
    Ok(token)
}

/// 登记会话路由并返回待投递的离线消息数
fn mark_authed(state: &AppState, ctx: &mut ConnCtx, fpr: &str, device_id: &str, sink: &Sink) -> usize {
    ctx.authed_fpr = Some(fpr.to_string());
    ctx.device_id = device_id.to_string();
    {
        let mut sessions = state.0.sessions.lock().unwrap();
        sessions
            .entry((fpr.to_string(), device_id.to_string()))
            .or_default()
            .push(sink.clone());
    }
    let queued = {
        let db = state.0.db.lock().unwrap();
        db.queue_count_dev(fpr, device_id).unwrap_or(0) as usize
    };
    queued
}

/// P0-11 & NEW-P1-01: 按目标设备、在途窗口空位与单调游标增量投递队列消息
pub async fn flush_queue(state: &AppState, ctx: &mut ConnCtx, fpr: &str, sink: &Sink) -> bool {
    let free_slots = QUEUE_PAGE_SIZE.saturating_sub(ctx.in_flight.len());
    if free_slots == 0 {
        return true;
    }
    let peeked = {
        let db = state.0.db.lock().unwrap();
        db.queue_peek_after_dev(fpr, &ctx.device_id, ctx.last_flushed_id, free_slots)
    };
    if let Ok(messages) = peeked {
        for (queue_id, from, from_device_id, group_id, msg_id, blocks_json, kind) in messages {
            if !ctx.in_flight.insert(queue_id) {
                continue;
            }
            if queue_id > ctx.last_flushed_id {
                ctx.last_flushed_id = queue_id;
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
                }
            };
            if sink.send(Outbound::Frame(frame)).await.is_err() {
                ctx.in_flight.remove(&queue_id);
                return false;
            }
        }
    }
    true
}

// ---------- HTTP/WS 服务 ----------

pub struct ServerHandle {
    pub port: u16,
    pub shutdown: tokio::sync::watch::Sender<bool>,
}

/// 启动服务（供 main 与集成测试使用；port = 0 表示随机端口）
pub async fn serve(state: AppState, port: u16) -> Result<ServerHandle, String> {
    use axum::extract::ws::WebSocketUpgrade;
    use axum::extract::{Path as AxPath, State};
    use axum::routing::get;
    use axum::Json as AxJson;

    async fn health(State(state): State<AppState>) -> AxJson<serde_json::Value> {
        AxJson(json!({
            "ok": true,
            "server": state.0.config.server_name,
            "protocol": 1,
            "directory_enabled": state.0.config.allow_directory,
            "device_sync_enabled": true,
        }))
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

    let app = axum::Router::new()
        .route("/ws", get(ws_handler))
        .route("/health", get(health))
        .route("/keys/{fpr}", get(key_http))
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port))
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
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
        nonce: nonce.clone(),
        authed_fpr: None,
        device_id: String::new(),
        frames_this_sec: 0,
        acks_this_sec: 0,
        frames_window_started: std::time::Instant::now(),
        in_flight: HashSet::new(),
        last_flushed_id: 0,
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
                        let fpr = ctx.authed_fpr.clone();
                        if tx.send(Outbound::Frame(f)).await.is_err() {
                            break;
                        }
                        if let Some(fpr) = fpr {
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
    if let Some(fpr) = &ctx.authed_fpr {
        let mut sessions = state.0.sessions.lock().unwrap();
        let key = (fpr.clone(), ctx.device_id.clone());
        if let Some(list) = sessions.get_mut(&key) {
            list.retain(|s| !s.same_channel(&tx));
            if list.is_empty() {
                sessions.remove(&key);
            }
        }
    }
    keepalive.abort();
    writer.abort();
}
