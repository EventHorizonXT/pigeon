// 零明文离线唤醒推送（Bark / ntfy / 通用 Webhook）：
// 严格 SSRF 防御：
//   - 仅限 https://、最大 512 字符、无 userinfo、拒绝全部回环/私网/链路本地/CGNAT/ULA/组播/保留地址与 IPv4 映射 IPv6
//   - DNS 预解析并校验每个返回 IP 均为公网可路由地址，通过 resolve_to_addrs 固定目标 IP（防 DNS Rebinding）
//   - redirect::Policy::none() 禁止 3xx 跳转绕过
//   - 严格固定无明文载荷（绝不包含发送者指纹、昵称、消息正文或群组元数据），4s 超时非阻塞派发
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

pub const PUSH_COOLDOWN_MS: i64 = 15_000;
pub const PUSH_TIMEOUT: Duration = Duration::from_secs(4);
pub const MAX_PUSH_URL_LEN: usize = 512;
pub const PUSH_WAKEUP_TITLE: &str = "密鸽";
pub const PUSH_WAKEUP_BODY: &str = "你有一条新的加密消息";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushKind {
    Bark,
    Ntfy,
    UnifiedPush,
    Webhook,
}

impl PushKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bark => "bark",
            Self::Ntfy => "ntfy",
            Self::UnifiedPush => "unifiedpush",
            Self::Webhook => "webhook",
        }
    }

    pub fn parse_optional(raw: Option<&str>) -> Result<Self, &'static str> {
        match raw {
            None | Some("") | Some("webhook") => Ok(Self::Webhook),
            Some("bark") => Ok(Self::Bark),
            Some("ntfy") => Ok(Self::Ntfy),
            Some("unifiedpush") => Ok(Self::UnifiedPush),
            Some(_) => Err("kind 仅支持 bark、ntfy、unifiedpush 或 webhook"),
        }
    }
}

pub fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0 // 0.0.0.0/8
        || a == 10 // 10.0.0.0/8
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 CGNAT
        || a == 127 // 127.0.0.0/8 loopback
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local & cloud metadata
        || (a == 172 && (16..=31).contains(&b)) // 172.16.0.0/12
        || (a == 192 && b == 0 && (c == 0 || c == 2)) // 192.0.0.0/24 & 192.0.2.0/24
        || (a == 192 && b == 168) // 192.168.0.0/16
        || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 TEST-NET-3
        || a >= 224 // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
}

pub fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    let segs = ip.segments();
    // fc00::/7 ULA
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // fe80::/10 link-local & fec0::/10 deprecated site-local
    if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // 100::/64 discard, 64:ff9b::/96 & 64:ff9b:1::/48 NAT64, 2002::/16 6to4, 2001:0::/32 Teredo, 2001:db8::/32 doc
    if (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
        || (segs[0] == 0x0064 && segs[1] == 0xff9b)
        || segs[0] == 0x2002
        || (segs[0] == 0x2001 && (segs[1] == 0x0000 || segs[1] == 0x0db8))
    {
        return true;
    }
    // Reject ALL IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::a.b.c.d) addresses
    if ip.to_ipv4_mapped().is_some()
        || (segs[0] == 0
            && segs[1] == 0
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && (segs[5] == 0xffff || segs[5] == 0))
    {
        return true;
    }
    false
}

pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6),
    }
}

pub fn is_disallowed_hostname(raw_host: &str) -> bool {
    let host = raw_host
        .trim()
        .to_ascii_lowercase()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_string();
    if host.is_empty() {
        return true;
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return true;
    }
    if host.contains('%') {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_disallowed_ip(ip);
    }
    // Reject integer / hex / shorthand numeric hostnames like 2130706433, 0x7f000001, 127.1, 0177.0.0.1
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || host.starts_with("0x") && host[2..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return true;
    }
    // Reject IPv6 literals that failed standard parsing
    if host.contains(':') {
        return true;
    }
    if !host.contains('.')
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return true;
    }
    false
}

pub fn validate_push_webhook_url(raw: &str) -> Result<reqwest::Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("推送地址不能为空".into());
    }
    if trimmed.len() > MAX_PUSH_URL_LEN {
        return Err(format!("推送地址长度不能超过 {MAX_PUSH_URL_LEN} 字符"));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("推送地址包含非法空白或控制字符".into());
    }
    let mut url = reqwest::Url::parse(trimmed).map_err(|_| "推送地址格式无效".to_string())?;
    if url.scheme() != "https" {
        return Err("推送地址仅允许使用 https://".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("推送地址不允许包含用户名或密码".into());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "推送地址缺少主机名".to_string())?;
    if is_disallowed_hostname(host) {
        return Err("推送地址禁止指向回环、内网、链路本地或保留地址".into());
    }
    url.set_fragment(None);
    Ok(url)
}

pub fn build_wakeup_body_and_headers(kind: PushKind) -> (&'static str, String, Vec<(&'static str, &'static str)>) {
    match kind {
        PushKind::Bark => (
            "application/json; charset=utf-8",
            serde_json::json!({
                "title": PUSH_WAKEUP_TITLE,
                "body": PUSH_WAKEUP_BODY,
                "group": "pigeon",
            })
            .to_string(),
            vec![],
        ),
        PushKind::Ntfy => (
            "text/plain; charset=utf-8",
            PUSH_WAKEUP_BODY.to_string(),
            vec![("Title", "Pigeon"), ("Tags", "lock")],
        ),
        PushKind::UnifiedPush => (
            "application/octet-stream",
            "pigeon_wakeup".to_string(),
            vec![("TTL", "60"), ("Urgency", "high")],
        ),
        PushKind::Webhook => (
            "application/json; charset=utf-8",
            serde_json::json!({
                "event": "pigeon_wakeup",
                "title": PUSH_WAKEUP_TITLE,
                "body": PUSH_WAKEUP_BODY,
            })
            .to_string(),
            vec![],
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushDispatchOutcome {
    Delivered,
    /// Permanent subscription invalidation (HTTP 410, or HTTP 404 for UnifiedPush per RFC 8030 §5.2)
    Gone,
    Error,
}

pub fn classify_push_http_status(kind: PushKind, status: u16) -> PushDispatchOutcome {
    if (200..300).contains(&status) {
        PushDispatchOutcome::Delivered
    } else if status == 410 || (kind == PushKind::UnifiedPush && status == 404) {
        PushDispatchOutcome::Gone
    } else {
        PushDispatchOutcome::Error
    }
}

pub async fn dispatch_zero_plaintext_wakeup_detailed(
    url_str: String,
    kind: PushKind,
) -> PushDispatchOutcome {
    let Ok(url) = validate_push_webhook_url(&url_str) else {
        return PushDispatchOutcome::Error;
    };
    let Some(host_raw) = url.host_str() else {
        return PushDispatchOutcome::Error;
    };
    let host = host_raw.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = url.port_or_known_default().unwrap_or(443);

    let addrs: Vec<SocketAddr> = match tokio::time::timeout(
        PUSH_TIMEOUT,
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(iter)) => iter.collect(),
        _ => return PushDispatchOutcome::Error,
    };
    if addrs.is_empty() || addrs.iter().any(|addr| is_disallowed_ip(addr.ip())) {
        return PushDispatchOutcome::Error;
    }

    let client = match reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(PUSH_TIMEOUT)
        .timeout(PUSH_TIMEOUT)
        .resolve_to_addrs(&host, &addrs)
        .build()
    {
        Ok(c) => c,
        Err(_) => return PushDispatchOutcome::Error,
    };

    let (content_type, body, extra_headers) = build_wakeup_body_and_headers(kind);
    let mut req = client
        .post(url)
        .header("Content-Type", content_type)
        .body(body);
    for (k, v) in extra_headers {
        req = req.header(k, v);
    }

    match req.send().await {
        Ok(resp) => classify_push_http_status(kind, resp.status().as_u16()),
        Err(_) => PushDispatchOutcome::Error,
    }
}

pub async fn dispatch_zero_plaintext_wakeup(url_str: String, kind: PushKind) -> bool {
    dispatch_zero_plaintext_wakeup_detailed(url_str, kind).await == PushDispatchOutcome::Delivered
}
