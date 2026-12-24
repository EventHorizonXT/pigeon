// 应用内零信任验证更新器：
//   - 仅接受 https://github.com/EventHorizonXT/pigeon/releases/download/v<tag>/<safe_filename>
//   - 第三方镜像加速（gh-proxy.com / ghproxy.net）必须提供 64 位小写 SHA-256 预期摘要，缺失即强制仅走 GitHub 直连
//   - 禁止自动跟随重定向，手工逐跳校验 https://、无 userinfo、非私网/回环/链路本地/元数据地址，最多 5 跳；
//     GitHub 直连线路额外限制跳转域名仅限 github.com / objects.githubusercontent.com / *.githubusercontent.com
//   - 流式写入 app_cache_dir/updates/<safe_name>.part.<id>（拒绝符号链接，单文件上限 256 MiB），
//     12s 连接超时、25s 分块停滞超时，支持实时取消，流式 SHA-256 + 精确字节数 + 常量时间比对
//   - 任一失败、篡改或取消立即删除 .part 临时文件并自动切换下一线路
//   - 安装前重新 canonicalize + 拒绝符号链接 + 常量时间复核 SHA-256（防御缓存 TOCTOU 篡改）
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tauri::{Emitter, Manager};
#[cfg(not(target_os = "android"))]
use tauri_plugin_opener::OpenerExt;

pub const MAX_ASSET_BYTES: u64 = 268_435_456; // 256 MiB
const MAX_REDIRECT_HOPS: usize = 5;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const HEADER_TIMEOUT: Duration = Duration::from_secs(20);
const CHUNK_STALL_TIMEOUT: Duration = Duration::from_secs(25);
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(120);
const ALLOWED_REPO_PREFIX: &str = "/EventHorizonXT/pigeon/releases/download/";
const MIRROR_PREFIX_GH_PROXY_COM: &str = "https://gh-proxy.com/";
const MIRROR_PREFIX_GHPROXY_NET: &str = "https://ghproxy.net/";
pub const UPDATE_PROGRESS_EVENT: &str = "pigeon:update-download-progress";

#[derive(Default)]
pub struct CancelToken {
    cancelled: AtomicBool,
    notify: tokio::sync::Notify,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub async fn wait_cancelled(&self) {
        let notified = self.notify.notified();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

#[derive(Default)]
pub struct UpdateDownloads(Mutex<HashMap<String, (String, Arc<CancelToken>)>>);

impl UpdateDownloads {
    pub fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    pub fn register(
        &self,
        download_id: &str,
        safe_filename: &str,
    ) -> Result<Arc<CancelToken>, String> {
        let mut guard = self.0.lock().map_err(|_| "更新下载状态锁被占用".to_string())?;
        if guard.contains_key(download_id) {
            return Err("下载任务 ID 已存在，请重试".into());
        }
        if guard.values().any(|(fname, _)| fname == safe_filename) {
            return Err("该安装包正在下载中，请勿重复发起".into());
        }
        let token = Arc::new(CancelToken::new());
        guard.insert(
            download_id.to_string(),
            (safe_filename.to_string(), Arc::clone(&token)),
        );
        Ok(token)
    }

    pub fn cancel(&self, download_id: &str) -> bool {
        if let Ok(guard) = self.0.lock() {
            if let Some((_, token)) = guard.get(download_id) {
                token.cancel();
                return true;
            }
        }
        false
    }

    pub fn remove(&self, download_id: &str) {
        if let Ok(mut guard) = self.0.lock() {
            guard.remove(download_id);
        }
    }
}

struct DownloadRegistrationGuard<'a> {
    downloads: &'a UpdateDownloads,
    download_id: String,
}

impl Drop for DownloadRegistrationGuard<'_> {
    fn drop(&mut self) {
        self.downloads.remove(&self.download_id);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDownloadResult {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub route: String,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProgressEvent {
    pub download_id: String,
    pub route: String,
    pub downloaded: u64,
    pub total: u64,
    pub stage: String,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateRoute {
    pub label: String,
    pub url: String,
    pub strict_github_host: bool,
}

fn is_valid_safe_filename(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return false;
    }
    if name.contains("..") || name.contains('/') || name.contains('\\') {
        return false;
    }
    let first = bytes[0];
    if !first.is_ascii_alphanumeric() && first != b'_' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'))
}

pub fn validate_asset_url(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err("安装包下载地址无效".into());
    }
    let url = reqwest::Url::parse(trimmed).map_err(|_| "安装包下载地址格式无效".to_string())?;
    if url.scheme() != "https" {
        return Err("安装包下载地址仅允许 https://".into());
    }
    if url.host_str() != Some("github.com") {
        return Err("安装包下载地址必须来自 github.com".into());
    }
    if url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("安装包下载地址包含不允许的端口、凭据或查询参数".into());
    }
    let rest = url
        .path()
        .strip_prefix(ALLOWED_REPO_PREFIX)
        .ok_or_else(|| "安装包路径不属于官方发行仓库".to_string())?;
    let mut parts = rest.split('/');
    let tag = parts.next().unwrap_or("");
    let filename = parts.next().unwrap_or("");
    if parts.next().is_some() {
        return Err("安装包路径层级无效".into());
    }
    if !tag.starts_with('v')
        || tag.len() < 2
        || tag.len() > 64
        || tag.contains("..")
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err("发行版本标签格式无效".into());
    }
    if !is_valid_safe_filename(filename) {
        return Err("安装包文件名不安全".into());
    }
    Ok((tag.to_string(), filename.to_string()))
}

pub fn validate_expected_sha256(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() != 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("预期 SHA-256 格式无效（须为 64 位小写十六进制）".into());
    }
    Ok(Some(trimmed.to_string()))
}

pub fn validate_download_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("下载任务 ID 格式无效".into());
    }
    Ok(trimmed.to_string())
}

pub fn validate_preferred_route(raw: &str) -> Result<&'static str, String> {
    match raw.trim() {
        "gh-proxy.com" | "auto" => Ok("gh-proxy.com"),
        "ghproxy.net" => Ok("ghproxy.net"),
        "github" | "direct" => Ok("github"),
        _ => Err("下载线路参数无效（仅支持 gh-proxy.com / ghproxy.net / github）".into()),
    }
}

pub fn build_download_routes(
    asset_url: &str,
    preferred_route: &str,
    expected_sha256: Option<&str>,
) -> Vec<UpdateRoute> {
    let gh_proxy_com = UpdateRoute {
        label: "gh-proxy.com".into(),
        url: format!("{MIRROR_PREFIX_GH_PROXY_COM}{asset_url}"),
        strict_github_host: false,
    };
    let ghproxy_net = UpdateRoute {
        label: "ghproxy.net".into(),
        url: format!("{MIRROR_PREFIX_GHPROXY_NET}{asset_url}"),
        strict_github_host: false,
    };
    let github_direct = UpdateRoute {
        label: "github".into(),
        url: asset_url.to_string(),
        strict_github_host: true,
    };

    if expected_sha256.is_none() {
        return vec![github_direct];
    }

    match preferred_route {
        "gh-proxy.com" => vec![gh_proxy_com, ghproxy_net, github_direct],
        "ghproxy.net" => vec![ghproxy_net, gh_proxy_com, github_direct],
        _ => vec![github_direct],
    }
}

fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224
}

fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    let segs = ip.segments();
    if (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] & 0xffc0) == 0xfec0
    {
        return true;
    }
    if (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
        || (segs[0] == 0x0064 && segs[1] == 0xff9b)
        || segs[0] == 0x2002
        || (segs[0] == 0x2001 && (segs[1] == 0x0000 || segs[1] == 0x0db8))
    {
        return true;
    }
    ip.to_ipv4_mapped().is_some()
        || (segs[0] == 0
            && segs[1] == 0
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && (segs[5] == 0xffff || segs[5] == 0))
}

fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6),
    }
}

fn validate_resolved_addrs(addrs: &[SocketAddr]) -> Result<(), String> {
    if addrs.is_empty() {
        return Err("无法解析目标主机地址，已中止下载".into());
    }
    if addrs.iter().any(|addr| is_disallowed_ip(addr.ip())) {
        return Err("目标主机解析至受限或内网 IP（防 DNS 重绑定），已中止下载".into());
    }
    Ok(())
}

fn is_disallowed_redirect_host(host_raw: &str) -> bool {
    let host = host_raw
        .trim()
        .to_ascii_lowercase()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_string();
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.contains('%')
    {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_disallowed_ip(ip);
    }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || (host.starts_with("0x") && host[2..].bytes().all(|b| b.is_ascii_hexdigit()))
        || host.contains(':')
    {
        return true;
    }
    !host.contains('.')
}

fn is_allowed_github_redirect_host(host_raw: &str) -> bool {
    let host = host_raw.trim().to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    host == "github.com"
        || host == "objects.githubusercontent.com"
        || host.ends_with(".githubusercontent.com")
}

fn validate_redirect_target(
    url: &reqwest::Url,
    strict_github_host: bool,
    allow_insecure_loopback_for_test: bool,
) -> Result<(), String> {
    if allow_insecure_loopback_for_test
        && url.scheme() == "http"
        && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
    {
        return Ok(());
    }
    if url.scheme() != "https" {
        return Err("重定向目标非 https://，已中止下载".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("重定向目标包含凭据信息，已中止下载".into());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "重定向目标缺少主机名".to_string())?;
    if is_disallowed_redirect_host(host) {
        return Err("重定向目标指向受限或内网地址，已中止下载".into());
    }
    if strict_github_host && !is_allowed_github_redirect_host(host) {
        return Err("GitHub 直连线路重定向至非官方域名，已中止下载".into());
    }
    Ok(())
}

fn constant_time_hex_eq(actual: &str, expected: &str) -> bool {
    actual.len() == expected.len() && actual.as_bytes().ct_eq(expected.as_bytes()).into()
}

fn reject_if_symlink(path: &Path, label: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("{label} 不允许为符号链接"));
        }
    }
    Ok(())
}

fn ensure_updates_dir(cache_root: &Path) -> Result<PathBuf, String> {
    reject_if_symlink(cache_root, "缓存根目录")?;
    let updates_dir = cache_root.join("updates");
    reject_if_symlink(&updates_dir, "更新缓存目录")?;
    fs::create_dir_all(&updates_dir).map_err(|e| format!("创建更新缓存目录失败: {e}"))?;
    reject_if_symlink(&updates_dir, "更新缓存目录")?;
    Ok(updates_dir)
}

fn cleanup_stale_parts(updates_dir: &Path, safe_filename: &str) {
    let prefix = format!("{safe_filename}.part.");
    if let Ok(entries) = fs::read_dir(updates_dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if name.starts_with(&prefix) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[derive(Clone, Copy)]
struct DownloadTimeouts {
    connect: Duration,
    header: Duration,
    chunk_stall: Duration,
}

impl Default for DownloadTimeouts {
    fn default() -> Self {
        Self {
            connect: CONNECT_TIMEOUT,
            header: HEADER_TIMEOUT,
            chunk_stall: CHUNK_STALL_TIMEOUT,
        }
    }
}

async fn build_hop_client(
    url: &reqwest::Url,
    cancel: &CancelToken,
    timeouts: DownloadTimeouts,
    allow_insecure_loopback_for_test: bool,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeouts.connect)
        .user_agent("Pigeon-Updater/1");

    if !allow_insecure_loopback_for_test {
        let host_raw = url
            .host_str()
            .ok_or_else(|| "下载目标缺少主机名".to_string())?;
        let host = host_raw
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = url.port_or_known_default().unwrap_or(443);

        let lookup_res = tokio::select! {
            biased;
            _ = cancel.wait_cancelled() => return Err("下载已取消".into()),
            res = tokio::time::timeout(timeouts.header, tokio::net::lookup_host((host.as_str(), port))) => res,
        };
        let addrs: Vec<SocketAddr> = match lookup_res {
            Ok(Ok(iter)) => iter.collect(),
            Ok(Err(e)) => return Err(format!("解析目标域名失败: {e}")),
            Err(_) => return Err("解析目标域名超时".into()),
        };
        validate_resolved_addrs(&addrs)?;
        builder = builder.resolve_to_addrs(&host, &addrs);
    }

    builder
        .build()
        .map_err(|e| format!("初始化下载客户端失败: {e}"))
}

#[allow(clippy::too_many_arguments)]
async fn download_single_route<F>(
    route: &UpdateRoute,
    updates_dir: &Path,
    safe_filename: &str,
    download_id: &str,
    expected_size: u64,
    expected_sha256: Option<&str>,
    cancel: &CancelToken,
    timeouts: DownloadTimeouts,
    allow_insecure_loopback_for_test: bool,
    on_progress: &mut F,
) -> Result<UpdateDownloadResult, String>
where
    F: FnMut(u64, &str, &str),
{
    let mut current_url =
        reqwest::Url::parse(&route.url).map_err(|_| "下载线路地址无效".to_string())?;
    validate_redirect_target(
        &current_url,
        route.strict_github_host,
        allow_insecure_loopback_for_test,
    )?;

    let mut resp = None;
    for hop in 0..=MAX_REDIRECT_HOPS {
        if cancel.is_cancelled() {
            return Err("下载已取消".into());
        }
        let hop_client = build_hop_client(
            &current_url,
            cancel,
            timeouts,
            allow_insecure_loopback_for_test,
        )
        .await?;
        let send_res = tokio::select! {
            biased;
            _ = cancel.wait_cancelled() => return Err("下载已取消".into()),
            res = tokio::time::timeout(timeouts.header, hop_client.get(current_url.clone()).send()) => res,
        };
        let r = match send_res {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(format!("连接 {} 失败: {e}", route.label)),
            Err(_) => return Err(format!("{} 响应头超时", route.label)),
        };
        if r.status().is_redirection() {
            if hop >= MAX_REDIRECT_HOPS {
                return Err(format!("{} 重定向次数超过上限", route.label));
            }
            let loc = r
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("{} 重定向缺少 Location 头", route.label))?;
            let next_url = current_url
                .join(loc)
                .map_err(|_| format!("{} 重定向地址无效", route.label))?;
            validate_redirect_target(
                &next_url,
                route.strict_github_host,
                allow_insecure_loopback_for_test,
            )?;
            current_url = next_url;
            continue;
        }
        if !r.status().is_success() {
            return Err(format!("{} 返回 HTTP {}", route.label, r.status().as_u16()));
        }
        resp = Some(r);
        break;
    }

    let mut response = resp.ok_or_else(|| format!("{} 未返回有效响应", route.label))?;
    if let Some(cl) = response.content_length() {
        if cl > MAX_ASSET_BYTES || cl != expected_size {
            return Err(format!(
                "{} 响应长度异常（实际 {cl}，预期 {expected_size}）",
                route.label
            ));
        }
    }

    let part_path = updates_dir.join(format!("{safe_filename}.part.{download_id}"));
    reject_if_symlink(&part_path, "更新临时文件")?;
    let _ = fs::remove_file(&part_path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)
        .map_err(|e| format!("创建临时下载文件失败: {e}"))?;

    let outcome = (async {
        let mut hasher = Sha256::new();
        let mut downloaded: u64 = 0;
        let mut last_emit = Instant::now();
        on_progress(0, "downloading", "");

        loop {
            if cancel.is_cancelled() {
                return Err("下载已取消".to_string());
            }
            let chunk_res = tokio::select! {
                biased;
                _ = cancel.wait_cancelled() => return Err("下载已取消".to_string()),
                res = tokio::time::timeout(timeouts.chunk_stall, response.chunk()) => res,
            };
            let chunk_opt = chunk_res
                .map_err(|_| format!("{} 下载分块超时", route.label))?
                .map_err(|e| format!("{} 读取数据流失败: {e}", route.label))?;
            let Some(chunk) = chunk_opt else {
                break;
            };
            let next_total = downloaded
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| "下载字节数溢出".to_string())?;
            if next_total > MAX_ASSET_BYTES || next_total > expected_size {
                return Err(format!("{} 数据流超出预期大小上限", route.label));
            }
            file.write_all(&chunk)
                .map_err(|e| format!("写入临时文件失败: {e}"))?;
            hasher.update(&chunk);
            downloaded = next_total;
            if last_emit.elapsed() >= PROGRESS_EMIT_INTERVAL {
                on_progress(downloaded, "downloading", "");
                last_emit = Instant::now();
            }
        }

        if downloaded != expected_size {
            return Err(format!(
                "{} 下载字节数不完整（实际 {downloaded}，预期 {expected_size}）",
                route.label
            ));
        }

        on_progress(downloaded, "verifying", "正在校验 SHA-256…");
        file.flush()
            .map_err(|e| format!("刷新临时文件失败: {e}"))?;
        let digest = hex_lower(&hasher.finalize());
        if let Some(expected) = expected_sha256 {
            if !constant_time_hex_eq(&digest, expected) {
                return Err(format!("{} SHA-256 校验未通过", route.label));
            }
        }
        Ok(digest)
    })
    .await;

    drop(file);
    let actual_sha256 = match outcome {
        Ok(digest) => digest,
        Err(err) => {
            let _ = fs::remove_file(&part_path);
            return Err(err);
        }
    };

    let final_path = updates_dir.join(safe_filename);
    reject_if_symlink(&final_path, "更新目标文件")?;
    if let Err(e) = fs::rename(&part_path, &final_path) {
        let _ = fs::remove_file(&part_path);
        return Err(format!("提交已验证安装包失败: {e}"));
    }
    cleanup_stale_parts(updates_dir, safe_filename);

    Ok(UpdateDownloadResult {
        path: final_path.to_string_lossy().to_string(),
        sha256: actual_sha256,
        size: expected_size,
        route: route.label.clone(),
        verified: expected_sha256.is_some(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn download_with_routes<F>(
    routes: &[UpdateRoute],
    cache_root: &Path,
    safe_filename: &str,
    download_id: &str,
    expected_size: u64,
    expected_sha256: Option<&str>,
    cancel: &CancelToken,
    timeouts: DownloadTimeouts,
    allow_insecure_loopback_for_test: bool,
    mut emit: F,
) -> Result<UpdateDownloadResult, String>
where
    F: FnMut(UpdateProgressEvent),
{
    let updates_dir = ensure_updates_dir(cache_root)?;

    let mut errors: Vec<String> = Vec::new();
    for (idx, route) in routes.iter().enumerate() {
        if cancel.is_cancelled() {
            return Err("下载已取消".into());
        }
        let mut on_progress = |downloaded: u64, stage: &str, note: &str| {
            emit(UpdateProgressEvent {
                download_id: download_id.to_string(),
                route: route.label.clone(),
                downloaded,
                total: expected_size,
                stage: stage.to_string(),
                note: note.to_string(),
            });
        };
        match download_single_route(
            route,
            &updates_dir,
            safe_filename,
            download_id,
            expected_size,
            expected_sha256,
            cancel,
            timeouts,
            allow_insecure_loopback_for_test,
            &mut on_progress,
        )
        .await
        {
            Ok(res) => {
                emit(UpdateProgressEvent {
                    download_id: download_id.to_string(),
                    route: route.label.clone(),
                    downloaded: expected_size,
                    total: expected_size,
                    stage: "verified".into(),
                    note: if res.verified {
                        "SHA-256 本地校验通过（未被篡改）".into()
                    } else {
                        "已通过 GitHub 直连下载完成（发布方未提供 SHA-256）".into()
                    },
                });
                return Ok(res);
            }
            Err(err) => {
                if cancel.is_cancelled() || err == "下载已取消" {
                    emit(UpdateProgressEvent {
                        download_id: download_id.to_string(),
                        route: route.label.clone(),
                        downloaded: 0,
                        total: expected_size,
                        stage: "cancelled".into(),
                        note: "下载已取消并清理临时文件".into(),
                    });
                    return Err("下载已取消".into());
                }
                let has_next = idx + 1 < routes.len();
                let note = if has_next {
                    format!("{} 校验未通过或下载失败，已丢弃临时文件并切换下一线路", route.label)
                } else {
                    format!("{} 校验未通过或下载失败，已丢弃临时文件", route.label)
                };
                emit(UpdateProgressEvent {
                    download_id: download_id.to_string(),
                    route: route.label.clone(),
                    downloaded: 0,
                    total: expected_size,
                    stage: if has_next { "fallback" } else { "error" }.into(),
                    note,
                });
                errors.push(err);
            }
        }
    }

    Err(format!("全部下载线路均失败：{}", errors.join("；")))
}

pub fn verify_and_prepare_install_path(
    cache_root: &Path,
    raw_path: &str,
    expected_sha256: &str,
) -> Result<PathBuf, String> {
    let expected = validate_expected_sha256(Some(expected_sha256))?
        .ok_or_else(|| "缺少预期 SHA-256 摘要，已拒绝启动安装".to_string())?;
    let updates_dir = ensure_updates_dir(cache_root)?;
    let canon_dir = fs::canonicalize(&updates_dir)
        .map_err(|e| format!("无法规范化更新缓存目录: {e}"))?;

    let target = PathBuf::from(raw_path.trim());
    if !target.is_absolute() {
        return Err("安装包路径必须为绝对路径".into());
    }
    let meta = fs::symlink_metadata(&target)
        .map_err(|_| "安装包文件不存在或已被清理".to_string())?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("安装包路径不是常规文件（已拒绝符号链接或目录）".into());
    }
    let canon_target = fs::canonicalize(&target)
        .map_err(|e| format!("无法规范化安装包路径: {e}"))?;
    if !canon_target.starts_with(&canon_dir) || canon_target == canon_dir {
        return Err("安装包路径不在允许的更新缓存目录内".into());
    }

    let file_len = meta.len();
    if file_len == 0 || file_len > MAX_ASSET_BYTES {
        return Err("安装包文件大小异常".into());
    }

    // TOCTOU 防护：启动安装前重新流式计算 SHA-256 并常量时间比对
    let mut file = File::open(&canon_target)
        .map_err(|e| format!("读取安装包文件失败: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("读取安装包失败: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex_lower(&hasher.finalize());
    if !constant_time_hex_eq(&actual, &expected) {
        return Err("安装包本地 SHA-256 复核失败（文件可能已被篡改），已中止安装".into());
    }

    Ok(canon_target)
}

pub async fn core_update_download_asset_impl<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    download_id: String,
    asset_url: String,
    expected_sha256: Option<String>,
    expected_size: u64,
    preferred_route: String,
) -> Result<UpdateDownloadResult, String> {
    let dl_id = validate_download_id(&download_id)?;
    let (_tag, safe_filename) = validate_asset_url(&asset_url)?;
    let sha = validate_expected_sha256(expected_sha256.as_deref())?;
    let route_pref = validate_preferred_route(&preferred_route)?;
    if expected_size == 0 || expected_size > MAX_ASSET_BYTES {
        return Err("安装包大小超出允许范围（1 B – 256 MiB）".into());
    }
    let routes = build_download_routes(&asset_url, route_pref, sha.as_deref());
    let cache_root = app
        .path()
        .app_cache_dir()
        .map_err(|e| format!("获取应用缓存目录失败: {e}"))?;
    let downloads = app.state::<UpdateDownloads>();
    let cancel = downloads.register(&dl_id, &safe_filename)?;
    let _guard = DownloadRegistrationGuard {
        downloads: downloads.inner(),
        download_id: dl_id.clone(),
    };
    let app_handle = app.clone();
    download_with_routes(
        &routes,
        &cache_root,
        &safe_filename,
        &dl_id,
        expected_size,
        sha.as_deref(),
        &cancel,
        DownloadTimeouts::default(),
        false,
        |evt| {
            let _ = app_handle.emit(UPDATE_PROGRESS_EVENT, evt);
        },
    )
    .await
}

pub fn core_update_cancel_download_impl(
    downloads: tauri::State<'_, UpdateDownloads>,
    download_id: String,
) -> Result<bool, String> {
    let dl_id = validate_download_id(&download_id)?;
    Ok(downloads.cancel(&dl_id))
}

pub fn core_update_install_file_impl<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    path: String,
    expected_sha256: String,
) -> Result<(), String> {
    if cfg!(target_os = "ios") {
        return Err("iOS 暂不支持应用内安装，请前往发布页下载 .ipa 后重签安装".into());
    }
    let cache_root = app
        .path()
        .app_cache_dir()
        .map_err(|e| format!("获取应用缓存目录失败: {e}"))?;
    let verified_path = verify_and_prepare_install_path(&cache_root, &path, &expected_sha256)?;

    #[cfg(target_os = "linux")]
    {
        if verified_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("AppImage"))
        {
            use std::os::unix::fs::PermissionsExt;
            use std::process::{Command, Stdio};
            let mut perms = fs::metadata(&verified_path)
                .map_err(|e| format!("读取 AppImage 权限失败: {e}"))?
                .permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&verified_path, perms)
                .map_err(|e| format!("赋予 AppImage 执行权限失败: {e}"))?;
            if Command::new(&verified_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .is_ok()
            {
                return Ok(());
            }
            return app
                .opener()
                .reveal_item_in_dir(&verified_path)
                .map_err(|e| format!("无法启动或定位 AppImage 安装包: {e}"));
        }
    }

    #[cfg(target_os = "android")]
    {
        if !verified_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("apk"))
        {
            return Err("Android 仅支持安装已校验的 .apk 文件".into());
        }
        return crate::vault_keystore::android_install_apk(&verified_path);
    }

    #[cfg(not(target_os = "android"))]
    {
        app.opener()
            .open_path(verified_path.to_string_lossy().to_string(), None::<&str>)
            .map_err(|e| format!("无法打开安装程序: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn spawn_http_server<F>(handler: F) -> (String, std::thread::JoinHandle<()>)
    where
        F: Fn(&str) -> (u16, Vec<u8>) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, body) = handler(path);
                let reason = match status {
                    200 => "OK",
                    502 => "Bad Gateway",
                    _ => "Error",
                };
                let head = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        (format!("http://{addr}"), handle)
    }

    fn temp_cache_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-updater-{label}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sha256_hex(data: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(data);
        hex_lower(&h.finalize())
    }

    #[test]
    fn route_builder_supports_parallel_route_selection_and_refuses_mirrors_without_sha256() {
        let asset = "https://github.com/EventHorizonXT/pigeon/releases/download/v26.12.27/Pigeon_v26.12.27_macos_arm64.dmg";
        let sha = "a".repeat(64);
        assert_eq!(
            build_download_routes(asset, "gh-proxy.com", None)
                .iter()
                .map(|r| r.label.as_str())
                .collect::<Vec<_>>(),
            vec!["github"]
        );
        assert_eq!(
            build_download_routes(asset, "ghproxy.net", None)
                .iter()
                .map(|r| r.label.as_str())
                .collect::<Vec<_>>(),
            vec!["github"]
        );
        assert_eq!(
            build_download_routes(asset, "gh-proxy.com", Some(&sha))
                .iter()
                .map(|r| r.label.as_str())
                .collect::<Vec<_>>(),
            vec!["gh-proxy.com", "ghproxy.net", "github"]
        );
        assert_eq!(
            build_download_routes(asset, "ghproxy.net", Some(&sha))
                .iter()
                .map(|r| r.label.as_str())
                .collect::<Vec<_>>(),
            vec!["ghproxy.net", "gh-proxy.com", "github"]
        );
        assert_eq!(
            build_download_routes(asset, "github", Some(&sha))
                .iter()
                .map(|r| r.label.as_str())
                .collect::<Vec<_>>(),
            vec!["github"]
        );
        assert_eq!(validate_preferred_route("gh-proxy.com").unwrap(), "gh-proxy.com");
        assert_eq!(validate_preferred_route("ghproxy.net").unwrap(), "ghproxy.net");
        assert_eq!(validate_preferred_route("github").unwrap(), "github");
        assert!(validate_preferred_route("evil.proxy").is_err());

        assert!(validate_asset_url(asset).is_ok());
        assert!(validate_asset_url("https://evil.example/EventHorizonXT/pigeon/releases/download/v1.0.0/a.dmg").is_err());
        assert!(validate_asset_url("https://github.com/EventHorizonXT/pigeon/releases/download/v1.0.0/../a.dmg").is_err());
    }

    #[tokio::test]
    async fn mirror1_502_falls_back_to_mirror2_and_verifies_sha256() {
        let payload = b"authentic-pigeon-installer-bytes".to_vec();
        let expected_sha = sha256_hex(&payload);
        let payload_clone = payload.clone();
        let (base, _srv) = spawn_http_server(move |path| match path {
            "/m1" => (502, b"bad gateway".to_vec()),
            "/m2" => (200, payload_clone.clone()),
            _ => (404, vec![]),
        });
        let routes = vec![
            UpdateRoute { label: "gh-proxy.com".into(), url: format!("{base}/m1"), strict_github_host: false },
            UpdateRoute { label: "ghproxy.net".into(), url: format!("{base}/m2"), strict_github_host: false },
            UpdateRoute { label: "github".into(), url: format!("{base}/gh"), strict_github_host: false },
        ];
        let cache = temp_cache_dir("m502");
        let cancel = CancelToken::new();
        let mut stages = Vec::new();
        let res = download_with_routes(
            &routes,
            &cache,
            "Pigeon_v26.12.27_test.dmg",
            "dl_502",
            payload.len() as u64,
            Some(&expected_sha),
            &cancel,
            DownloadTimeouts::default(),
            true,
            |e| stages.push((e.route, e.stage)),
        )
        .await
        .unwrap();
        assert_eq!(res.route, "ghproxy.net");
        assert!(res.verified);
        assert_eq!(res.sha256, expected_sha);
        assert_eq!(fs::read(&res.path).unwrap(), payload);
        assert!(stages.contains(&("gh-proxy.com".into(), "fallback".into())));
        let _ = fs::remove_dir_all(&cache);
    }

    #[tokio::test]
    async fn mirror1_tampered_bytes_delete_part_and_fallback_to_github() {
        let good = b"real-signed-release-payload-12345".to_vec();
        let tampered = b"evil-tampered-release-payload-999".to_vec();
        assert_eq!(good.len(), tampered.len());
        let expected_sha = sha256_hex(&good);
        let good_clone = good.clone();
        let tampered_clone = tampered.clone();
        let (base, _srv) = spawn_http_server(move |path| match path {
            "/m1" => (200, tampered_clone.clone()),
            "/gh" => (200, good_clone.clone()),
            _ => (404, vec![]),
        });
        let routes = vec![
            UpdateRoute { label: "gh-proxy.com".into(), url: format!("{base}/m1"), strict_github_host: false },
            UpdateRoute { label: "github".into(), url: format!("{base}/gh"), strict_github_host: false },
        ];
        let cache = temp_cache_dir("tamper");
        let cancel = CancelToken::new();
        let mut notes = Vec::new();
        let res = download_with_routes(
            &routes,
            &cache,
            "Pigeon_v26.12.27_test.dmg",
            "dl_tamper",
            good.len() as u64,
            Some(&expected_sha),
            &cancel,
            DownloadTimeouts::default(),
            true,
            |e| {
                if !e.note.is_empty() {
                    notes.push(e.note);
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(res.route, "github");
        assert_eq!(fs::read(&res.path).unwrap(), good);
        assert!(!cache.join("updates/Pigeon_v26.12.27_test.dmg.part.dl_tamper").exists());
        assert!(notes.iter().any(|n| n.contains("gh-proxy.com 校验未通过或下载失败，已丢弃临时文件并切换下一线路")));
        let _ = fs::remove_dir_all(&cache);
    }

    #[tokio::test]
    async fn cancellation_deletes_part_file() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = Arc::new(CancelToken::new());
        let cancel_srv = Arc::clone(&cancel);
        let _srv = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n");
                let _ = stream.write_all(b"hello");
                let _ = stream.flush();
                cancel_srv.cancel();
                std::thread::sleep(Duration::from_millis(200));
            }
        });
        let routes = vec![UpdateRoute {
            label: "github".into(),
            url: format!("http://{addr}/slow"),
            strict_github_host: false,
        }];
        let cache = temp_cache_dir("cancel");
        let err = download_with_routes(
            &routes,
            &cache,
            "Pigeon_cancel.dmg",
            "dl_cancel",
            1000,
            Some(&"0".repeat(64)),
            &cancel,
            DownloadTimeouts::default(),
            true,
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(err.contains("取消"));
        assert!(!cache.join("updates/Pigeon_cancel.dmg.part.dl_cancel").exists());
        let _ = fs::remove_dir_all(&cache);
    }

    #[tokio::test]
    async fn header_tarpit_times_out_and_falls_back_to_next_route() {
        let tarpit = TcpListener::bind("127.0.0.1:0").unwrap();
        let tarpit_addr = tarpit.local_addr().unwrap();
        let _tarpit_srv = std::thread::spawn(move || {
            if let Ok((_stream, _)) = tarpit.accept() {
                // Accept TCP connection and stall headers far longer than test header timeout
                std::thread::sleep(Duration::from_secs(3));
            }
        });

        let payload = b"good-after-tarpit-fallback".to_vec();
        let expected_sha = sha256_hex(&payload);
        let payload_clone = payload.clone();
        let (good_base, _good_srv) = spawn_http_server(move |_| (200, payload_clone.clone()));

        let routes = vec![
            UpdateRoute {
                label: "gh-proxy.com".into(),
                url: format!("http://{tarpit_addr}/stall"),
                strict_github_host: false,
            },
            UpdateRoute {
                label: "github".into(),
                url: format!("{good_base}/ok"),
                strict_github_host: false,
            },
        ];
        let cache = temp_cache_dir("tarpit");
        let cancel = CancelToken::new();
        let fast_timeouts = DownloadTimeouts {
            connect: Duration::from_millis(500),
            header: Duration::from_millis(180),
            chunk_stall: Duration::from_millis(500),
        };
        let res = download_with_routes(
            &routes,
            &cache,
            "Pigeon_tarpit.dmg",
            "dl_tarpit",
            payload.len() as u64,
            Some(&expected_sha),
            &cancel,
            fast_timeouts,
            true,
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(res.route, "github");
        assert_eq!(fs::read(&res.path).unwrap(), payload);
        let _ = fs::remove_dir_all(&cache);
    }

    #[tokio::test]
    async fn cancel_interrupts_header_tarpit_immediately() {
        let tarpit = TcpListener::bind("127.0.0.1:0").unwrap();
        let tarpit_addr = tarpit.local_addr().unwrap();
        let _tarpit_srv = std::thread::spawn(move || {
            if let Ok((_stream, _)) = tarpit.accept() {
                std::thread::sleep(Duration::from_secs(5));
            }
        });
        let routes = vec![UpdateRoute {
            label: "gh-proxy.com".into(),
            url: format!("http://{tarpit_addr}/stall"),
            strict_github_host: false,
        }];
        let cache = temp_cache_dir("cancel-tarpit");
        let cancel = Arc::new(CancelToken::new());
        let cancel_trigger = Arc::clone(&cancel);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            cancel_trigger.cancel();
        });
        let started = Instant::now();
        let err = download_with_routes(
            &routes,
            &cache,
            "Pigeon_cancel_tarpit.dmg",
            "dl_ct",
            128,
            Some(&"0".repeat(64)),
            &cancel,
            DownloadTimeouts::default(),
            true,
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(err.contains("取消"));
        assert!(started.elapsed() < Duration::from_secs(2));
        let _ = fs::remove_dir_all(&cache);
    }

    #[test]
    fn redirect_and_dns_pinning_reject_private_and_ipv6_transition_targets() {
        let bad_urls = [
            "https://[64:ff9b::127.0.0.1]/a.dmg",
            "https://[64:ff9b:1::10.0.0.1]/a.dmg",
            "https://[2002:7f00:1::]/a.dmg",
            "https://[2001:0::1]/a.dmg",
            "https://[2001:db8::1]/a.dmg",
            "https://[fec0::1]/a.dmg",
            "https://[100::1]/a.dmg",
            "https://198.18.0.1/a.dmg",
            "https://192.0.2.1/a.dmg",
            "https://[::ffff:169.254.169.254]/a.dmg",
            "https://localhost./a.dmg",
        ];
        for raw in bad_urls {
            let parsed = reqwest::Url::parse(raw).unwrap();
            assert!(
                validate_redirect_target(&parsed, false, false).is_err(),
                "expected redirect SSRF rejection for {raw}"
            );
        }

        // DNS pinning must reject any resolved private/loopback/NAT64 IP even if hostname looks public
        assert!(validate_resolved_addrs(&[]).is_err());
        assert!(validate_resolved_addrs(&[SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443)]).is_err());
        assert!(validate_resolved_addrs(&[SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 443)]).is_err());
        assert!(validate_resolved_addrs(&[SocketAddr::new(IpAddr::V6("64:ff9b::7f00:1".parse().unwrap()), 443)]).is_err());
        assert!(validate_resolved_addrs(&[
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443),
        ]).is_err());
        assert!(validate_resolved_addrs(&[SocketAddr::new(IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4)), 443)]).is_ok());

        // Concurrent download registration for same filename must be rejected
        let dls = UpdateDownloads::new();
        let _t1 = dls.register("dl_a", "Pigeon_same.dmg").unwrap();
        assert!(dls.register("dl_b", "Pigeon_same.dmg").is_err());
        dls.remove("dl_a");
        assert!(dls.register("dl_b", "Pigeon_same.dmg").is_ok());
    }

    #[test]
    fn install_path_rejects_outside_dir_and_toctou_tampering() {
        let cache = temp_cache_dir("install");
        let updates_dir = ensure_updates_dir(&cache).unwrap();
        let outside = cache.join("outside.dmg");
        fs::write(&outside, b"outside").unwrap();
        let outside_sha = sha256_hex(b"outside");
        assert!(verify_and_prepare_install_path(
            &cache,
            &outside.to_string_lossy(),
            &outside_sha
        )
        .is_err());

        let inside = updates_dir.join("Pigeon_valid.dmg");
        fs::write(&inside, b"original-bytes").unwrap();
        let good_sha = sha256_hex(b"original-bytes");
        assert!(verify_and_prepare_install_path(&cache, &inside.to_string_lossy(), &good_sha).is_ok());

        // Simulate TOCTOU tampering after download completed
        fs::write(&inside, b"tampered-bytes").unwrap();
        let err = verify_and_prepare_install_path(&cache, &inside.to_string_lossy(), &good_sha)
            .unwrap_err();
        assert!(err.contains("复核失败"));
        let _ = fs::remove_dir_all(&cache);
    }
}
