# 密鸽 Pigeon

<img src="public/icons/pigeon.svg" alt="从信封里探出头的小信鸽" align="right" width="96" />

**[简体中文](README.md)** · **[English](README.en.md)** · **[使用手册 Wiki](https://github.com/EventHorizonXT/pigeon/wiki)** · **[威胁模型 THREAT_MODEL](THREAT_MODEL.md)** · **[安全策略 SECURITY](SECURITY.md)**

> **高信任本地客户端 + 自托管零信任中继 + 零服务器离线密文块**
> 基于 OpenPGP 与抗量子混合密码（**X25519 + ML-KEM-768 / Ed25519 + ML-DSA-65**）的全平台端到端加密聊天与文件传输工具。部署一个 Cloudflare Worker 即可承载全部私聊与多群聊，也可完全脱离服务器发送离线密文块与 `.pigeon-file`。

<p align="left">
  <a href="https://deploy.workers.cloudflare.com/?url=https://github.com/EventHorizonXT/pigeon/tree/main/pigeon-relay/cloudflare">
    <img src="https://deploy.workers.cloudflare.com/button" alt="Deploy Workers Relay to Cloudflare" />
  </a>
  &nbsp;
  <a href="https://deploy.workers.cloudflare.com/?url=https://github.com/EventHorizonXT/pigeon/tree/main/pigeon-room/cloudflare">
    <img src="https://deploy.workers.cloudflare.com/button" alt="Deploy Single Room to Cloudflare" />
  </a>
  &nbsp;
  <a href="https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2FEventHorizonXT%2Fpigeon%2Ftree%2Fmain%2Fpigeon-room%2Fvercel&project-name=pigeon-room&repository-name=pigeon-room&env=ROOM_MODE,ROOM_NAME,ROOM_SECRET,UPSTASH_REDIS_REST_URL,UPSTASH_REDIS_REST_TOKEN,REDIS_KEY_PREFIX&envDescription=%E9%85%8D%E7%BD%AE%E6%88%BF%E9%97%B4%E7%B1%BB%E5%9E%8B%EF%BC%88dm%20%E6%88%96%20group%EF%BC%89%E3%80%81%E5%90%8D%E7%A7%B0%E3%80%81%E9%AB%98%E7%86%B5%E5%8A%A0%E5%85%A5%E5%8F%A3%E4%BB%A4%E4%BB%A5%E5%8F%8A%20Upstash%20Redis%20REST%20%E5%87%AD%E8%AF%81&envLink=https%3A%2F%2Fgithub.com%2FEventHorizonXT%2Fpigeon%2Fblob%2Fmain%2Fpigeon-room%2Fvercel%2FREADME.md">
    <img src="https://vercel.com/button" alt="Deploy with Vercel" />
  </a>
</p>

---

## 一图看懂架构

```mermaid
flowchart LR
  subgraph Local["受信任本地客户端（纯 Rust pigeon-core + 硬件/OS 密钥库）"]
    UI["桌面 / Android / iOS / Web / 鸿蒙<br/>多身份沙箱 · RAM 密封 · Argon2id"]
    Crypto["OpenPGP + X25519/ML-KEM-768<br/>Ed25519/ML-DSA-65 · PigeonFile v1 / PGB1"]
    UI <-->|"仅传句柄与密文"| Crypto
  end

  subgraph Untrusted["零信任中继层（服务器永远打不开明文）"]
    CF["Cloudflare Workers 私人中继（默认推荐）<br/>1 Worker = 全部私聊 + 多群聊 + 可选 R2 旁路"]
    RS["Rust / Docker 自建中继<br/>单二进制 VPS / NAS + 本地加密大对象"]
    RM["独立单房间（高隔离 / 管理员审批）"]
  end

  OFF["零服务器离线模式<br/>文字密文块 / .pigeon-file"]

  Crypto <-->|"E2EE 密文 + 零明文离线唤醒"| CF
  Crypto <-->|"E2EE 密文 + 零明文离线唤醒"| RS
  Crypto <-->|"E2EE 密文（一部署一房间）"| RM
  Crypto <-->|"借任意渠道中转"| OFF
```

---

## 快速上手

1. **安装本地客户端**：前往 **[GitHub Releases](https://github.com/EventHorizonXT/pigeon/releases/latest)** 下载对应平台安装包（支持通过 `SHA256SUMS.txt` 与 `gh attestation verify <文件> --repo EventHorizonXT/pigeon --signer-workflow EventHorizonXT/pigeon/.github/workflows/release.yml --deny-self-hosted-runners` 核验构建溯源）。
2. **部署私人中继（推荐默认）**：点击上方 **Deploy Workers Relay to Cloudflare**，在 Worker 设置中填入 `RELAY_NAME` 与加密 Secret `RELAY_SECRET`（可选 `ALLOWED_FPRS` 白名单与 R2 `BLOBS` 大对象旁路）；也可自建 Rust/Docker 中继，或完全不连服务器使用离线密文模式。
3. **连接并邀请好友**：在 App 侧栏点击「私人中继」填入域名与口令，复制 `pigeon://relay?...` 链接或展示本机离线生成的配网二维码（可选附带指纹与密钥束防篡改摘要）；添加联系人后通过语音或当面核对 **60 位安全码 v2** 标记「已验证」，即可开始端到端加密聊天、发图与传文件。

完整图文教程、多设备历史迁移、独立审批群与常见问题详见 **[GitHub Wiki 使用手册](https://github.com/EventHorizonXT/pigeon/wiki)**。

换设备时请导入同一份完整加密身份备份 `.pigeon.json`，并在两台设备使用同一私人中继。旧设备需要保持在线并明确批准历史同步。历史中的附件先以占位信息显示，聊天卡片可向在线旧设备请求取回不超过 16 MiB 的原件。单独导入 `.asc` 或 `.pgp` 会生成新的抗量子密钥，不能用于原设备历史同步。

---

## 核心特性一览

- **抗量子混合加密、窗口级前向保密与分档填充**：`X25519 + ML-KEM-768`（FIPS 203）混合封装、`Ed25519 + ML-DSA-65`（FIPS 204）双签 AND 组合、向后兼容的 `PigeonSeal v2` 分档随机填充（`512 B / 2 KiB / 8 KiB`）、单设备自动周期预钥轮换 + 过期旧子私钥自动擦除、60 位安全码 v2、组织证书链（`root → admin → member`）与双签吊销。
- **纯 Rust 内核 + 硬件/OS 密钥库 + 多身份沙箱**：原生端核心密码学驻留 `#![forbid(unsafe_code)]` 纯 Rust `pigeon-core`（XOR 随机掩码 `RamSealedSecret` 与释放清零），客户端进程启用禁用核心转储防线；数据库封装密钥托管于 Apple Keychain / Android StrongBox·TEE / Windows DPAPI / Linux Secret Service；支持 Argon2id 口令保护与同设备多身份物理隔离。
- **零信任自托管拓扑与大文件旁路**：一个 Cloudflare Worker 承载全部私聊、多群聊、多设备实时同步、6 位验证码历史迁移、离线队列水位监控与可选 R2 / 本地磁盘加密大对象旁路（`PGB1` 密文容器直传，>192 KiB 自动旁路，支持兼容分片一键回退与断线自动重试下载）；按需混用独立单房间审批群或零服务器离线密文块 / `.pigeon-file`。
- **现代日常加密通讯体验**：发图本机智能压缩（WebP / 1920px，自动保护动图与透明图）、Signal 风格端到端加密已读回执（默认开启、支持双向互惠开关）、桌面/Web 零明文系统通知、双中继可选 Bark / ntfy / UnifiedPush / Webhook 零明文离线唤醒（严格 SSRF 防御 + HTTP 410 及 UnifiedPush 404 失效订阅自动清理）、移动端输入法防遮挡，以及应用内零信任防篡改更新（`gh-proxy.com` / `ghproxy.net` / GitHub 三线路自由切换 + 本机双次常量时间 SHA-256 校验）。

---

## 与主流端到端加密方案的坦诚对比

| 维度 | **密鸽 Pigeon** | **Signal** | **SimpleX** | **Matrix (Element)** | **Delta Chat** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **账号依赖** | 零手机号/零邮箱，纯本地密钥身份 | 需手机号注册 | 零身份标识 | 需 Homeserver 账号 | 依赖既有邮箱服务器 |
| **自托管门槛** | **较低**（一个 CF Worker 或单二进制 Rust） | 极高（基本不可自托管） | 中等（需独立 VPS 部署 SMP/XFTP） | 较高（Synapse/PostgreSQL 运维） | 复用邮箱（或自建 Chatmail） |
| **零服务器离线密文** | **原生支持**（文本密文块 + `.pigeon-file`） | 不支持 | 不支持 | 不支持 | 不支持 |
| **抗量子加密** | **X25519 + ML-KEM-768 & Ed25519 + ML-DSA-65** | PQXDH（ML-KEM-1024） | 已引入 PQ 混合封装 | 实验/演进中 | 依赖 OpenPGP/Autocrypt |
| **前向保密取舍** | 窗口级前向保密（单设备自动周期预钥轮换 + 过期旧钥自动擦除），保住离线与多端同步 | Double Ratchet（逐条前向保密） | Double Ratchet | Megolm / Olm | 无逐条棘轮 |
| **定位取舍** | **本地高信任重客户端 + 零信任私人中继**，专注私密小圈子与弱网/离线场景 | 大众实时加密 IM 标杆 | 极致隐藏关系图谱元数据 | 联邦制开放协作生态 | 依托邮件基础设施的加密聊天 |

详细安全假设、可见元数据范围与已知局限请阅读 **[THREAT_MODEL.md](THREAT_MODEL.md)**。

---

## 全平台客户端下载

前往 **[GitHub Releases 最新版本](https://github.com/EventHorizonXT/pigeon/releases/latest)**（所有产物附带 `SHA256SUMS.txt`，`v26.12.27-fix1` 之后的发行版同时附带 GitHub SLSA 构建溯源证明）：

| 平台 | 产物格式 | 说明 |
| --- | --- | --- |
| **Windows** | `x86_64` `.msi` / `_setup.exe` | Windows 10/11 原生 Tauri 2 客户端（支持应用内 SHA-256 校验更新） |
| **Linux** | `x86_64` `.deb` / `.rpm` / `.AppImage` | Ubuntu / Debian / Fedora / 通用 Linux（支持应用内校验更新） |
| **macOS** | Universal & `arm64` `.dmg` | macOS 13.0+（当前未公证，首次运行右键「打开」；支持应用内校验更新） |
| **Android** | `arm64-v8a` `.apk` | 正式签名包（支持 StrongBox/TEE 与应用内校验更新） |
| **iOS** | `arm64` 未签名 `.ipa` & `.xcarchive` | iOS 16.4+（可用 AltStore / Sideloadly / Xcode 个人证书重签安装） |
| **HarmonyOS / Web PWA** | `harmony_project.zip` & `web_pwa.zip` | 鸿蒙工程内置 `rawfile/dist`（DevEco Studio 签出 `.hap`）；PWA 支持离线冷启动 |

---

## 仓库结构与本地开发

```text
pigeon-core/            纯 Rust 抗量子密码与协议内核（#![forbid(unsafe_code)]，含 fuzz/ 模糊测试靶场）
src/ + src-tauri/       全平台客户端（React + Tauri 2 + 硬件 Keystore + 零信任更新器）
pigeon-relay/           私人中继（cloudflare/ 一键部署 Worker + src/ 自建 Rust 单二进制）
pigeon-room/            进阶独立单房间（core/ + cloudflare/ + vercel/）
harmony/                鸿蒙 HarmonyOS NEXT（API 12+）ArkTS + ArkWeb 工程
```

```bash
# 前端类型检查、测试与构建
npm install && npm run typecheck && npm test && npm run build

# Rust 核心库、桌面后端与中继测试
(cd pigeon-core && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked --all-targets)
(cd src-tauri && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked)
(cd pigeon-relay && cargo test --locked --features testing)

# Cloudflare Workers 私人中继与独立单房间测试
(cd pigeon-relay/cloudflare && npm install && npm run typecheck && npm test && npm run dry-run)
(cd pigeon-room && npm install && npm test)

# LibFuzzer 模糊测试靶场（需 nightly + cargo-fuzz）
cd pigeon-core && cargo +nightly fuzz run envelope_parse
```

更多说明：
- 发行与签名细节：[RELEASE.md](RELEASE.md)
- 各中继与单房间部署手册：[Workers 私人中继](pigeon-relay/cloudflare/README.md) · [Rust 中继](pigeon-relay/README.md) · [CF 单房间](pigeon-room/cloudflare/README.md) · [Vercel 单房间](pigeon-room/vercel/README.md)
- 应用图标：陶土橙信鸽[悬停动效](docs/assets/pigeon-hover.gif)定义见 [pigeon.js](src/icons/pigeon.js)（遵循 [Kubai Icons License](src/icons/kubai/LICENSE)），可运行 `node src-tauri/icons/gen-icon.mjs` 从 [pigeon.svg](public/icons/pigeon.svg) 重新生成全平台图标。
