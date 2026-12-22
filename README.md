# 密鸽 Pigeon

<img src="public/icons/pigeon.svg" alt="从信封里探出头的小信鸽" align="right" width="96" />

> 基于 OpenPGP 与抗量子混合密码（X25519 + ML-KEM-768 / Ed25519 + ML-DSA-65）的端到端加密聊天工具 —— **只需 1 个 Cloudflare Worker（私人中继），即可在应用层不限群组数量承载私聊与加密群聊（实际规模受 Cloudflare 平台配额约束）。**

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

**核心原则：加密在本地完成，服务器不可信。** 消息在发送端完成端到端加密与抗量子双签后，可自动切分为带消息 ID 与 CRC32 校验的密文块——推荐默认部署 **1 个 Cloudflare Workers 私人中继**（免费计划可起步，应用层不限群组数量，实际规模受 Cloudflare 平台配额约束）承载私聊与多个加密群聊；也可按需使用 **独立单房间（`pigeon-room/{cloudflare,vercel}`）** 获得物理级单房间高隔离/管理员审批群，或自建 **Rust/Docker 中继**，甚至零服务器离线复制粘贴密文块。服务器永远看不到明文内容。

---

## 一键部署（推荐默认：Cloudflare Workers 私人中继）

> **同中继成员发现与「在此中继中隐藏我」隐私控制**：私密中继（配置 `RELAY_SECRET` 或 `ALLOWED_FPRS`）默认开启成员目录，公开开放中继（`ALLOW_PUBLIC_RELAY=true` 且无口令/白名单）默认关闭（可用 `ALLOW_DIRECTORY` 显式覆盖；自建 Rust 中继支持 `--disable-directory`）。支持在「添加联系人 → 同中继成员」和「新建房间 → 私人中继群聊」中浏览、搜索并一键添加（每次添加均本机重新拉取公钥材料并派生核验 OpenPGP 指纹，忽略服务端昵称；若对方附带 `BundleV2` 密钥束，则额外校验 Ed25519 + ML-DSA-65 双自签名与 PGP 绑定签名）；用户可在「私人中继」弹窗按中继地址独立开启「在此中继中隐藏我」（握手首帧即生效、零暴露窗口，隐藏后仍可通过主动分享的完整指纹精确查找）。

所有部署模板子目录均已完全自包含，可直接通过按钮一键克隆部署：

| 方案 | 模型与特点 | 适合场景 | 一键部署 |
| --- | --- | --- | --- |
| **Cloudflare Workers 私人中继**（推荐默认） | **1 个 Worker = 全部私聊 + 应用层不限群组数**（受 Cloudflare 平台配额约束）；内置 Durable Objects SQLite + WebSocket Hibernation；支持 `RELAY_SECRET`、`ALLOWED_FPRS` 与 `pigeon://relay?...` 邀请链接 | 绝大多数个人、家庭、小团队日常主力（零 VPS、零外置数据库） | [![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/EventHorizonXT/pigeon/tree/main/pigeon-relay/cloudflare) |
| **独立单房间 · Cloudflare Workers**（进阶高隔离） | **1 个 Worker = 1 个独立私聊（满 2 人锁房）或审批群**（支持 `JOIN_APPROVAL`、`ADMIN_FPRS`、`ALLOWED_FPRS`） | 需要物理级单房间隔离、审批入群或阅后即删项目的场景 | [![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/EventHorizonXT/pigeon/tree/main/pigeon-room/cloudflare) |
| **独立单房间 · Vercel**（进阶备选） | 单入口 Serverless Function + Upstash Redis / Vercel KV、HTTP 自适应同步（客户端自动识别） | 偏好 Vercel 托管的独立单房间部署 | [![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2FEventHorizonXT%2Fpigeon%2Ftree%2Fmain%2Fpigeon-room%2Fvercel&project-name=pigeon-room&repository-name=pigeon-room&env=ROOM_MODE,ROOM_NAME,ROOM_SECRET,UPSTASH_REDIS_REST_URL,UPSTASH_REDIS_REST_TOKEN,REDIS_KEY_PREFIX&envDescription=%E9%85%8D%E7%BD%AE%E6%88%BF%E9%97%B4%E7%B1%BB%E5%9E%8B%EF%BC%88dm%20%E6%88%96%20group%EF%BC%89%E3%80%81%E5%90%8D%E7%A7%B0%E3%80%81%E9%AB%98%E7%86%B5%E5%8A%A0%E5%85%A5%E5%8F%A3%E4%BB%A4%E4%BB%A5%E5%8F%8A%20Upstash%20Redis%20REST%20%E5%87%AD%E8%AF%81&envLink=https%3A%2F%2Fgithub.com%2FEventHorizonXT%2Fpigeon%2Fblob%2Fmain%2Fpigeon-room%2Fvercel%2FREADME.md) |

> **推荐默认使用步骤（1 分钟）**：
> 1. 在密鸽 App 侧栏底部点击「**私人中继**」→ 切换到「**1 分钟部署 Workers 中继（推荐）**」，查看自动生成的高熵 `RELAY_SECRET`；
> 2. 点击上方 **Deploy Workers Relay to Cloudflare**（或 App 内一键部署按钮），部署后在 Worker 的 *Settings → Variables and Secrets* 添加 `RELAY_NAME` 与加密 Secret `RELAY_SECRET`（可选 `ALLOWED_FPRS`）；
> 3. 回到 App「**连接私人中继**」粘贴域名与口令即可连接；连接成功后一键复制 `pigeon://relay?...` 邀请链接发给好友，对方在「**加入房间**」粘贴即可接入；
> 4. 点击侧栏「**新建房间**」→「**私人中继群聊（推荐）**」，即可随时创建多个加密群组（应用层不限群组数量，实际规模受平台配额约束）！

详细配置与本地 CLI 部署参见 [pigeon-relay/cloudflare/README.md](pigeon-relay/cloudflare/README.md)、[pigeon-relay/README.md](pigeon-relay/README.md)、[pigeon-room/cloudflare/README.md](pigeon-room/cloudflare/README.md) 与 [pigeon-room/vercel/README.md](pigeon-room/vercel/README.md)。

---

## 全平台客户端下载

前往 **[GitHub Releases 最新版本](https://github.com/EventHorizonXT/pigeon/releases/latest)** 获取全部 6 大平台客户端：

| 平台 | 架构 / 产物格式 | 说明 |
| --- | --- | --- |
| **Windows** | `x86_64` `.msi` / `.exe` (NSIS) | Windows 10/11 原生 Tauri 2 桌面客户端 |
| **Linux** | `x86_64` `.deb` / `.rpm` / `.AppImage` | Ubuntu / Debian / Fedora / 通用 Linux 桌面客户端 |
| **macOS** | Universal (`Apple Silicon + Intel`) & `arm64` `.dmg` | macOS 13.0+，原生应用包（当前测试版未公证，详见 [RELEASE.md](RELEASE.md)） |
| **Android** | `arm64-v8a` `.apk` | Android 原生客户端（Tauri 2 Mobile） |
| **iOS** | `arm64` 未签名 `.ipa` & `.xcarchive` | iOS 16.4+，可用 AltStore / Sideloadly / Xcode 个人证书重签安装 |
| **鸿蒙 HarmonyOS / Web PWA** | `harmony_project.zip`（含最新 `rawfile/dist`）& `web_pwa.zip` | 鸿蒙 ArkWeb 工程（DevEco Studio 一键签出 `.hap`）及离线 PWA（IndexedDB 持久化） |

---

## 仓库结构

```text
pigeon/                 全平台客户端（Tauri 2 + React + openpgp.js + 抗量子 PigeonSeal v2）
pigeon-relay/           私人中继服务端（1 实例 = 全部私聊 + 应用层不限群组数，受宿主配额约束）
  ├── cloudflare/       推荐默认：独立可一键部署 Cloudflare Workers + Durable Objects SQLite + WS Hibernation
  └── src/              进阶自建：Rust 单二进制服务端（MIT，Docker / VPS 可部署）
pigeon-room/            进阶独立单房间中继（一部署 = 一物理隔离私聊或审批群）
  ├── core/             平台无关 TypeScript 协议核心（源码唯一真源，npm run sync:core 同步到双端）
  ├── cloudflare/       独立可一键部署：Cloudflare Workers + Durable Objects SQLite + WS Hibernation
  └── vercel/           独立可一键部署：Vercel Serverless Function + Upstash Redis / Vercel KV
harmony/                鸿蒙 HarmonyOS NEXT（API 12+）ArkTS + ArkWeb 容器工程
```

## 核心特性

**加密与密钥**
- **经典层**：Ed25519（签名）+ X25519（加密）ECC 密钥，可选 NIST P-256；口令保护（s2k + AES-256 / 24 字节 XChaCha20-Poly1305）；标准 `.asc` 导入导出
- **抗量子层（PigeonPQ v1 / PigeonSeal v2）**：混合加密 **X25519 + ML-KEM-768**（FIPS 203）→ XChaCha20-Poly1305；签名 **Ed25519 + ML-DSA-65**（FIPS 204）双签 AND 组合——经典与抗量子两类算法任一存活即安全
- **密钥滚动与吊销**：封装预钥一键滚动（14 天旧钥解密宽限期），自吊销与上级吊销双签广播
- **组织信任链与防中间人**：root → admin → member 证书链、稳定抗量子身份锚 `pqAnchor`（`pqIdentityAnchor`，SHA3-256）、60 位安全码 v2 核验、房间绑定 `room_scope` + `bundleHash` 防重放 v2 挑战签名

**零服务器分块传输 & 端到端加密文件 & Serverless 单房间**
- **端到端加密文件与图片（PigeonFile v1 / PGA2）**：192 KiB 流式分片 XChaCha20-Poly1305 AEAD 加密 + AAD 防篡改绑定 + 整文件 SHA-256 校验，支持跨重启断点续收与本机 `PGA2` 静态帧加密（单文件上限 1,000,000 分片）；在线经 Cloudflare Workers / Vercel / 经典 Rust 中继逐片直投（默认配额因后端而异：Workers 私人中继与独立单房间为单收件人 500 条 / 16 MiB / 7 天，独立单房间另有 `SYNC_MAX_BYTES <= 1,500,000 B` 单页同步响应预算；经典 Rust `pigeon-relay` 为单收件人 500 条 / 7 天，无 16 MiB 字节上限；均需在接收入队且 TTL 到期前完成检索 ACK），离线流式导出/导入 `.pigeon-file` 密文文件（原生与 File System Access API 确认落盘并标记「已导出密文文件」，Android `content://` 文档导出在提交前先于应用私有目录暂存并核对完整字节数，预检失败或中途取消不会打开或截断原文档；进入最终系统 DocumentProvider 流式提交写入后如遇外部存储写入故障则受 Android SAF 非事务模型限制无法自动回滚原件；无 File System Access API 的浏览器回退内存导出上限 64 MiB 并明确标记「已触发浏览器下载」，旧版离线 JSON 格式导入上限 32 MiB）
- **无服务器密文块**：自动分块、序号与 CRC32 校验，乱序/重复/缺块可检测与补发
- **Serverless 单房间**：`ROOM_MODE=dm` 满 2 人自动锁房、`ROOM_MODE=group` 群聊（支持成员目录与消息双重字节预算分页，环境变量 `SYNC_MAX_BYTES` 强制封顶 `1,500,000 B`（约 `1.43 MiB`），入队准入固定按最大成员上限预留 `online` 列表与信封余量、超限返回 `HTTP 413`；仅历史遗留超大行在省略成员与全额 `1,500,000 B` 上限下仍无法装入时才返回紧凑 `oversized` 墓碑防队头阻塞；在队列非空时扩容 `MAX_MEMBERS` 或调低 `SYNC_MAX_BYTES` 会保留待收消息而不会自动删信，建议调小 `SYNC_MAX_BYTES` 前先清空队列）、默认 fail-closed 访问控制（必须配置 `ROOM_SECRET` 或 `ALLOWED_FPRS`）、显式 `ack` 防丢消息
- **经典多房间中继（`pigeon-relay`）**：Rust 单二进制，支持 WebSocket 实时直投、全路径先持久化再直推防断连丢信、有界在途窗口 + 显式批量 `ack` 与离线 7 天队列

**锁屏门禁与数据保护**
- **锁屏门禁**：创建身份强制设置访问口令，锁屏界面零外部网络请求、常规启动不读取私钥或消息正文（旧版浏览器 IndexedDB 首次升至 v4 时需一次性读取本地 `identity` 回填门禁元信息，此后零读取）；支持闲置超时锁定与切后台立即锁定
- **本地数据抹除保护**：支持配置备用抹除口令与连续输错次数阈值（类似 iPhone 抹掉数据机制），触发时彻底销毁本机私钥、SQLite（`PRAGMA secure_delete = ON; VACUUM; PRAGMA wal_checkpoint(TRUNCATE);`）/IndexedDB 消息记录与本地附件文件，并无缝重置为初始演示态工作区

**版本发行规则（CalVer）**
- 常规功能更新按日期编号（如 `26.12.15`），同日功能合并发行一次；紧急安全性修复使用 `-fixN` 后缀（如 `26.12.15-fix1`）即时发布。

## 本地开发与验证

```bash
# 1. 前端与客户端测试（含密码学、密钥束、房间客户端、IndexedDB 与 UI 测试）
npm install
npm run typecheck
npm test

# 2. Cloudflare Workers 私人中继（推荐默认）
cd pigeon-relay/cloudflare && npm install
npm run typecheck
npm test
npm run dry-run

# 3. Serverless 独立单房间（校验 core 同步 + CF SQLite DO + Vercel Upstash Redis + CF dry-run）
cd ../../pigeon-room && npm install
npm run check:sync
npm run typecheck
npm test
npm run dry-run:cloudflare

# 4. Rust 后端（Tauri 本地库 + 自建 Rust 中继服务端）
cd ../src-tauri && cargo test
cd ../pigeon-relay && cargo test --features testing

# 5. 本地启动桌面客户端或 Web/PWA 预览（真实 IndexedDB 持久化与真实加解密）
npm run tauri dev
npm run dev
```

## 应用图标

密鸽使用一枚陶土橙信鸽图标。首次启动、会话空白页和等候页共用[悬停动效](docs/assets/pigeon-hover.gif)，在系统开启「减少动态效果」时保持静止。动效定义见 [pigeon.js](src/icons/pigeon.js)，所用引擎按 [Kubai Icons License](src/icons/kubai/LICENSE) 授权。

在仓库根目录运行 `node src-tauri/icons/gen-icon.mjs`，即可从[静态 SVG](public/icons/pigeon.svg) 重新生成 Tauri、PWA 和鸿蒙图标。

## 安全模型

- 服务器不可信：仅转发客户端加密好的密文块；身份指纹从公钥派生；挑战签名绑定 `room_scope` 与 `bundleHash`；会话令牌只存 SHA-256 哈希
- 服务端可见的元数据范围：连接 IP/时间、房间成员指纹列表、离线队列消息条数与密文体积（无法读取任何消息明文、文件名或附件内容）
- 本地静态保护范围与升级迁移：解锁后的私钥仅驻内存；消息正文、房间节点配置、会话令牌、文件传输日志与本地附件均通过抗量子身份私钥 HKDF 派生的本机数据密钥加密存储（缺失或锁定时 fail-closed 拒绝明文回退，锁屏立即覆零内存密钥，清空/抹除同步粉碎 SQLite WAL 与 IndexedDB；从 `v26.12.15` 升级时保留存量附件并在解锁后流式校验迁移为 `PGA2` 静态密文，若检测到旧附件本身摘要不符或损坏则原样保留不丢弃并提示用户）。联系人昵称、指纹、消息时间戳与投递状态等结构化索引元数据仍以本地数据库字段形式受系统/浏览器沙箱保护，并在抹除时随库一并销毁。Web/PWA 支持首访后离线冷启动。

详见 [RELEASE.md](RELEASE.md) 了解各平台安装包签名说明与自建编译步骤。
