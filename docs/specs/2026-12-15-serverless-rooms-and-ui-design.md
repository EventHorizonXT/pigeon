# 密鸽 Pigeon — Serverless 单房间自部署架构与 Anthropic 风格 UI/UX 重设计规格

日期：2026-12-15
状态：已批准

## 1. 背景与目标

密鸽（Pigeon）是基于 OpenPGP 椭圆曲线与抗量子混合加密（`PigeonSeal v2`：X25519 + ML-KEM-768、Ed25519 + ML-DSA-65）的端到端加密聊天工具。当前版本只支持通过单体 Rust 中继 `pigeon-relay` 在一个全局 URL 上承载所有私聊与群聊。

本次迭代达成两项核心目标：

1. **Serverless 单房间自部署（一部署 = 一私聊或一群聊）**：
   - 用户可以将一个无界面的加密房间中继独立部署到 **Cloudflare Workers**（Durable Objects SQLite + WebSocket Hibernation，零外置数据库）或 **Vercel**（Serverless Functions + Upstash Redis / Vercel KV + HTTP 自适应同步）。
   - 每个部署实例只服务单个私聊（`dm`，最多 2 人、满员自动锁房）或单个群聊（`group`，最多 128 人），支持房间口令（`ROOM_SECRET`）与可选指纹白名单（`ALLOWED_FPRS`）。
   - 密鸽客户端从单一全局中继升级为 **多端点房间管理架构（`EndpointManager`）**，支持同时连接多个独立部署的私聊/群聊节点，并 100% 兼容原有 Rust `pigeon-relay` 与纯离线复制密文块模式。

2. **Anthropic 设计语言 UI/UX 全面重塑**：
   - 委托 `GPT-6.3 Astra (xhigh)` 通过 Orca Orchestration 依据 `anthropics/skills` 中的 `brand-guidelines` 与 `frontend-design` 方法论全面重设计客户端界面：浅色暖纸白（`#faf9f5`）、炭黑墨色（`#141413`）、暖灰层级（`#e8e6dc` / `#b0aea5`）、陶土橙主色（`#d97757`）、灰蓝信令色（`#6a9bcc`）与鼠尾草绿安全色（`#788c5d`），克制排版与响应式桌面/移动端体验，并集成加入加密房间与自部署向导工作流。

---

## 2. 安全模型与零信任边界

- **服务端永远不可信**：所有消息体仍在客户端完成 `PigeonSeal v2`（或向后兼容的经典 OpenPGP）加密与双签，并封装为带 CRC32 的 Pigeon 密文块；Worker / Vercel 只看到指纹、公钥/密钥束与密文块。
- **身份不可伪造**：注册/加入房间时，服务端解析客户端提交的 OpenPGP 公钥并派生指纹（v4 40 hex / v6 64 hex），拒绝任何自报指纹与公钥不符的请求；挑战验签使用一次性随机 `nonce`（16B `crypto.getRandomValues`）与 OpenPGP 分离签名。
- **凭证保护**：
  - `ROOM_SECRET` 对比采用 SHA-256 后定长字节常量时间比较（无时序侧信道）。
  - 会话令牌（32B 随机 hex）在服务端仅保存 `SHA-256(token)` 哈希，永不落盘明文。
- **元数据最小化**：
  - `GET /health` 仅返回 `{ ok, kind, protocol, mode, roomName, requiresSecret, transport }`，鉴权前不暴露成员数、指纹或公钥。
  - 每个房间独立部署在各自的 Worker/Vercel 实例中，消除跨会话全局关系图谱。
- **DM 自动锁房**：`ROOM_MODE=dm` 时最多允许 2 个成员指纹；达到 2 人后自动拒绝第 3 个指纹加入（返回 `room_full`）。

---

## 3. Serverless 中继架构（`pigeon-room/`）

### 3.1 目录划分

```text
pigeon-room/
  core/          平台无关 TypeScript 协议核心（config, auth, store, engine, tests）
  cloudflare/    Cloudflare Workers + Durable Objects SQLite + WebSocket Hibernation
  vercel/        Vercel Catch-all Serverless Function + Upstash Redis / Vercel KV
```

### 3.2 环境变量规格（双平台完全一致）

| 变量名 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `ROOM_MODE` | 否 | `group` | `dm`（私聊，上限 2 人）或 `group`（群聊） |
| `ROOM_NAME` | 否 | `Pigeon Room` | 房间显示名称 |
| `ROOM_SECRET` | 否 | 空（开放） | 首次加入房间所需口令（建议生产必填，常量时间校验） |
| `ALLOWED_FPRS` | 否 | 空 | 逗号分隔的允许加入的 PGP 指纹白名单（大小写/空格不敏感） |
| `MAX_MEMBERS` | 否 | `dm`=2, `group`=128 | 成员上限（`dm` 强制不超过 2） |
| `QUEUE_TTL_SECS` | 否 | `604800` (7天) | 离线密文块保留时间（秒） |
| `QUEUE_MAX` | 否 | `500` | 单成员离线队列上限（条） |
| `MAX_BLOCKS` | 否 | `128` | 单条消息密文块上限 |
| `MAX_BLOCK_BYTES` | 否 | `8192` | 单个密文块文本上限（字节） |

Vercel 额外存储环境变量（支持任一组命名）：
- `UPSTASH_REDIS_REST_URL` + `UPSTASH_REDIS_REST_TOKEN`
- 或 Vercel Marketplace KV 注入的 `KV_REST_API_URL` + `KV_REST_API_TOKEN`

### 3.3 统一房间协议（Protocol v2）

#### HTTP 端点（Cloudflare 与 Vercel 共同支持）
- `GET /health`（以及 Vercel `/api/health`）：返回房间元信息与传输能力 `transport: ("ws" | "http")[]`。
- `POST /api/challenge`：颁布 120s 有效的一次性 `{ nonce, expiresAt }`。
- `POST /api/join`：请求 `{ fingerprint, public_key, bundle?, sig_b64, nonce, secret? }`。签名载荷为 ASCII `pigeon-room-join:{fpr}:{nonce}`。校验签名、白名单、口令（新成员必检）、人数上限后入库并返回 `{ token, room, queued }`。
- `POST /api/auth`：请求 `{ fingerprint, sig_b64, nonce }`。签名载荷 `pigeon-room-auth:{fpr}:{nonce}`。已加入成员重新签发会话令牌。
- `POST /api/send`（Header `Authorization: Bearer <token>`）：请求 `{ msg_id, blocks }`。扇出至房间内其余成员，返回 `{ msg_id, delivered, queued }`。
- `POST /api/sync`（Header `Authorization: Bearer <token>`）：刷新调用者在线心跳（TTL 45s），原子拉取并删除该成员待收队列，返回 `{ room, online, messages }`。
- `POST /api/leave`（Header `Authorization: Bearer <token>`）：退出房间，删除该成员会话与队列；`group` 模式同时从成员列表移除并通知其他在线成员；`dm` 模式标记已离房并通知对方。

#### WebSocket 端点（Cloudflare Workers Durable Objects 原生支持：`GET /ws`）
- 建连后服务端立即发送 `hello { room_name, mode, requires_secret, nonce, protocol: 2 }`。
- 客户端发送 JSON 文本帧：
  - `join { fingerprint, public_key, bundle?, sig_b64, secret? }`
  - `auth { fingerprint, sig_b64 }`
  - `resume { token }`
  - `send { msg_id, blocks }`
  - `leave {}`
  - `ping {}`
- 服务端推送 JSON 文本帧：
  - `hello`, `join_ok { token, room, online, queued }`, `auth_ok { token, room, online, queued }`
  - `room_state { mode, name, members, online }`（成员加入、公钥/PQ 束更新、离房、上下线时实时广播）
  - `message { from, msg_id, blocks, created_at }`
  - `sent_ack { msg_id, delivered, queued }`
  - `pong {}`, `error { code, message }`

### 3.4 平台实现细节

- **Cloudflare Workers (`pigeon-room/cloudflare`)**：
  - 使用 `wrangler.jsonc`，配置 `compatibility_flags: ["nodejs_compat"]`、`durable_objects` 绑定 `ROOM -> PigeonRoomDO`、`migrations: [{ tag: "v1", new_sqlite_classes: ["PigeonRoomDO"] }]`、`observability: { enabled: true }`。
  - `PigeonRoomDO` 内置 SQLite 表（`_sql_schema_migrations`, `members`, `sessions`, `queue`, `nonces`），采用 WebSocket Hibernation API（`this.ctx.acceptWebSocket` + `serializeAttachment`）与 `alarm()` 定时清理过期 nonce 和超过 7 天的离线消息。
- **Vercel (`pigeon-room/vercel`)**：
  - 使用单个 catch-all 函数 `api/[[...route]].ts`（兼顾 Vercel 免费计划函数数限制）与 `vercel.json` 路由重写（将 `/health`、`/api/*` 均转发至该入口）。
  - `UpstashRedisStore` 使用标准 `fetch` 调用 Upstash REST `/pipeline` 与 Lua `EVAL` 脚本，保证 `join`（DM 2 人锁房检查+写入）和 `queueDrain`（读+删）原子无竞态。

---

## 4. 密鸽客户端多端点架构（`src/lib/`）

### 4.1 类型与持久化（[src/lib/types.ts](file:///Volumes/HarmonySSD/DevWorkspace/Projects/Home/Developer/pigeon/src/lib/types.ts)）

新增 `RoomEndpoint` 与运行时连接状态 `RoomEndpointRuntime`：
- `RoomEndpoint`（持久化到 `settings["roomEndpoints"]` JSON，避免破坏现有 Tauri SQLite schema）：
  - `id: string`
  - `url: string`（标准化 `https://...`）
  - `secret: string`（可为空）
  - `mode: "dm" | "group"`
  - `name: string`
  - `transport: "ws" | "http"`
  - `contactId: number | null`（DM 房间绑定到本地联系人）
  - `groupId: string | null`（群聊房间绑定到本地群 ID，格式 `sr_<endpointId>`）
  - `createdAt: number`
- `RoomEndpointRuntime`（内存态）：
  - `status: "disconnected" | "connecting" | "online" | "error"`
  - `transport: "ws" | "http"`
  - `onlineFprs: string[]`
  - `members: RoomMemberInfo[]`
  - `lastError: string | null`
  - `lastSyncAt: number | null`

### 4.2 核心模块

- `src/lib/roomInvite.ts`：
  - `buildRoomInvite({ url, secret?, name? })` → `pigeon://room?url=...&secret=...&name=...`
  - `parseRoomInvite(raw)` → 解析 `pigeon://room?...` 或裸 `https://...` / `http://...` 地址
  - `generateRoomSecret()` → 使用 `crypto.getRandomValues` 生成 24 字节 URL-safe 高熵口令
- `src/lib/roomClient.ts`：
  - `probeRoomEndpoint(url)` → 请求 `GET /health` 验证目标是否为有效密鸽房间并返回元数据
  - `RoomClient`：支持 `ws`（实时 WebSocket + 指数退避重连 + 25s ping）与 `http`（自适应轮询：前台 1.5s、后台 8s、发送/恢复聚焦立即同步），自动完成 `challenge -> signDetachedB64 -> join/auth/resume`，独立按 `(url, fpr)` 缓存会话令牌。
- `src/lib/endpointManager.ts`：
  - 统一管理 N 个 `RoomClient` 实例的启停、重连、发送、退房与成员密钥同步。
- `src/lib/store.tsx` 扩展：
  - 新增状态：`roomEndpoints: RoomEndpoint[]`、`roomRuntimes: Record<string, RoomEndpointRuntime>`。
  - 新增动作：`probeRoom(url)`、`joinRoomEndpoint({ url, secret, alias? })`、`removeRoomEndpoint(id, leaveServer?)`、`reconnectRoomEndpoint(id)`、`endpointForContact(contactId)`、`endpointForGroup(groupId)`。
  - 发送路由：优先使用会话绑定的独立 `RoomEndpoint`；未绑定时无缝回退至经典 `pigeon-relay` 或离线密文块。
  - 成员同步：收到 `room_state` 成员公钥/PQ `BundleV2` 时自动 upsert 本地联系人（若为 DM 房间且对方已加入，自动将 `endpoint.contactId` 绑定至该联系人并更新公钥/PQ 束；若为群房间，同步群成员列表并补齐每位成员的联系人记录）。
  - 锁定/清空：执行 `lock()` 或 `wipeData()` 时自动断开全部房间连接并清理内存态。

---

## 5. UI/UX 重设计规格（委托 `GPT-6.3 Astra (xhigh)`）

### 5.1 视觉语言（源自 `anthropics/skills/brand-guidelines` + `frontend-design`）

- **核心调色板**：
  - 背景主纸面 `#faf9f5`（Warm Paper）
  - 次级暖灰表面 `#f3f1ea` / `#e8e6dc`（Warm Linen / Light Gray）
  - 卡片与纯浮层 `#ffffff`（配合极轻暖灰描边 `#e4e1d6`，告别重阴影 SaaS 卡片墙）
  - 主文字 `#141413`（Charcoal Ink），次级正文 `#5c5a54`，弱辅助 `#8c897f` / `#b0aea5`
  - 主强调 `#d97757`（Terracotta Orange，悬停 `#c46546`，浅底 `#f7e8e1`）
  - 次级信息 `#6a9bcc`（Slate Blue，HTTP 同步/Vercel 通道/信息提示）
  - 安全与在线 `#788c5d`（Sage Green，已验签/在线/抗量子安全）
  - 警示与吊销 `#b8443a`（Muted Vermilion）
- **字体排印**：
  - 标题与导航：`Poppins`, `"PingFang SC"`, `"Hiragino Sans GB"`, `"Noto Sans SC"`, sans-serif
  - 正文与聊天内容：`Lora`, `"Songti SC"`, `"Noto Serif SC"`, Georgia, `"PingFang SC"`, serif（或清晰温润的编辑排版，保证中文小字清晰锐利不糊）
  - 密钥指纹、安全码、密文块：`ui-monospace`, `"SF Mono"`, Menlo, monospace
- **反模板与工艺要求**：
  - 严格避免 AI 模板化特征（禁止在每个区块顶上放全大写 tracked eyebrow、禁止千篇一律圆角白卡片和重复阴影、禁止分散的入场动画、禁止无意义 `→` 后缀）。
  - 文案全部用用户易懂的主动语态中文（“加入加密房间”“部署独立房间”“复制邀请链接”）。
  - 完整响应式：桌面端保持高效率双栏；移动端/窄屏自动切换为列表页/对话页单栏导航（带返回按钮）。
  - 无障碍细节：清晰的键盘焦点环、语义按钮、`prefers-reduced-motion` 适配。

### 5.2 重点新增与改造界面

1. **侧栏（`Sidebar`）**：暖纸层级 + 统一展示「独立房间（DM/群聊）」「联系人」「经典中继群组」，清晰展示每个会话的信道来源徽章（CF 实时 / Vercel 同步 / 经典中继 / 离线密文）与连接圆点；底部提供「加入房间」「部署房间」「添加联系人」清晰入口。
2. **加入加密房间弹窗（`JoinRoomModal`）**：支持粘贴 `pigeon://room?...` 邀请链接自动拆分 URL 与口令，点击探测即展示房间名称、模式（私聊限 2 人 / 群聊）、传输协议（WS 实时 / HTTP 同步），一键完成 PGP 签名校验加入；DM 等待对方加入时展示清晰等待状态与「复制邀请链接」动作。
3. **自部署向导弹窗（`DeployRoomModal`）**：交互式配置「私聊 / 群聊」模式、房间名称、自动生成高熵 `ROOM_SECRET`、勾选是否用本机指纹作 `ALLOWED_FPRS` 白名单；实时生成可直接复制的 **Cloudflare Workers 部署步骤（`wrangler` 命令 + `wrangler secret put`）** 与 **Vercel 部署环境变量表**；提供快捷跳转按钮“部署好了，直接绑定此地址”。
4. **对话页（`ChatView` / `MessageBubble`）**、**联系人/群组/房间详情（`ContactDetail` / `GroupDetail`）**、**首次引导（`Onboarding`）**、**解锁弹窗（`UnlockModal`）**、**设置页（`SettingsView`）**、**经典服务器弹窗（`ServerModal`）**：全部统一迁移至 Anthropic 暖纸编辑风视觉系统，并在房间详情内提供端点地址、传输方式、成员列表、复制邀请链接、断开/重连与退出房间能力。

---

## 6. 验证标准

- `pigeon-room/core`：全部单元测试通过（OpenPGP 真实密钥签名、防伪造指纹、常量时间口令校验、白名单拦截、DM 第 3 人锁房、群广播与离线队列 TTL/上限/drain、PQ Bundle 同步）。
- `pigeon-room/cloudflare`：类型检查、`wrangler deploy --dry-run` 及 Durable Object SQLite/WS 测试通过。
- `pigeon-room/vercel`：类型检查与 HTTP 路由 + Upstash Redis 适配层测试通过。
- 根项目 `pigeon`：`npm run typecheck`、`npm test`（原有 48 项零回归 + 新增全部多端点/邀请/客户端测试）、`npm run build` 全部通过；通过本地预览截图完成视觉与响应式验收。
