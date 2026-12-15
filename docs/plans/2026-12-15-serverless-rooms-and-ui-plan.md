# Serverless 单房间自部署与 Anthropic 风格 UI/UX 重设计实现计划

> **执行说明：** 严格按任务顺序落地；1–5 由当前协调者完成服务端与客户端核心及全量测试，任务 6 通过 Orca Orchestration 调度 `GPT-6.3 Astra (xhigh)` 完成全套 UI/UX 重设计，任务 7 完成全链路回归与视觉验收。

**目标：** 让密鸽支持将单个私聊/群聊中继独立部署到 Cloudflare Workers 与 Vercel，客户端支持同时绑定多个房间端点，并由 `GPT-6.3 Astra (xhigh)` 以 Anthropic 设计语言重塑 UI/UX。

**架构：** 在 `pigeon-room/` 下建立共享 TypeScript 协议核心（`core`）及两个平台适配层（`cloudflare` Durable Objects SQLite + WebSocket Hibernation、`vercel` 单入口 Serverless Function + Upstash Redis REST HTTP Sync）；客户端引入 `roomInvite`、`roomClient`（WS/HTTP 自动适配）与 `endpointManager` 接入 `StoreProvider`；随后将视觉与组件层交由 `GPT-6.3 Astra (xhigh)` 重塑。

**技术栈：** TypeScript 5.6、React 18、Tailwind CSS v4、Vite 6、Vitest 2、OpenPGP.js v6、Cloudflare Workers / Wrangler v4 / Durable Objects SQLite、Vercel Functions / Upstash Redis REST API。

---

## 文件清单与职责边界

### 新增：`pigeon-room/`
- `pigeon-room/core/package.json`、`tsconfig.json`：共享核心包配置
- `pigeon-room/core/src/types.ts`：协议帧、HTTP 请求/响应、房间配置、存储接口类型
- `pigeon-room/core/src/config.ts`：环境变量解析与校验（`ROOM_MODE`, `ROOM_NAME`, `ROOM_SECRET`, `ALLOWED_FPRS`, 限制参数）
- `pigeon-room/core/src/auth.ts`：OpenPGP 公钥指纹派生、分离签名验签、常量时间口令比较、SHA-256 与随机令牌生成
- `pigeon-room/core/src/memory-store.ts`：`RoomStore` 内存实现（单元测试与本地演练用）
- `pigeon-room/core/src/engine.ts`：`RoomEngine` 核心状态机（`health`, `challenge`, `join`, `auth`, `resume`, `send`, `sync`, `leave`）
- `pigeon-room/core/src/index.ts`：统一导出
- `pigeon-room/core/tests/engine.test.ts`：核心协议全覆盖测试（使用真实 OpenPGP 密钥）
- `pigeon-room/cloudflare/package.json`、`tsconfig.json`、`wrangler.jsonc`：Cloudflare Workers 部署包配置
- `pigeon-room/cloudflare/src/sqlite-store.ts`：Durable Object SQLite 适配 `RoomStore`（使用 `_sql_schema_migrations`）
- `pigeon-room/cloudflare/src/room-do.ts`：`PigeonRoomDO`（WebSocket Hibernation API + HTTP API + `alarm()` 过期清理）
- `pigeon-room/cloudflare/src/index.ts`：Worker 入口（CORS、转发到单房间 DO `getByName("room")`）
- `pigeon-room/cloudflare/tests/worker.test.ts`：Cloudflare 适配层测试（SQLite store + DO HTTP/WS 流程）
- `pigeon-room/cloudflare/README.md`：Cloudflare 一键部署与环境变量指南
- `pigeon-room/vercel/package.json`、`tsconfig.json`、`vercel.json`：Vercel 部署包配置
- `pigeon-room/vercel/src/redis-store.ts`：Upstash Redis / Vercel KV REST API 适配 `RoomStore`（含 Lua 原子 DM 锁房与原子 queue drain）
- `pigeon-room/vercel/src/handler.ts`：平台无关 Web Fetch 请求路由（`/health`, `/api/*`, CORS）
- `pigeon-room/vercel/api/[[...route]].ts`：Vercel 单入口 Catch-all Serverless Function
- `pigeon-room/vercel/tests/vercel.test.ts`：Vercel HTTP 路由与 Redis REST 适配测试
- `pigeon-room/vercel/README.md`：Vercel 一键部署与 Upstash Redis 指南

### 修改与新增：密鸽客户端（`src/`）
- `src/lib/types.ts`：新增 `RoomMode`, `RoomTransport`, `RoomMemberInfo`, `RoomEndpoint`, `RoomEndpointRuntime`, `RoomHealthInfo`
- `src/lib/roomInvite.ts`：邀请链接 `pigeon://room?...` 解析/生成与高熵口令生成
- `src/lib/roomClient.ts`：`probeRoomEndpoint` 与双传输 `RoomClient`（WS 实时 / HTTP 自适应同步）
- `src/lib/endpointManager.ts`：多端点并发管理器 `EndpointManager`
- `src/lib/store.tsx`：接入 `roomEndpoints`、`roomRuntimes`、`probeRoom`、`joinRoomEndpoint`、`removeRoomEndpoint`、`reconnectRoomEndpoint`、多端点发收路由与成员密钥自动同步
- `src/__tests__/roomInvite.test.ts`、`src/__tests__/roomClient.test.ts`、`src/__tests__/endpoints.test.tsx`：客户端新增测试
- `README.md`：更新 Serverless 自部署文档索引

### UI/UX 重设计（由 `GPT-6.3 Astra (xhigh)` 执行）
- `index.html`、`src/styles.css`：引入 Anthropic 品牌暖纸设计令牌与排版系统
- `src/components/JoinRoomModal.tsx`、`src/components/DeployRoomModal.tsx`：新增加入加密房间弹窗与自部署向导弹窗
- `src/App.tsx`、`src/components/common.tsx`、`Sidebar.tsx`、`ChatView.tsx`、`MessageBubble.tsx`、`ContactDetail.tsx`、`GroupDetail.tsx`、`Onboarding.tsx`、`SettingsView.tsx`、`ServerModal.tsx`、`AddContactModal.tsx`、`NewGroupModal.tsx`、`UnlockModal.tsx`、`UnknownView.tsx`：按 Anthropic 品牌语言 + `frontend-design` 方法论全面重塑并支持响应式布局

---

## 执行任务列表

- [x] **任务 1：搭建 `pigeon-room/core` 协议引擎并完成 TDD 测试**
  - 创建包配置、类型定义、`config.ts`、`auth.ts`、`memory-store.ts`、`engine.ts`
  - 编写并跑通 `pigeon-room/core/tests/engine.test.ts`（涵盖真实 OpenPGP 验签、伪造指纹拦截、常量时间口令校验、白名单、DM 第 3 人锁房、群发与离线队列、离开房间）
- [x] **任务 2：搭建 `pigeon-room/cloudflare` Workers + Durable Objects 包并验证**
  - 配置 `wrangler.jsonc`（SQLite DO + `nodejs_compat` + `observability`）
  - 实现 `sqlite-store.ts`、`room-do.ts`（WebSocket Hibernation + HTTP + Alarm）、`index.ts`、部署文档
  - 安装依赖、运行 `tsc --noEmit`、单元测试及 `wrangler deploy --dry-run`
- [x] **任务 3：搭建 `pigeon-room/vercel` Serverless Functions + Upstash Redis 包并验证**
  - 配置 `vercel.json` 与单入口 `api/[[...route]].ts`（实装为单入口 `api/room.ts` + 显式 rewrites）
  - 实现 `redis-store.ts`（REST + Lua 原子脚本）、`handler.ts`、部署文档
  - 安装依赖、运行 `tsc --noEmit` 与全套单元测试
- [x] **任务 4：集成客户端多端点房间管理器（`roomInvite`, `roomClient`, `endpointManager`, `store.tsx`）**
  - 扩展 `types.ts`，实现 `roomInvite.ts`、`roomClient.ts`、`endpointManager.ts`
  - 将多端点管理接入 `store.tsx`（保持原有 48 项测试 100% 通过）
  - 编写并跑通 `roomInvite.test.ts`、`roomClient.test.ts`、`endpoints.test.tsx`
- [x] **任务 5：通过 Orca Orchestration 调度 `GPT-6.3 Astra (xhigh)` 完成 UI/UX 重设计**
  - 编写自包含的任务规格文件（内嵌 Anthropic `brand-guidelines` 色板排版、`frontend-design` 原则、完整 `StoreValue` API 契约、目标组件清单与视觉自查要求）
  - 运行 `orca orchestration worker-start --environment local --agent codex --model remote-magpie/codex/gpt-6.3-astra --effort xhigh --worktree current --spec-file ...`
  - 修复了其 Chrome 实测发现的 `src/lib/bundle.ts:370` 口令保护 24 字节 nonce 缺陷与 `src/lib/roomClient.ts` `fetch` 绑定问题
- [x] **任务 6：全面验证、视觉截图验收与文档收尾**
  - 运行全部测试：`pigeon-room/core`、`pigeon-room/cloudflare`、`pigeon-room/vercel`、根项目 `npm run typecheck && npm test && npm run build`
  - 检查桌面端与移动端界面截图，确认视觉、对比度与响应式质量
  - 更新 `README.md`，输出完整交付报告
