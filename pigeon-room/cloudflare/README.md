# 密鸽 Pigeon — Cloudflare Workers 单房间中继

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/EventHorizonXT/pigeon/tree/main/pigeon-room/cloudflare)

每个部署出来的 Worker 实例就是一个**独立的端到端加密私聊（`dm`）或群聊（`group`）中继**。本目录已完全自包含协议核心，可直接作为独立仓库一键部署。

- **零外部数据库**：内置 Cloudflare Durable Objects SQLite 存储成员公钥/PQ 密钥束与 7 天离线密文队列（支持 Workers 免费计划）。
- **毫秒级实时推送**：使用 Durable Objects WebSocket Hibernation API（空闲休眠几乎零成本），同时支持 HTTP 降级接口。
- **服务端不可信**：仅转发客户端加密好的 `PigeonSeal v2` / OpenPGP 密文块；身份由公钥派生指纹并经 OpenPGP 分离签名校验（绑定 `room_scope` 与 `bundleHash`）。

## 方式一：浏览器一键部署（推荐，1 分钟）

1. 点击上方 **Deploy to Cloudflare** 按钮，登录 GitHub 与 Cloudflare 账号并授权克隆独立仓库（可自定义 Worker 名称，如 `pigeon-dm-alice`）。
2. 等待首次部署完成后，进入 Cloudflare Dashboard → **Workers & Pages** → 你的 Worker → **Settings → Variables and Secrets**：
   - 修改 `ROOM_MODE`：`dm`（双人私聊，满 2 人自动锁房）或 `group`（多人群聊）
   - 修改 `ROOM_NAME`：房间显示名
   - 添加加密 Secret **`ROOM_SECRET`**：粘贴你在密鸽 App「**新建房间**」→「**部署独立房间**」里生成的高熵随机口令
   - （可选）填写 `ALLOWED_FPRS`：逗号或换行分隔的 PGP 指纹白名单
3. 复制你的 Worker 域名（如 `https://pigeon-dm-alice.<your-subdomain>.workers.dev`），在密鸽客户端点击「**加入房间**」粘贴地址与口令即可开始加密通信。

## 方式二：本地 CLI 部署

```bash
cd pigeon-room/cloudflare
npm install

# 部署上线（可按房间自定义 --name 与 --var；未配置 ROOM_SECRET 与 ALLOWED_FPRS 前房间默认拒绝加入）
npx wrangler deploy --name pigeon-dm-alice --var ROOM_MODE:dm --var "ROOM_NAME:Alice 私聊"

# 为同一个自定义 Worker 名称设置加密加入口令（必须带一致的 --name）
npx wrangler secret put ROOM_SECRET --name pigeon-dm-alice
```

## 环境变量

| 变量 | 说明 | 默认值 |
| --- | --- | --- |
| `ROOM_MODE` | `dm`（限 2 人自动锁房）或 `group`（群聊） | `dm` |
| `ROOM_NAME` | 房间显示名 | `密鸽加密房间` |
| `ROOM_SECRET` | 加入口令（通过 Dashboard Secret 或 `wrangler secret put --name <worker>` 设置）；与 `ALLOWED_FPRS` 至少配置一项，否则默认 fail-closed 拒绝开放 | 必填（除非配置 `ALLOWED_FPRS`） |
| `ALLOWED_FPRS` | 可选，逗号或换行分隔的允许加入的 PGP 指纹白名单（支持 4 位分组空格，非法项拒绝启动） | 空（不限） |
| `JOIN_APPROVAL` | 可选（仅 `group` 模式），设为 `true` 开启群聊管理员审批入群；非管理员需等待审批通过后入群（`dm` 模式强制关闭） | `false` |
| `ADMIN_FPRS` | 可选（仅 `group` 模式），逗号或换行分隔的固定群主 PGP 指纹（支持 4 位分组空格，非法项拒绝启动）；留空则首位加入者自动成为群主 | 空（首人自动群主） |
| `ALLOW_PUBLIC_ROOM` | 仅当确需无口令且无白名单的公开演示房间时设为 `true` | `false`（强制开启访问控制） |
| `MAX_MEMBERS` | 群聊成员上限（`dm` 强制为 2） | `128` |
| `QUEUE_TTL_SECS` | 离线密文块保留时间（秒） | `604800`（7 天） |
| `QUEUE_MAX` | 单人离线队列最大条数 | `500` |

## 本地开发与验证

```bash
npm install
npm run dev        # 启动本地 Worker + SQLite Durable Object
npm run typecheck  # TypeScript 类型检查
npm test           # 运行 SQLite Durable Object 适配层单元测试
npm run dry-run    # 验证打包与 Wrangler 配置
```
