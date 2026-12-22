# 密鸽 Pigeon — Vercel 单房间中继

[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2FEventHorizonXT%2Fpigeon%2Ftree%2Fmain%2Fpigeon-room%2Fvercel&project-name=pigeon-room&repository-name=pigeon-room&env=ROOM_MODE,ROOM_NAME,ROOM_SECRET,UPSTASH_REDIS_REST_URL,UPSTASH_REDIS_REST_TOKEN,REDIS_KEY_PREFIX&envDescription=%E9%85%8D%E7%BD%AE%E6%88%BF%E9%97%B4%E7%B1%BB%E5%9E%8B%EF%BC%88dm%20%E6%88%96%20group%EF%BC%89%E3%80%81%E5%90%8D%E7%A7%B0%E3%80%81%E9%AB%98%E7%86%B5%E5%8A%A0%E5%85%A5%E5%8F%A3%E4%BB%A4%E4%BB%A5%E5%8F%8A%20Upstash%20Redis%20REST%20%E5%87%AD%E8%AF%81&envLink=https%3A%2F%2Fgithub.com%2FEventHorizonXT%2Fpigeon%2Fblob%2Fmain%2Fpigeon-room%2Fvercel%2FREADME.md)

每个部署出来的 Vercel 项目就是一个**独立的端到端加密私聊（`dm`）或群聊（`group`）中继**。本目录已完全自包含协议核心，可直接作为独立仓库一键克隆部署。

由于 Vercel Functions 原生不支持长连接 WebSocket，本部署包采用 **单入口 Serverless Function + Upstash Redis / Vercel KV + HTTP 自适应同步**（密鸽客户端会自动探测并无缝启用同步，无需手动区分）。

## 方式一：浏览器一键部署（推荐，2 分钟）

1. 先准备一个免费的 **Upstash Redis**（可在 [console.upstash.com](https://console.upstash.com/) 或 Vercel Storage / Marketplace 免费创建，记下 `UPSTASH_REDIS_REST_URL` 与 `UPSTASH_REDIS_REST_TOKEN`）。
2. 点击上方 **Deploy with Vercel** 按钮，按引导克隆独立仓库并填入以下环境变量：

| 变量 | 说明 | 示例 |
| --- | --- | --- |
| `ROOM_MODE` | `dm`（限 2 人自动锁房）或 `group`（群聊） | `dm` |
| `ROOM_NAME` | 房间显示名称 | `Alice & Bob` |
| `ROOM_SECRET` | 首次加入口令（粘贴密鸽 App「新建房间」→「部署独立房间」生成的 24 位随机字符串） | `pigeon-xxxx...` |
| `UPSTASH_REDIS_REST_URL` | Upstash Redis REST API 地址（也兼容 `KV_REST_API_URL`） | `https://xxx.upstash.io` |
| `UPSTASH_REDIS_REST_TOKEN` | Upstash Redis REST Token（也兼容 `KV_REST_API_TOKEN`） | `AX...` |
| `REDIS_KEY_PREFIX` | 隔离当前房间的 Redis 键前缀（自动纳入 `VERCEL_ENV` 区分 Production 与 Preview） | `room-alice` |
| `ALLOWED_FPRS` | （可选）逗号或换行分隔的 PGP 指纹白名单，支持 4 位分组空格；非法项拒绝启动 | 留空或填入成员指纹 |
| `JOIN_APPROVAL` | （可选，仅 `group` 模式）设为 `true` 开启群聊管理员审批入群；非管理员需等待管理员同意后入群 | `false` |
| `ADMIN_FPRS` | （可选，仅 `group` 模式）逗号或换行分隔的固定群主 PGP 指纹；留空则首位加入者自动成为群主 | 留空（首人自动群主） |

3. 点击 **Deploy**，拿到部署域名（如 `https://pigeon-dm-alice.vercel.app`）。
4. 打开密鸽客户端 →「**加入房间**」→ 粘贴地址与口令即可自动完成密钥交换与通信。

## 方式二：本地 CLI 部署

```bash
cd pigeon-room/vercel
npm install
npx vercel --prod
```

## 本地校验

```bash
cd pigeon-room/vercel
npm install
npm run typecheck
npm test
npm run compile
```
