# 密鸽 Pigeon — Cloudflare Workers 私人中继（推荐默认）

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/EventHorizonXT/pigeon/tree/main/pigeon-relay/cloudflare)

只需 **1 个 Cloudflare Worker**，应用层不限群组数量即可承载你的**全部私聊与多个加密群组**（实际容量受 Cloudflare 免费/付费平台配额约束），零 VPS、零外置数据库、低运维成本。本目录完全自包含，可直接通过按钮一键克隆部署。

- **零外部数据库**：使用 Cloudflare Durable Objects 内置 SQLite 存储账号公钥、群组成员关系与离线密文队列（默认保留 7 天、单收件人 2000 条 / 64 MiB，适配大文件分片与 Workers 免费计划存储配额）。
- **毫秒级实时推送**：基于 WebSocket Hibernation API，空闲休眠成本极低。
- **默认 Fail-Closed 安全门禁**：必须配置 `RELAY_SECRET` 或 `ALLOWED_FPRS`（仅白名单模式同样有效，除非显式设置 `ALLOW_PUBLIC_RELAY=true`），否则拒绝开放并返回固定安全错误 `500 bad_config`。
- **同中继成员目录与隐私隐藏**：私密中继（配置了 `RELAY_SECRET` 或 `ALLOWED_FPRS`）默认开启成员目录，公开开放中继（`ALLOW_PUBLIC_RELAY=true` 且无口令/白名单）默认关闭（可用 `ALLOW_DIRECTORY` 显式覆盖）。客户端支持「在此中继中隐藏我」（`register`/`auth`/`resume` 握手首帧即携带 `discoverable` 实现零暴露窗口，在线可动态 `set_discoverable` 切换），隐藏后不再出现在目录中，但仍支持通过主动分享的完整指纹精确 `key_lookup`；目录昵称由服务端从已存公钥主 User ID 提取，客户端一键添加时始终重新拉取公钥材料并在本机派生核验 OpenPGP 指纹（忽略服务端昵称；若对方附带 `BundleV2` 密钥束，则额外校验 Ed25519 + ML-DSA-65 双自签名与 PGP 绑定签名）。
- **服务端不可信**：仅转发客户端加密好的 `PigeonSeal v2` / OpenPGP 密文块；身份指纹从公钥派生；挑战签名校验公钥吊销、过期与签名能力；`key_lookup` 仅限已认证成员调用；会话令牌仅存 SHA-256 哈希；消息先原子持久化入队再直推（群发任一收件人满队则整批回滚返回 `queue_full`），在消息被接收入队且接收方于 TTL 内完成显式 `ack` 的前提下可避免断连丢包。

## 方式一：浏览器一键部署（推荐，1 分钟）

1. 在密鸽 App 点击侧栏底部「**私人中继**」→ 切换到「**1 分钟部署 Workers 中继（推荐）**」，确认 `RELAY_NAME` 与自动生成的高熵 `RELAY_SECRET`（可按需勾选 `ALLOWED_FPRS`）。
2. 点击「**一键部署到 Cloudflare Workers**」（或上方按钮），登录 GitHub 与 Cloudflare 完成创建。
3. 进入 Cloudflare Dashboard → **Workers & Pages** → 你的 Worker → **Settings → Variables and Secrets**：
   - 修改 `RELAY_NAME`（可选）
   - 添加加密 Secret **`RELAY_SECRET`**：粘贴 App 生成的高熵口令（Type 选择 **Secret**）
   - （可选）填写 `ALLOWED_FPRS`：逗号、分号或换行分隔的 PGP 指纹白名单（支持 4 位分组空格）
4. 复制 Worker 域名（如 `https://pigeon-relay.<your-subdomain>.workers.dev`），回到 App「**连接私人中继**」填入地址与 `RELAY_SECRET` 并连接；连接成功后可一键复制 `pigeon://relay?...` 邀请链接发给好友或群成员。

## 方式二：本地 CLI 部署

```bash
cd pigeon-relay/cloudflare
npm install

# 1. 先部署上线（可自定义 Worker 名称与显示名）
npx wrangler deploy --name pigeon-relay --var "RELAY_NAME:我的私人中继"

# 2. 再为同一个 Worker 名称设置加密注册口令（按提示粘贴高熵口令）
npx wrangler secret put RELAY_SECRET --name pigeon-relay
```

如需同时限定 PGP 指纹白名单，可附加 `--var "ALLOWED_FPRS:<fpr1>,<fpr2>"`。

## 环境变量

| 变量 | 说明 | 默认值 |
| --- | --- | --- |
| `RELAY_NAME` | 客户端连接后显示的私人中继名称 | `密鸽私人中继` |
| `RELAY_SECRET` | 首次注册口令（推荐通过 Dashboard Secret 或 `wrangler secret put` 加密保存）；与 `ALLOWED_FPRS` 至少配置一项 | 必填（除非配置 `ALLOWED_FPRS`） |
| `ALLOWED_FPRS` | 可选，逗号/分号/换行分隔的 PGP 指纹白名单（支持 4 位分组空格；包含任何非法条目时拒绝启动） | 空（不限） |
| `ALLOW_PUBLIC_RELAY` | 仅当确需无口令且无白名单的公开测试中继时设为 `true` | `false`（强制开启访问控制） |
| `ALLOW_DIRECTORY` | 是否允许已认证成员浏览「同中继成员」目录（仅允许 `true`/`false`/`1`/`0`，非法值返回 `bad_config`） | 私人中继 `true`；公开开放中继 `false` |
| `QUEUE_TTL_SECS` | 离线密文保留时长（秒，范围 `60..2592000`） | `604800`（7 天） |
| `QUEUE_MAX` | 单收件人离线队列最大条数（范围 `10..10000`） | `2000` |
| `MAX_QUEUE_BYTES_PER_RECIPIENT` | 单收件人离线队列最大字节数（范围 `65536..268435456`） | `67108864`（64 MiB） |
| `MAX_BLOCKS` | 单条消息最大密文块数（范围 `1..2048`） | `512` |
| `MAX_BLOCK_BYTES` | 单个密文块最大 UTF-8 字节数（范围 `256..65536`） | `16384` |
| `MAX_GROUP_MEMBERS` | 单个群聊最大成员数（范围 `2..256`） | `128` |

## 与独立单房间模式的区别

- **Cloudflare Workers 私人中继（推荐默认）**：1 个 Worker 管理全部私聊与应用层不限数量的群聊（受宿主平台配额约束），联系人连上同一中继即可直接拉群、按指纹查找公钥。
- **独立单房间（`pigeon-room/{cloudflare,vercel}`）**：1 个部署 = 1 个物理隔离的私聊或审批群（支持 `JOIN_APPROVAL`、`ADMIN_FPRS` 与用完即删），适合更高隔离需求的场景。

## 本地开发与验证

```bash
npm install
npm run dev        # 启动本地 Worker + SQLite Durable Object
npm run typecheck  # TypeScript 类型检查
npm test           # 运行完整协议、鉴权、SQLite 与 OpenPGP v6 测试
npm run dry-run    # 验证打包与 Wrangler 配置
```
