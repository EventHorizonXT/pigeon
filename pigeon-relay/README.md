# pigeon-relay 密鸽私人中继

端到端加密消息中继服务端，为密鸽 Pigeon 客户端提供**实时私聊、应用层不限群组数量（受宿主平台配额与资源约束）与离线消息暂存（默认 7 天）**。

- **推荐默认：Cloudflare Workers 一键部署（[`cloudflare/`](cloudflare/README.md)）** — 只需 **1 个免费 Worker**（内置 Durable Objects SQLite + WebSocket Hibernation），零 VPS、零外置数据库，支持 `RELAY_SECRET`、`ALLOWED_FPRS` 与 `pigeon://relay?...` 邀请链接！
  [![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/EventHorizonXT/pigeon/tree/main/pigeon-relay/cloudflare)
- **进阶选项：Rust / Docker 自建中继（本目录源码）** — 适合已有 VPS、NAS 或内网服务器的团队。

**安全模型：服务端不可信。**

- 所有消息负载都是客户端用 OpenPGP（椭圆曲线）加密好的密文块，服务器只按指纹转发，**无法读取任何消息内容**
- 身份 = PGP 指纹（从公钥派生，永不信任客户端自报）
- 登录 = 服务器下发随机挑战、客户端用私钥做分离签名、服务器用注册公钥验证
- 会话令牌只存 SHA-256 哈希
- 群消息使用 PGP 多收件人加密（每位成员一份独立密文），成员列表对服务器可见（唯一元数据）

## 快速开始

```bash
# 源码运行（需要 Rust stable）
cargo run --release -- --port 7347 --name "我的中继" --data ./data

# Docker
docker build -t pigeon-relay .
docker run -p 7347:7347 -v pigeon-data:/data pigeon-relay
```

客户端（密鸽 Pigeon）中点击左侧栏底部「**私人中继**」：
- 在「**1 分钟部署 Workers 中继（推荐）**」可一键部署到 Cloudflare Workers；
- 或在「**连接私人中继**」输入 `pigeon://relay?...` 邀请链接、`https://你的中继.workers.dev`（若部署时设置了 `RELAY_SECRET` 需填入；仅配置 `ALLOWED_FPRS` 白名单的 Workers 中继可留空口令，只要本机指纹在白名单内即可接入）、远端自建 Rust 中继的 TLS 地址 `wss://你的域名`（口令留空），或仅限本机回环调试的 `ws://127.0.0.1:7347`；
- 连接后即可在「**新建房间**」→「**私人中继群聊（推荐）**」创建多个加密群组（应用层不限群组数量）。

> 客户端默认拒绝向非回环地址使用明文 `ws://` 传输凭据。生产环境请在 Rust 中继前部署 Nginx/Caddy 做 TLS 终结（客户端填 `wss://你的域名`）：

```nginx
location / {
    proxy_pass http://127.0.0.1:7347;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
}
```

## 参数

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--port` | 7347 | 监听端口 |
| `--data` | ./pigeon-relay-data | SQLite 数据目录 |
| `--name` | pigeon-relay | 服务器名称（客户端连接后显示） |
| `--disable-directory` | 关闭（目录默认开启） | 禁用「同中继成员」目录浏览（也可通过环境变量 `ALLOW_DIRECTORY=false` / `0` 控制） |

环境变量 `RUST_LOG=info` 开启日志。日志不记录任何消息内容。

## 线路协议（WebSocket，JSON 文本帧）

服务端 → 客户端：

```
hello         { server_name, nonce }                          连接后立即下发挑战
register_ok   { token, discoverable, directory_enabled }
auth_ok       { token, queued, discoverable, directory_enabled }  随后冲刷离线队列（message 帧）
visibility_ok { discoverable }                                确认可见性切换
directory     { req_id?, enabled, members, total, has_more }  members = [{ fingerprint, display_name, has_bundle, online }]
message       { from, group_id, msg_id, blocks }              blocks = 密文块文本数组
sent_ack      { msg_id, to, queued }
group_state   { group_id, name, creator, members }
presence      { online }
key           { fingerprint, public_key, bundle? }
error         { code, message, op?, req_id? }                 op / req_id 用于关联对应请求（如 directory_list 错误）
```

客户端 → 服务端：

```
register         { fingerprint, public_key, sig_b64, discoverable? }   sig = pigeon-register:{fpr}:{nonce} 的分离签名
auth             { fingerprint, sig_b64, discoverable? }
resume           { token, discoverable? }
set_discoverable { discoverable }                                      动态切换是否在成员目录中可见
directory_list   { req_id?, query?, limit?, offset? }                  浏览同中继可发现成员（自动排除自己与已隐藏账号）
send             { to, msg_id, blocks }                                to = 指纹 或 g_ 群 ID
group_create     { name, members }
group_add        { group_id, fpr }
group_leave      { group_id }
presence         { fprs }
key_lookup       { fingerprint }                                       精确指纹查找（对已隐藏账号依然有效）
```

签名内容为 ASCII 字符串 `pigeon-register:{指纹}:{nonce}` / `pigeon-auth:{指纹}:{nonce}` 的分离签名（二进制 OpenPGP 签名包的 base64）。

## 限制（内置防护）

- 单条消息最多 128 个密文块，单块 ≤ 8 KiB
- 单用户离线队列上限 **500 条**，保留 **7 天**（Rust 服务端无内置 16 MiB 单收件人字节上限，请按磁盘与内存容量规划；Workers 私人中继与独立单房间另有 16 MiB 默认字节上限）
- 群成员上限 128，单连接每秒最多 30 帧（ACK 独立预算每秒 300 帧）
- 离线消息需在发送方获 `sent_ack` 接收入队、未触达上限且接收方在 7 天到期前完成 `ack` 时方能送达

## 测试

```bash
cargo test                    # 存储层 + PGP 签名验证（fixtures 由 tests/fixtures/gen-fixtures.mjs 生成）
cargo test --features testing # 额外运行协议集成测试（testing 旁路验证器，生产构建不包含）
```

## 许可

MIT
