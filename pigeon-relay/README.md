# pigeon-relay 密鸽私人中继

端到端加密消息中继服务端，为密鸽 Pigeon 客户端提供**实时私聊、无限多个群组与 7 天离线消息保管**。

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
- 在「**1 分钟部署 Workers 中继（推荐）**」可一键免费部署到 Cloudflare Workers；
- 或在「**连接私人中继**」输入 `pigeon://relay?...` 邀请链接、`https://你的中继.workers.dev`（需填 `RELAY_SECRET`）或自建 Rust 地址 `ws://你的地址:7347`（口令留空）；
- 连接后即可在「**新建房间**」→「**私人中继群聊（推荐）**」创建无限多个加密群组。

生产环境建议在前面挂一层 Nginx/Caddy 做 TLS（客户端填 `wss://`）：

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

环境变量 `RUST_LOG=info` 开启日志。日志不记录任何消息内容。

## 线路协议（WebSocket，JSON 文本帧）

服务端 → 客户端：

```
hello        { server_name, nonce }                  连接后立即下发挑战
register_ok  { token }
auth_ok      { token, queued }                       随后冲刷离线队列（message 帧）
message      { from, group_id, msg_id, blocks }      blocks = 密文块文本数组
sent_ack     { msg_id, to, queued }
group_state  { group_id, name, creator, members }
presence     { online }
key          { fingerprint, public_key }
error        { code, message }
```

客户端 → 服务端：

```
register     { fingerprint, public_key, sig_b64 }    sig = pigeon-register:{fpr}:{nonce} 的分离签名
auth         { fingerprint, sig_b64 }
resume       { token }
send         { to, msg_id, blocks }                  to = 指纹 或 g_ 群 ID
group_create { name, members }
group_add    { group_id, fpr }
group_leave  { group_id }
presence     { fprs }
key_lookup   { fingerprint }
```

签名内容为 ASCII 字符串 `pigeon-register:{指纹}:{nonce}` / `pigeon-auth:{指纹}:{nonce}` 的分离签名（二进制 OpenPGP 签名包的 base64）。

## 限制（内置防护）

- 单条消息最多 128 个密文块，单块 ≤ 8KB
- 单用户离线队列上限 500 条，保留 7 天
- 群成员上限 128，单连接每秒最多 30 帧

## 测试

```bash
cargo test                    # 存储层 + PGP 签名验证（fixtures 由 tests/fixtures/gen-fixtures.mjs 生成）
cargo test --features testing # 额外运行协议集成测试（testing 旁路验证器，生产构建不包含）
```

## 许可

MIT
