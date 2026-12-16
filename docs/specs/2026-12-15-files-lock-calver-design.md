# 密鸽 Pigeon — 无限大小加密文件传输、安全锁屏与紧急抹除（含日常伪装）、CalVer 日期发版 规格设计

日期：2026-12-15  
版本目标：`26.12.15`（tag `v26.12.15`）

---

## 1. 目标与分工边界

- **后端加密与架构（主线程负责）**：
  1. `PigeonFile v1` 无上限流式分片端到端加密协议（`src/lib/fileTransfer.ts`）
  2. Tauri Rust 本地二进制附件流式存储 + 覆写销毁 + SQLite `PRAGMA secure_delete = ON; VACUUM`（`src-tauri/src/db.rs`、`src-tauri/src/lib.rs`）与 Web/PWA IndexedDB v2 二进制附件仓（`src/lib/webDb.ts`）
  3. 紧急抹除口令校验、连续输错计数抹除、不可逆加密擦除与日常拟真模板数据生成器（`src/lib/wipeProtection.ts`、`src/lib/decoyTemplates.ts`）
  4. `StoreProvider` 零预加载安全门禁状态机（解锁前不加载联系人/消息/房间，不联网；锁定时彻底清零内存态；接入自动上锁与文件分片收发状态）
  5. 日期版本号自动化工具 `scripts/bump-version.mjs`、Vite 版本注入与 6 平台发布流水线适配
- **UI/UX 设计、前端页面实现与最终只读审查（`GPT-6.3 Astra Xhigh` 负责）**：
  1. 延续 Anthropic 暖纸编辑风（`#faf9f5` / `#141413` / `#d97757`）+ 新陶土橙信鸽 Logo 体系
  2. 全屏极简安全锁屏界面（`UnlockModal.tsx`，绝不泄露昵称/头像/邮箱，支持解锁失败提示与无感进入伪装工作区）
  3. `Onboarding.tsx` 强制设置访问口令 + 可选设置紧急抹除口令 + 选文件导入 `.asc`/`.pigeon.json`
  4. `AddContactModal.tsx` 选文件导入对方公钥/密钥束
  5. `SettingsView.tsx` 锁定与数据保护区（参考 iPhone「抹掉数据」中性克制表述，使用统一中性术语；含「备用抹除口令」「连续输错 10 次自动抹掉数据」「闲置自动上锁」「切后台锁定」）与版本动态展示
  6. `Sidebar.tsx` 一键锁定按钮；`ChatView.tsx` & `MessageBubble.tsx` 附件选择/拖拽上传、传输进度/取消/重试、图片缩略预览、原文件下载与离线 `.pigeon-file` 导出/导入
  7. 全量实现完成后的只读端到端代码与 UX 审查

---

## 2. 模块一：不限制大小的端到端加密文件与图片传输（`PigeonFile v1`）

### 2.1 为什么无客户端大小上限
单条消息在 Vercel（4.5 MB HTTP）、Cloudflare Workers（1 MiB WebSocket 帧）、`pigeon-relay`（128 块 × 8 KB）上存在单包预算。`PigeonFile v1` 将任意大小文件切片为 **256 KB 原始二进制片**，逐片加密流式传输，使客户端无需任何文件大小上限：
- 每片 256 KB 原始数据经 `XChaCha20-Poly1305` + Base64 + `PigeonSeal v2` / OpenPGP 封装后仅约 **~360 KB**；
- 经网络专用块尺寸 `NET_FILE_BLOCK_SIZE = 6000` 字节切分仅约 **~60 块**，同时满足 `pigeon-room`（512 块 × 16 KB / 2 MB）、`pigeon-relay`（128 块 × 8 KB）与 Cloudflare WebSocket 1 MiB 帧上限；
- 对方在线时经 WebSocket 实时直投，不占用离线队列（文件大小理论无上限）；对方离线时受节点 `QUEUE_MAX` 配额约束（用户可在自建 Worker/Vercel 调高 `QUEUE_MAX`），若遇 `queue_full` 发送端明确上报进度并停止后续分片。

### 2.2 密码学格式（`PigeonFile v1`）
- 文件唯一 ID：`fileId = randomHex(16)`（32 位十六进制）。
- 每文件独立随机 256 位内容密钥：`fileKey = randomSeed(32)`。
- 整文件完整性哈希：`fileSha256`（对原始字节流逐片增量计算 SHA-256，使用 `@noble/hashes/sha2.js` 的 `sha256.create()` 避免把大文件全量读入内存）。
- **分片加密（每片 `idx = 0 .. totalChunks - 1`）**：
  - `nonce = randomSeed(24)`
  - `aad = utf8("pigeon-file-v1:" + fileId + ":" + idx + "/" + totalChunks + ":" + fileSha256)`
  - `ct = aeadEncrypt(fileKey, nonce, chunkBytes, aad)`
  - 绑定 `fileId`、`idx`、`totalChunks` 与 `fileSha256`，彻底防御分片乱序、截断、重复替换与跨文件拼接。
- **消息正文控制帧（端到端加密后进入既有 `PigeonSeal v2` / OpenPGP 载荷）**：
  1. **文件清单帧**（`kind: "pigeon-file-manifest"`, `v: 1`）：
     ```json
     {
       "kind": "pigeon-file-manifest",
       "v": 1,
       "fileId": "...",
       "name": "report.pdf",
       "mime": "application/pdf",
       "size": 10485760,
       "chunkSize": 262144,
       "totalChunks": 40,
       "sha256": "...",
       "fileKeyB64": "...",
       "caption": "可选附言"
     }
     ```
     接收方收到后在会话中创建一条带轻量 JSON 描述符的附件消息（`PIGEON_ATTACHMENT_PREFIX + JSON`），状态记为 `receiving`，记录期待的 `fileKey`、`sha256`、`totalChunks`。
  2. **加密分片帧**（`kind: "pigeon-file-chunk"`, `v: 1`）：
     ```json
     {
       "kind": "pigeon-file-chunk",
       "v": 1,
       "fileId": "...",
       "idx": 0,
       "totalChunks": 40,
       "nonceB64": "...",
       "ctB64": "..."
     }
     ```
     - **不写入聊天消息表**（绝不污染聊天记录），直接验证发送者指纹与 manifest 一致后：
       - 若 manifest 已到，立即用 `fileKey` + 对应 `aad` 解密当前分片并流式写入本地附件暂存区；
       - 若分片先于 manifest 到达（乱序场景），先把密文片暂存至本地待解密缓冲区，待 manifest 到达后补解密并清理密文片。
     - 当全部 `0..totalChunks-1` 片集齐后，合并写入最终附件并**强制重算整文件 SHA-256** 与 `manifest.sha256` 比对一致；通过后状态置为 `ready`，不一致则删除损坏文件并标为 `error`。
- **离线密文文件（`.pigeon-file`）**：
  - 离线密文模式下发送文件时，客户端直接流式加密并导出为单个 JSON/二进制包（含已签名的 `PigeonSeal v2` / OpenPGP 封装 manifest + 加密分片），用户通过任意渠道发给对方，对方在聊天页点击「导入密文文件」一键验签解密落盘。
- **发送节流与取消**：
  - 通过 `AbortController` 支持随时取消上传；
  - 经典 `pigeon-relay` 场景每片间隔 >= 50ms 避开 30 fps 限速；单房间模式支持顺序确认送达后推下一片，实时更新 `fileTransfers[fileId]`（`sentChunks / totalChunks / status / error`）。

### 2.3 独立二进制附件存储（零内存膨胀）
- **Tauri Rust（`src-tauri/src/db.rs` + `src-tauri/src/lib.rs`）**：
  - 根目录：`<app_data_dir>/attachments/`，`file_id` 严格校验 `/^[a-f0-9]{16,64}$/` 防路径穿越。
  - 新增命令：
    - `attachment_put_chunk(file_id, index, data_b64)`：写入 `attachments/.tmp_<file_id>/<index>.part`
    - `attachment_assemble(file_id, total_chunks)`：按序流式拼接到 `attachments/<file_id>.bin`（固定 64 KB 缓冲区，内存恒定）并删除临时分片目录，返回最终字节数
    - `attachment_read_chunk(file_id, offset, length)`：按偏移读取不超过 1 MB 的切片返回 Base64（用于大文件预览/流式导出）
    - `attachment_exists(file_id)`：检查本地附件是否存在及字节大小
    - `attachment_save_to_path(file_id, dest_path)`：流式复制到用户通过系统对话框选定的保存路径（支持 `file://` URI 解码，写入后 `sync_all` + 字节长度校验）
    - `attachment_delete(file_id)`：覆写并删除单个附件及其临时目录
    - `secure_shred_all()`：先覆写 `identity.private_key` 与 `settings` 敏感值、清空全部 SQLite 表、逐文件覆写删除 `attachments/` 全部文件与子目录，再执行 `PRAGMA secure_delete = ON; VACUUM;`
- **Web / PWA / 鸿蒙（`src/lib/webDb.ts`）**：
  - IndexedDB 升级至 `DB_VERSION = 2`，新增 `attachments`（`fileId -> { fileId, blob, size, createdAt }`）与 `attachment_chunks`（`key = "${fileId}:${index}" -> Uint8Array`）。
  - `attachment_assemble` 将分片合成为原生 `Blob` 存入 `attachments` 并删除 `attachment_chunks`；读取/下载直接基于 `Blob.slice()` 与 `URL.createObjectURL(blob)`。
  - `secure_shred_all` 同步清空全部 7 个对象仓（含 `attachments`、`attachment_chunks`）以及 `localStorage` / `sessionStorage`。

---

## 3. 模块二：极简安全锁屏门禁 + 数据保护抹除（含拟真日常伪装数据）

### 3.1 术语规范（严格遵循 Apple 风格，零敏感词）
- **严禁**在任何 UI 文本、占位符、提示语、文档或数据库键名中出现敏感警示性用语，统一采用「备用抹除口令」「抹掉数据」「连续输错自动抹掉数据」等中性表述。
- UI 统一使用中性、清晰的系统安全术语：
  - 设置区块标题：**「锁定与数据保护」**
  - 功能一：**「备用抹除口令」** —— 说明：「在解锁界面输入此口令时，将立即不可逆地销毁本机私钥、所有消息、联系人与附件文件，且无法恢复。」
  - 功能二：**「连续输错自动抹掉数据」** —— 类似 iPhone 选项：「连续输错 10 次访问口令后，自动销毁本机私钥与全部本地数据。」（可选开关，默认关闭）
  - 功能三：**「自动锁定」** —— 闲置自动上锁（关闭 / 1 / 5 / 15 / 30 分钟）与「窗口切换至后台时立即锁定」。
- 内部存储键名中性化：`wipe_pass_verifier_v1`、`failed_wipe_limit`、`failed_unlock_count`、`auto_lock_mins`、`lock_on_blur`。

### 3.2 零泄露启动门禁（Zero-Leak Lock Gate）
- **创建身份强制口令**：`Onboarding.tsx` 创建新身份时要求填写访问口令（≥ 6 位 + 确认框），可选同时配置「备用抹除口令」（必须与访问口令不同）。
- **启动零预加载**：`StoreProvider` 初始化时仅读取 `identity` 元信息与锁屏保护参数（`wipe_pass_verifier_v1`、`failed_wipe_limit`、`failed_unlock_count`）；若 `identity.hasPassphrase === true`，**绝不加载** `contacts`、`groups`、`messages`、`partials`、`roomEndpoints`、`myCerts`、`myRevocations`，也**绝不发起**中继或房间连接。
- **全屏锁屏页**：未解锁时 `App.tsx` 仅渲染独立全屏门禁页，主工作区不挂载到 DOM；锁屏页仅展示信鸽图标、中性标题「密鸽已锁定」与口令输入，**不展示昵称、邮箱、头像、指纹**。
- **锁定即清零**：点击侧栏「锁定」或触发自动锁定后，立即断开所有房间/中继连接，清空内存私钥、`pqRef`、`contacts`、`groups`、`messages`、`partials`、`roomEndpoints`、`fileTransfers` 全部状态。

### 3.3 紧急抹除与拟真日常模板数据生成（`src/lib/wipeProtection.ts` + `src/lib/decoyTemplates.ts`）
- **抹除口令校验存储**：随机 16 字节盐 + `PBKDF2-SHA256`（310,000 次迭代）输出 32 字节摘要，常量时间比对；绝不存明文。
- **触发条件**（满足任一即触发）：
  1. 解锁页输入的口令匹配 `wipe_pass_verifier_v1`；
  2. 开启「连续输错自动抹掉数据」且失败次数达到阈值（如 10 次）。
- **原子销毁 + 拟真重置流程**：
  1. 断连全部房间/中继，清除内存密钥、定时器和所有 `localStorage` 房间/中继会话令牌；
  2. 调用 `tauri.secureShredAll()` 彻底覆写销毁真实私钥、PQ 密钥环、消息、联系人、群组、设置、全部附件文件并执行 `VACUUM`；
  3. 调用 `seedMundaneWorkspace(enteredPassphrase)`：
     - 从内置自然中文姓名池随机选取普通昵称（如「林远」「陈舟」「周宁」「许禾」「顾言」「沈安」等）生成真实可用的 Curve25519 身份（使用刚输入的口令保护，确保再次锁屏仍可用同一口令解锁），同时生成正常抗量子密钥环；
     - 从内置 8 组日常无害对话模板中随机抽取 **3–4 位模板联系人**（如「物业管家-张姐」「部门小群/同事老周」「球友阿杰」「老妈」「快递代收点」「大学室友小陈」等），为每人生成合法 40 位指纹格式与 2–5 条人畜无害的日常闲聊记录（订午饭、周末打球/爬山、取快递、问天气、借数据线、分享菜谱、提醒带伞），时间戳自然错落在过去 6 天至数小时前，状态标记为普通本地/已读消息；
     - **不写入**任何 `wipe_pass_verifier_v1` 或 `failed_wipe_limit` 痕迹；
  4. 直接解锁并进入这个看起来完全普通、正在日常使用的工作区。

---

## 4. 模块三：合并 GPT 新 Logo 与新版 UI

- 完整合入工作区现有 GPT 产出（`public/icons/pigeon.svg`、`src/icons/pigeon.js`、`docs/assets/pigeon-hover.gif`、`src-tauri/icons/gen-icon.mjs`、`README.md`、`index.html`、`App.tsx`、`MessageBubble.tsx`、`SettingsView.tsx`、`styles.css`）。
- 新功能 UI 全部委托 `GPT-6.3 Astra Xhigh` 按同一套 Anthropic 暖纸设计语言实现，并在最后执行只读全栈审查。

---

## 5. 模块四：CalVer 日期版本号与发版规范

- **版本格式**：
  - 常规功能更新：`YY.M.D`（如 `26.12.15`，个位月/日无前导零以满足 Cargo/SemVer 规范，如 `27.1.5`），**每日最多发 1 版**；
  - 安全修复更新：`YY.M.D-fixN`（如 `26.12.15-fix1`、`26.12.15-fix2`），不受每日一次限制。
- **版本工具** `scripts/bump-version.mjs`：
  - 支持 `node scripts/bump-version.mjs [--date YY.M.D] [--security] [--dry-run]`；
  - 检查本地与远端 `v*` 标签，若当日常规版已存在且未加 `--security` 则拒绝并提示；若加 `--security` 自动递增 `-fixN`；
  - 原子同步更新：`package.json`、`package-lock.json`、`src-tauri/Cargo.toml`、`src-tauri/tauri.conf.json`、`harmony/AppScope/app.json5`（`versionName` + 单调 `versionCode = YYMMDD00 + fixNum`）；
  - `vite.config.ts` 注入 `__APP_VERSION__`，`SettingsView.tsx` 实时读取显示，不再硬编码 `v0.1.0`。
- **6 平台发版**：本次以 `v26.12.15` 触发 GitHub Actions 发布 Windows / Linux / macOS / Android / iOS / 鸿蒙工程+Web PWA 全部 6 端产物（若 GitHub `macos-latest` 队列超时，可由本机 Apple Silicon 产出相同 commit 的校验 DMG 补挂并保证 CI 配置可复现）。
