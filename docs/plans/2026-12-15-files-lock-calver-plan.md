# 密鸽 Pigeon v26.12.15（无限加密文件 + 安全门禁与抹除伪装 + CalVer 发版）实现计划

> **面向执行者：** 严格按照角色分工执行：后端加密/协议/存储/架构/发版由主线程实现并 TDD 验收；全部 UI/UX 组件与最终只读审查委托 `GPT-6.3 Astra Xhigh`（Orca worker）完成。

**目标：** 合并 GPT 新 Logo 与新版 UI，实现无大小限制的流式分片端到端加密文件/图片传输、密钥/备份文件选文件导入、极简安全锁屏门禁与 Apple 风格紧急抹除（含拟真日常模板联系人伪装）、以及 `YY.M.D` / `-fixN` 日期版本号体系，并发布 `v26.12.15` 全 6 平台客户端。

**架构：** 新增独立的 `fileTransfer.ts`（`PigeonFile v1` 流式 256 KB 分片 AEAD + 增量 SHA-256）、`wipeProtection.ts`（PBKDF2 校验 + 连续错输计数）与 `decoyTemplates.ts`（拟真日常中文联系人与聊天模板），扩展 Tauri Rust 本地二进制流式附件存储 + `secure_shred_all`（含覆写与 SQLite `VACUUM`）以及 IndexedDB v2 二进制仓，升级 `StoreProvider` 为零预加载门禁状态机，最后交由 GPT-6.3 Astra Xhigh 实现全部 UI 并做只读终审。

**技术栈：** TypeScript / React / Vite / Tailwind v4 / OpenPGP.js / `@noble/post-quantum` / `@noble/hashes` / Tauri 2 (Rust + rusqlite) / IndexedDB / Vitest / GitHub Actions

---

## 文件变更总览

| 文件 | 责任归属 | 职责 |
| --- | --- | --- |
| `src-tauri/src/db.rs`、`src-tauri/src/lib.rs` | 后端（主线程） | 附件分片写入/流式拼接/切片读取/流式导出/覆写销毁 + `secure_shred_all` (`PRAGMA secure_delete = ON; VACUUM`) |
| `src/lib/webDb.ts`、`src/lib/db.ts`、`src/lib/platform.ts` | 后端（主线程） | IndexedDB v2 二进制附件仓、`tauri.*` 新命令封装、`saveBinaryAttachment` / `readTextFromFile` |
| `src/lib/fileTransfer.ts` | 后端（主线程） | `PigeonFile v1` 256 KB 流式分片加密/解密、增量 SHA-256、离线 `.pigeon-file` 打包/解包、消息体描述符编解码 |
| `src/lib/wipeProtection.ts`、`src/lib/decoyTemplates.ts` | 后端（主线程） | 中性抹除口令 PBKDF2 常量时间校验、错误次数门限、拟真日常中文身份与 3–4 组无害模板会话生成器 |
| `src/lib/types.ts`、`src/lib/store.tsx` | 后端（主线程） | 零预加载锁屏门禁、自动上锁、紧急抹除触发与拟真重置、文件发送/接收/进度/取消/离线导入导出状态与方法 |
| `scripts/bump-version.mjs`、`vite.config.ts`、`src/vite-env.d.ts`、`RELEASE.md`、`.github/workflows/release.yml` | 架构/发版（主线程） | `YY.M.D` / `-fixN` 日期版本同步脚本与每日一发守卫、前端 `__APP_VERSION__` 注入、6 平台发布配置 |
| `src/components/UnlockModal.tsx`、`Onboarding.tsx`、`AddContactModal.tsx`、`SettingsView.tsx`、`Sidebar.tsx`、`ChatView.tsx`、`MessageBubble.tsx`、`common.tsx`、`App.tsx`、`styles.css` | UI/UX（GPT-6.3 Astra Xhigh） | 极简安全锁屏页、锁定与数据保护设置（中性克制表述）、文件/图片上传与气泡预览下载、选文件导入、动态版本展示 |
| `src/__tests__/fileTransfer.test.ts`、`src/__tests__/wipeProtection.test.ts`、`src/__tests__/webDb.test.ts`、`src/__tests__/store.test.tsx`、`src/__tests__/interactions.test.tsx` | 后端 + GPT | 全链路单元与集成回归测试 |

---

## 任务分解

### 任务 1：提交 GPT 新 Logo/UI 改动与规格/计划文档
- [ ] 将当前工作区 GPT 的 Logo 与 UI 增量改动 + `docs/specs/2026-12-15-files-lock-calver-design.md` + `docs/plans/2026-12-15-files-lock-calver-plan.md` 提交到 `main`。

### 任务 2：Tauri Rust & Web IndexedDB v2 独立二进制附件存储 + 安全覆写销毁
- [ ] 在 `src-tauri/src/db.rs` 新增：
  - `validate_file_id`（严格 16–64 位小写 hex 防路径穿越）
  - `attachment_put_chunk(app_dir, file_id, index, data_b64)`
  - `attachment_assemble(app_dir, file_id, total_chunks)`（64 KB 缓冲区流式合并并删暂存目录）
  - `attachment_read_chunk(app_dir, file_id, offset, length)`
  - `attachment_info(app_dir, file_id)`（返回 `{ exists, size }`）
  - `attachment_save_to_path(app_dir, file_id, dest_path)`（流式复制 + `sync_all` + 字节校验）
  - `attachment_delete(app_dir, file_id)`（覆写归零/随机后删除）
  - `secure_shred_all(conn, app_dir)`（覆写私钥/设置、清空全表、逐文件覆写删除 `attachments/`、`PRAGMA secure_delete = ON; VACUUM;`）
  - 补充完整 Rust 单元测试（分片合并、流式读取、路径穿越拒绝、覆写销毁与 `VACUUM`）
- [ ] 在 `src-tauri/src/lib.rs` 注册新命令与 `AppDataDir` 状态。
- [ ] 在 `src/lib/webDb.ts` 升级 IndexedDB 到 v2（`attachments` + `attachment_chunks`），实现全部对应命令及 `secure_shred_all`，更新 `src/__tests__/webDb.test.ts` 覆盖二进制大块分片组装、读取与彻底抹除。
- [ ] 在 `src/lib/db.ts` 与 `src/lib/platform.ts` 暴露强类型接口（含 `saveBinaryAttachment`、`loadAttachmentBlobUrl`、`pickTextFile`、`pickAnyFiles`）。
- [ ] 运行 `cd src-tauri && cargo test` 与 `npx vitest run src/__tests__/webDb.test.ts` 验证全绿。

### 任务 3：`PigeonFile v1` 无限大小流式分片端到端加密模块
- [ ] 创建 `src/lib/fileTransfer.ts`：
  - 常量 `FILE_CHUNK_SIZE = 256 * 1024`、`NET_FILE_BLOCK_SIZE = 6000`
  - 附件消息体轻量描述符编码/解析（`encodeAttachmentMessage` / `parseAttachmentMessage`）
  - 协议控制帧构造与校验（`isFileManifestPayload` / `isFileChunkPayload`）
  - 增量 SHA-256 计算（`hashFileStreaming(file)`，每次读 256 KB 切片）
  - 分片 AEAD 加密/解密（`encryptFileChunk` / `decryptFileChunk`，AAD 绑定 `fileId + idx + totalChunks + fileSha256`）
  - 离线密文文件 `.pigeon-file` 流式打包与解析（`buildOfflineCipherFile` / `parseOfflineCipherFile`）
- [ ] 创建 `src/__tests__/fileTransfer.test.ts`：覆盖跨片重组、乱序解密、篡改单字节/篡改片号/替换 `fileId` 拒收、SHA-256 校验、超多片流式（模拟 1.5 MB = 6 片）与离线 `.pigeon-file` 编解码。
- [ ] 运行 `npx vitest run src/__tests__/fileTransfer.test.ts` 验证全绿。

### 任务 4：紧急抹除校验 + 拟真日常模板数据生成器
- [ ] 创建 `src/lib/wipeProtection.ts`：
  - `hashWipePassphrase(pass)`（16B 随机盐 + PBKDF2-SHA256 310,000 次）
  - `verifyWipePassphrase(pass, storedJson)`（常量时间比对）
  - 连续输错计数逻辑与门限校验（`DEFAULT_FAILED_WIPE_LIMIT = 10`）
- [ ] 创建 `src/lib/decoyTemplates.ts`：
  - 8 组自然中文日常模板联系人（物业、同事、球友、家人、快递点、同学、维修师傅、饭搭子）与多套人畜无害生活对话脚本；
  - `generateDecoySeed(rng?)` 随机选 1 个普通主人昵称 + 3–4 位不重复联系人 + 过去 6 天内自然错落的时间戳与对话，生成标准 40 位指纹格式，绝不含任何可疑关键字。
- [ ] 创建 `src/__tests__/wipeProtection.test.ts`：覆盖摘要验证、错误口令拒绝、常量时间、错输计数累加/重置、模板随机性与内容无敏感词断言。
- [ ] 运行 `npx vitest run src/__tests__/wipeProtection.test.ts` 验证全绿。

### 任务 5：升级 `StoreProvider`（零预加载门禁 + 抹除伪装 + 自动锁定 + 流式文件收发）
- [ ] 扩展 `src/lib/types.ts`（`AppSettings` 增加 `autoLockMins`、`lockOnBlur`；新增 `FileTransferState`、`AttachmentDescriptor`、`WipeProtectionConfig`）。
- [ ] 升级 `src/lib/store.tsx`：
  - 启动零预加载：`hasPassphrase === true` 时仅读 `identity` 与锁屏保护配置，绝不读业务数据或联网；解锁后调用 `hydrateUnlockedWorkspace()` 加载业务数据并连接房间/中继；
  - `lock()` 立即断连并清空全部业务状态与附件传输内存态；
  - 闲置自动上锁定时器 + `visibilitychange` 切后台自动锁定；
  - `unlock(passphrase)`：
    1. 命中 `wipe_pass_verifier_v1` → 执行 `executeSecureWipeAndDecoy(passphrase)`（断连 → `secureShredAll` → 生成新真实密钥对 + 写入随机拟真日常模板联系人与对话 → 解锁进入伪装工作区）；
    2. 正常解 PGP+PQ 成功 → 重置 `failed_unlock_count = 0` → `hydrateUnlockedWorkspace()`；
    3. 解锁失败 → 若开启 `failed_wipe_limit` 则累加计数，达到阈值立即触发 `executeSecureWipeAndDecoy()`，否则返回错误提示；
  - 暴露 `wipeProtection` 状态与 `setWipePassphrase(mainPass, newWipePass)` / `clearWipePassphrase(mainPass)` / `setFailedWipeLimit(mainPass, limit)`；
  - 接入 `sendFile(target, file, opts)` / `cancelFileTransfer(fileId)` / `exportOfflineEncryptedFile(target, file)` / `importOfflineEncryptedFile(file, contextContactId)` / `fileTransfers`；
  - 在 `receivePasteInternal` 中无感拦截 `pigeon-file-manifest` 与 `pigeon-file-chunk` 控制帧（支持乱序分片暂存、收到 manifest 后自动解密、全部集齐校验 SHA-256 并更新附件气泡状态）。
- [ ] 扩充 `src/__tests__/store.test.tsx` 与 `src/__tests__/endpoints.test.tsx`，覆盖：
  - 锁屏前业务数据为零、解锁后才加载；
  - 输入备用抹除口令销毁真实私钥与历史数据并无缝进入含 3–4 个日常模板联系人的全新身份；
  - 连续输错达到阈值自动抹除；
  - 多片加密文件经真实 RoomEngine 端到端发送、接收、SHA-256 校验与落盘还原字节完全一致！

### 任务 6：CalVer 日期版本工具与发版配置
- [ ] 创建 `scripts/bump-version.mjs`（支持 `YY.M.D` 每日一发守卫与 `--security` 生成 `-fixN`），运行 `node scripts/bump-version.mjs --date 26.12.15` 同步 5 处版本号。
- [ ] 更新 `vite.config.ts` 注入 `__APP_VERSION__`、`src/vite-env.d.ts` 声明全局常量、`RELEASE.md` 写入日期发版规范。

### 任务 7：委托 `GPT-6.3 Astra Xhigh` 实现全部新 UI/UX
- [ ] 通过 Orca orchestration 派发 `GPT-6.3 Astra Xhigh`（`--agent codex`，`remote-magpie/codex/gpt-6.3-astra` / `xhigh`）实现前端 UI/UX：
  - 极简安全锁屏页 `UnlockModal.tsx`（无昵称/头像泄露）
  - `Onboarding.tsx` 强制访问口令 + 可选备用抹除口令 + 选文件导入
  - `AddContactModal.tsx` 选文件导入公钥/密钥束
  - `SettingsView.tsx`「锁定与数据保护」区块（Apple 风格中性文案，统一使用「备用抹除口令」「抹掉数据」）+ 动态 `__APP_VERSION__`
  - `Sidebar.tsx` 一键锁定按钮
  - `ChatView.tsx` & `MessageBubble.tsx` 无上限加密文件/图片上传（选文件 + 拖拽 + 进度条/取消 + 图片预览 + 原文件保存 + 离线密文文件导入导出）
  - 补充 `src/__tests__/interactions.test.tsx` 新 UI 交互测试

### 任务 8：全量验证 + 委托 `GPT-6.3 Astra Xhigh` 只读审查 + 编译发布 `v26.12.15`
- [ ] 运行全套测试（root Vitest + `pigeon-room` + 隔离独立部署 + `src-tauri cargo test` + `pigeon-relay cargo test --features testing`）。
- [ ] 委托 `GPT-6.3 Astra Xhigh` 对全部新增后端加密/架构与前端 UI 做一次完整只读审查，清零所有 P0/P1 问题。
- [ ] 本机编译校验最新 Web/PWA、鸿蒙 `rawfile`、macOS Universal & arm64 DMG、iOS arm64 `.ipa`；推送 `main` 与 `v26.12.15` 标签触发 GitHub Actions 全 6 平台发布并核对 Release 全部资产到位。
