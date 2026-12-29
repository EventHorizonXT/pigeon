# 密鸽（Pigeon）威胁模型与安全边界（Threat Model）

> **适用版本**：`main` 分支及 `v26.12.27-fix1` 之后的正式发布版本（注：SLSA 构建溯源证明、加密大对象旁路、窗口级前向保密与分档随机填充自 `v26.12.27-fix1` 之后的 `main` 分支起引入）
> **核心架构原则**：**零信任中继（Untrusted Relay） + 本地受控客户端 + 可选零服务器离线密文块**。
> 本文档以工程事实为准，明确写清密鸽**保护什么、如何保护、以及明确不保护什么**。

---

## 1. 安全假设与角色模型

| 角色 / 组件 | 信任假设 | 设计立场 |
| :--- | :--- | :--- |
| **用户本地设备（OS 与独立分发的客户端二进制）** | **受信任执行边界（TCB）** | 所有密钥生成、验签、加解密、安全码派生均在本机完成。原生客户端使用纯 Rust 核心 `pigeon-core`（`#![forbid(unsafe_code)]`）隔离私钥。 |
| **私人中继（Cloudflare Workers / Rust `pigeon-relay`）** | **完全不可信（敌手模型）** | 仅被视为密文信封搬运工、临时离线队列及可选密文大对象（R2 / 本地磁盘 `PGB1`）暂存层。客户端假定中继可窃听、重放、篡改、注入伪造消息或撒谎目录昵称。 |
| **独立单房间（`pigeon-room/{cloudflare,vercel}`）** | **完全不可信（敌手模型）** | 1 实例 = 1 隔离房间；客户端强制绑定 `room_scope`、`bundleHash` 与外层 `msgId`，防跨房重放与冒充。 |
| **第三方镜像加速（`gh-proxy.com` / `ghproxy.net`）** | **完全不可信** | 仅用于下载字节流加速；预期 `SHA-256` 唯一信源为 GitHub 官方 Release API，下载与安装前双次常量时间核验。 |
| **外部唤醒通道（Bark / ntfy / UnifiedPush / Webhook）** | **不可信提醒管道** | 仅接收固定零明文唤醒脉冲，绝不携带发送者、昵称、消息内容或群组标识。 |

---

## 2. 密码学协议与信任根

### 2.1 混合抗量子与经典双层保护
- **经典身份层（OpenPGP RFC 4880 / 9580）**：Ed25519 + X25519（默认）或 NIST P-256；支持标准 `.asc` 公私钥导入导出，并与 OpenPGP 工具兼容。
- **抗量子层（`PigeonPQ v1` / `PigeonSeal v2`）**：
  - **密钥封装**：`X25519 + ML-KEM-768`（FIPS 203）混合派生对称密钥 → `XChaCha20-Poly1305` AEAD 加密——经典与抗量子两类算法中任一未被攻破即维持机密性，防御「先截获、后量子破解（HNDL）」攻击；
  - **身份签名**：`Ed25519 + ML-DSA-65`（FIPS 204）**双签 AND 组合**——经典与抗量子两类算法中任一未被攻破即维持来源真实性与防伪造完整性；
  - **分档随机填充（Bucket Padding）**：默认开启向后兼容的内层 JSON `"pad"` 随机填充（`512 B / 2048 B / 8192 B` 及 4 KiB 步进至 64 KiB），覆盖私聊、群聊、已读回执、多端同步镜像、历史同步与文件清单，掩蔽短消息真实长度；
  - **窗口级前向保密（Windowed Forward Secrecy）**：支持在连接多设备感知私人中继且权威确认单设备在线时按周期（默认 7 天）自动滚动 `X25519 + ML-KEM-768` 封装预钥，并对超过宽限期（默认 14 天，1–30 天可配；同时最多保留最近 8 个历史代次，超限继续手动轮换将提前淘汰最旧代次）的过期旧封装子私钥自动执行独立清理与覆零（不递增代次、不中断多端同步、并在导出加密备份前同步擦除过期旧钥）；
  - **密钥束（`BundleV2`）**：通过稳定抗量子身份锚 `pqAnchor`（SHA3-256）、Ed25519 + ML-DSA-65 双自签名及 PGP 绑定签名将经典指纹与抗量子公钥密码学绑定。
- **端到端加密文件（`PigeonFile v1` / `PGB1` / `PGA2`）**：
  - 192 KiB 流式分片 `XChaCha20-Poly1305` 加密，每片 AAD 绑定 `fileId / chunkIdx / totalChunks / fileSha256`，接收端完成全部密文分片解密与组装后再执行整文件长度与 SHA-256 完整性核验，通过后才标记为已验证可用；
  - 对大于 192 KiB 的多片文件，若私人中继启用可选 R2 / 本地磁盘旁路且客户端开启旁路开关，本机打包为 `PGB1` 密文容器直传 `/blobs`，WS 队列仅投递单条绑定 `blobId / blobSize / blobSha256` 的轻量清单（v2 抗量子路径下由发件人 Ed25519 + ML-DSA-65 双签并加密，兼容纯 PGP 联系人路径下由 OpenPGP 签名并加密；需收发双方均为支持 PGB1 的版本；关闭设置或中继未启用时自动回退 192 KiB 队列分片直投）；
  - 本机落盘使用独立 `PGA2` 静态认证帧加密；图片发送前可选本机智能压缩（WebP / 1920px，自动跳过 GIF、APNG、动态 WebP、SVG 及不支持 WebP 编码时的透明图）。
- **端到端加密已读回执**：
  - 以独立加密控制帧 `pigeon-read-receipt` 经 `PigeonSeal v2` / 签名 PGP 通道传输，中继不可见；遵循双向互惠开关（关闭后既不外发也不区分显示）。

### 2.2 防中间人与信任核验
- **60 位安全码 v2**：由双方 OpenPGP 指纹与稳定 `pqAnchor` 共同派生，通过面对面/语音等带外渠道核对；滚动封装预钥不会使已验证安全码失效。
- **零信任目录查钥与离线配网二维码**：通过中继成员目录或指纹添加联系人时，客户端忽略服务端声称的昵称，始终本机解析公钥并重新派生指纹、校验 `BundleV2` 双自签与 PGP 绑定签名；离线生成的 `pigeon://relay` 配网二维码支持可选附带邀请人指纹与长期身份字段域分离 SHA-256 摘要（`bh`，绑定 PGP 指纹与长期抗量子签名公钥，跨预钥滚动保持稳定），客户端在成功连接该中继后拉取邀请人公钥并按 `bh` 执行 fail-closed 核验，失败即拒绝自动添加邀请人以防中继掉包。
- **组织证书链与吊销**：支持 `root -> admin -> member` 双签证书链校验及双签吊销声明（自吊销与同组织上级吊销），单调防回滚。

---

## 3. 本地密钥托管与终端纵深防御

| 防护层 | 当前实现 | 平台差异与诚实边界 |
| :--- | :--- | :--- |
| **私钥隔离、RAM 密封与进程加固** | 原生端（桌面/Android/iOS）私钥与本地数据密钥全生命周期驻留纯 Rust `pigeon-core`（`#![forbid(unsafe_code)]`）内存，采用 XOR 随机掩码 `RamSealedSecret` + `Zeroizing` 托管并在锁屏或切换身份时立即覆零；客户端宿主 `src-tauri` 启用禁用核心转储（`RLIMIT_CORE=0` / Linux·Android `PR_SET_DUMPABLE=0` / Apple 正式版 `PT_DENY_ATTACH`）并提供 `mlock` 能力探针。 | 真实密钥与掩码当前位于常规可换页 Rust 堆内存（尚未接入 `LockedKeyPage` 锁页）；Windows 的 `SetErrorMode` 仅抑制崩溃弹窗而不禁用 WER 转储；Web / PWA 与鸿蒙 ArkWeb 受限于浏览器沙箱，无法调用系统进程防转储或硬件密钥库。 |
| **硬件 / OS 密钥库托管** | 原生端本机数据库封装密钥原子迁移至系统安全硬件/密钥库，回读逐字节核对一致后再覆写清理旧明文文件。 | **macOS / iOS**：Apple Keychain（`WhenUnlockedThisDeviceOnly`，不同步 iCloud；iOS 同步启用 `NSFileProtectionComplete`）。<br>**Android**：Android Keystore AES-256-GCM（优先 StrongBox，自动回退 TEE），强制 `allowBackup="false"` 与 `dataExtractionRules` 排除。<br>**Windows**：DPAPI（`CryptProtectData` + 档案独立熵）。<br>**Linux**：Secret Service（D-Bus）。<br>**统一降级说明**：若任一平台首次初始化无法访问系统密钥库（例如无守护进程的 Linux 环境或未签名 macOS 缺少 Keychain 权限），会诚实降级为 `0600` 本地文件并在设置页安全态势中显式提示。 |
| **口令防暴力破解** | 新建与改密口令验证器、`PqKeyring` 封装与 `.pigeon.json` 完整加密备份采用 **Argon2id**（同时保持对旧版 PBKDF2 v1 备份与数据的向后兼容）。 | 标准 OpenPGP v4 `.asc` 私钥保护层遵循 OpenPGP 互通格式（Iterated-and-Salted SHA-256 S2K）；弱口令仍可能被离线字典攻击破解；密鸽无云端找回机制，忘记口令将无法解密本地数据。 |
| **多身份物理沙箱** | 同设备多身份使用独立物理目录（独立 SQLite、附件目录与独立密钥库槽位），严格单活切换与会话代次（`lock_gen` / `workspaceEpoch`）栅栏防护。 | 仅隔离应用内身份状态，无法阻止具备同用户完整文件系统权限的本机恶意软件窥探运行时内存。 |
| **锁屏门禁与本地清理** | 新建身份强制口令；锁屏态零外部网络请求、常规启动不读取私钥或正文；支持闲置/失焦自动锁定与本地彻底清空（`PRAGMA secure_delete = ON` + WAL 清理 / IndexedDB 清除）。 | 闪存（SSD / UFS）的底层磨损均衡（Wear Leveling）可能导致物理块短期残留，故硬件/系统密钥库擦除槽位与静态加密是主要防线。 |

---

## 4. 应用内更新器与离线唤醒推送安全边界

- **零信任应用内更新（macOS / Windows / Linux / Android）**：
  - 仅接受官方发布路径 `https://github.com/EventHorizonXT/pigeon/releases/download/v<tag>/<safe_filename>`；
  - 预期 `SHA-256` **只采信** `https://api.github.com/repos/EventHorizonXT/pigeon/releases/latest` 返回值；若缺失官方摘要，强制禁用第三方镜像（`gh-proxy.com` / `ghproxy.net`）并仅允许 GitHub 直连；
  - 禁用自动重定向，手工逐跳校验（最多 5 跳、`https://`、无 userinfo、封禁全部私网/回环/链路本地/CGNAT/ULA/NAT64/6to4/Teredo/保留段），每跳执行 DNS 预解析并验证所有返回 IP 后用 `resolve_to_addrs` 固定目标 IP（防 DNS 重绑定）；
  - 流式写入缓存 `.part` 文件（上限 256 MiB、20 秒响应头超时、25 秒分块超时、实时取消立即删 `.part`），提交与点击「立即安装」前执行双次常量时间 `SHA-256` 校验并拒绝符号链接（防 TOCTOU）；
  - Android 端通过独立 `PigeonUpdateFileProvider`（仅共享 `cache/updates/`）调起系统安装器，并受 Android 系统对正式签名证书一致性的二次校验；iOS 未签名 `.ipa` 保持浏览器下载后重签。
- **零明文离线唤醒推送（Bark / ntfy / UnifiedPush / Webhook）**：
  - 双中继（Workers & Rust）均执行严格 SSRF 防御（仅 `https://`、无凭据、拒绝私网/回环/元数据/IPv6 过渡段、`redirect: "error"` / `Policy::none()`；其中 Rust 中继额外执行 DNS 预解析与 `resolve_to_addrs` IP 固定，Cloudflare Workers 受限于运行时由边缘网络执行出站解析）；
  - 仅在真实新消息首次离线入队时按 15 秒原子冷却派发固定泛化文案或 `pigeon_wakeup` 脉冲，绝不包含发送者指纹、昵称、消息正文或群组 ID；收到 `410 Gone`（以及 UnifiedPush 协议 `404 Not Found`）时自动失效清理服务端订阅；设备撤销或离线清除后同步移除服务端配置。

---

## 5. 明确不保护的范围（Non-Goals & 已知局限）

为了避免误导用户，以下风险**明确不在当前防御承诺内**：

1. **网络层与中继元数据可见性**：
   - 查询在线状态时，私人中继可见被查询的联系人与中继群成员指纹。通讯录在各通道间共享，从独立房间导入通讯录的联系人也会参与查询。关闭成员目录可见性只影响公开列名，中继仍能看到查询。重连后短时间内会复查在线状态，收到新消息也可能触发复查。
   - 中继节点（及 Cloudflare / 宿主云平台）可以看到：客户端连接 IP 与在线时段、账号公开指纹与公钥、目录可见性标记、登记的设备 ID 与设备名、**私聊双方的通信关系图谱（`from_fpr` ↔ `to_fpr`）、消息 ID 与发送/入队时间戳（含打开会话后触发加密已读回执的时序相关性）**、私人中继群组的群名与成员指纹列表、离线队列消息条数与密文体积、**可选大对象旁路的 `blob_id` / `uploader_fpr` / 密文体积 / `sha256` / 过期时间**，以及**设备登记的离线推送端点 URL（`devices.push_url` 在服务端明文存储，若端点内含推送令牌，取得中继数据库访问权者可向该端点发送任意推送）**。
   - **暂未内置洋葱路由或恒定速率掩护流量**：分档随机填充仅掩蔽短消息精确长度，无法隐藏通信频率与客户端真实 IP；若需隐藏 IP，请在系统层配合可信 VPN / Tor / 代理网络使用。
2. **前向保密的时间窗口边界（Windowed Forward Secrecy）**：
   - 密鸽选择兼容**零服务器离线密文块**与**多设备无冲突同步**，因此不采用交互式 Double Ratchet。
   - 自动周期轮换默认仅在连接多设备感知私人中继且确认单设备在线时激活；在轮换周期与宽限期窗口内，若设备私钥或未清理的旧备份失陷，窗口期内截获的密文仍存在解密风险；多设备用户需在手动滚动封装预钥后及时同步新加密备份。
3. **已沦陷的操作系统或恶意输入法 / 录屏软件**：
   - 若设备本身已感染具备 root/管理员权限的木马、键盘记录器或恶意系统级截屏，任何端到端加密软件均无法保护正在屏幕显示或输入的明文。
4. **平台代码签名现状**：
   - **Android**：正式 Release APK 使用仓库托管的正式发布密钥签名，当 CI 配置可选 `ANDROID_SIGNING_CERT_SHA256` Secret 时强制核验签名证书 SHA-256；
   - **macOS / Windows / iOS**：当前开源社区版 macOS `.dmg` 未经 Apple 公证（首次运行需右键「打开」），Windows 安装包未购置商业 EV 签名证书，iOS `.ipa` 为未签名构建包（需 AltStore / Sideloadly / Xcode 重签）。用户应始终通过 `SHA256SUMS.txt` 与 GitHub SLSA 构建溯源证明核验产物来源。

---

## 6. 持续验证与审计状态

- **跨语言黄金向量回归**：`pigeon-core` 与 TypeScript 实现之间维护 3 套双向字节级黄金向量测试（`interop_vectors`、`phase2_interop`、`phase3_interop`），每次 CI 强制验证。
- **IPC 契约守卫**：自动化测试验证前端 `src/lib/db.ts`、`mockTauriDb` 与 Rust `src-tauri/src/lib.rs` 注册的全部 Tauri IPC 命令及参数/返回值线缆格式完全一致。
- **解析器模糊测试与对抗回归**：`pigeon-core/fuzz/` 提供针对信封分块、`PigeonFile v1`、`PigeonSeal v2`、`BundleV2`/证书链/吊销与 OpenPGP 消息/签名的 LibFuzzer 靶场，`pigeon-core/tests/fuzz_smoke.rs` 在每次稳定版 CI 与 MSRV 1.85 中基于静态固定样本及真实线缆种子执行固定种子变异冒烟回归（并断言核心解析与验签路径均被命中），配合持续 `cargo-fuzz` 检验 `#![forbid(unsafe_code)]` 下对畸形输入流的抗崩溃能力。
- **多轮独立只读对抗审计**：各阶段均经过独立只读对抗审计与全量回归闭环；目前尚未委托外部第三方商业安全公司出具公开正式审计报告。
