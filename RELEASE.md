# 密鸽 Pigeon 全平台发行指南

## 发行前验证与披露

在装有 Node 22、Rust stable 和 Google Chrome 的环境中，从仓库根目录执行下列检查。浏览器测试需要本机回环网络，不需要线上账号或云端中继。

```sh
npm ci
npm run typecheck
npm test
npm run test:scripts
npm run build
npm run test:browser
(cd pigeon-relay/cloudflare && npm ci && npm run typecheck && npm test && npm run dry-run)
npm run test:browser -- --workers
(cd pigeon-relay/cloudflare && npm run dry-run -- --config wrangler.rc.jsonc)
```

浏览器回归分两部分。Chrome 打开生产包，检查首次引导和创建身份时的 Web OpenPGP 加载时机，确认离线资源就绪，关闭页面后断网重新进入并加载设置。通信测试在内存中单独构建客户端，使用真实 StoreProvider、界面和 IndexedDB。三个隔离的浏览器上下文覆盖邀请加入、双向消息、离线补收、双端重连后在线标记恢复、文件下载比对、新机导入、双端确认同步、单个原件取回、长会话翻页和窄屏提示。测试入口不打入发行包。

默认测试运行本机 Rust 中继。`--workers` 使用独立的 `wrangler.rc.jsonc`、随机临时口令、本机 workerd、SQLite Durable Object 和模拟 R2，另检查附件经过 Blob 上传与下载。两种中继均只监听回环地址。试构建和本地测试不会部署云端服务。

### RC 预发布和跨设备验收

1. 仅在获授权的测试环境使用 `pigeon-relay/cloudflare/wrangler.rc.jsonc`。核对 Worker 名称 `pigeon-relay-rc`、独立 Durable Object 与专用桶 `pigeon-blobs-rc`。通过平台的秘密管理配置独立的 `RELAY_SECRET`，保持 `ALLOW_PUBLIC_RELAY=false`，禁止复用正式环境口令、桶或用户身份。队列和 Blob 保留期均配置为 1 小时，验收结束后还需清理测试资源。
2. 记录生产构建摘要、设备型号、系统和浏览器版本。两台设备通过不同网络访问受信任的 HTTPS 站点与 WSS 测试中继，验证未携带口令时连接被拒绝，再使用一次性测试身份互加、互发、离线入队并补收。记录双端恢复连接到双方显示在线的耗时、重复或丢失条数。
3. 在移动端验证安装、软键盘、窄屏提示、横竖屏、后台恢复、切换 Wi-Fi 与蜂窝网络、离线冷启动和重新解锁。使用合成附件验证下载一致性、迁移占位、拒绝后重试取回、锁定重启后仍能保存原件。
4. 分别记录回环、同机局域网地址、跨物理设备和公网结果。桌面 WebKit 与模拟移动视口单列。对未实测的平台保留「未验证」，凭据、邀请链接、备份和消息正文不得写入报告。

### 当前验证边界

| 平台 | 自动化覆盖 | 真机或安装记录 |
| --- | --- | --- |
| Web PWA | Chrome 本机中继、离线冷启动、桌面和窄屏布局 | 移动端浏览器和系统级 PWA 安装未报告 |
| macOS | 本地 Rust 与 Tauri 测试 | 未报告 DMG 安装、签名及公证实测 |
| Windows、Linux | 流水线分别构建安装产物 | 未报告安装或升级实测 |
| Android、iOS、HarmonyOS | 构建与脚本按发行矩阵执行 | 未报告签名安装、后台切换或真机互通实测 |

每次发行在发布页按平台记录设备型号、系统版本、文件名、签名主体与公证状态、安装步骤、实测结果和已知限制。没有证据的项目标记为「未验证」。独立代码审查按范围列出发现、修复与复验进度，区分自动审查和外部人工审计。构建与来源证明不能替代真机验收。协议与中继可见信息见 [威胁模型](THREAT_MODEL.md)。

### 首次连接体验验收

邀请 5 位未使用过密鸽的参与者，提供隔离测试身份、可信联系人和测试邀请链接。每人从打开邀请开始独立操作，计时到对端收到第一条消息为止。目标是至少 4 人在 3 分钟内完成。记录平台、耗时、卡住的步骤、是否需要帮助和失败原因。请勿采集口令、密钥、邀请链接或聊天内容。当前没有真人样本，界面自动化结果单独报告。

## 版本号与发版纪律（CalVer）

- **常规功能版**：按日期命名 `YY.M.D`（如 `26.12.15`，对应标签 `v26.12.15`；个位月/日遵循 Cargo/SemVer 规范不带前导零，如 `27.1.5`）。**功能性更新攒齐后一天最多发行 1 次**。
- **安全性紧急版**：不受每日一次限制，版本号追加 `-fixN`（如 `26.12.15-fix1`、`26.12.15-fix2`）。
- **一键同步版本**：
  ```bash
  npm run version:bump        # 常规功能版（若当日已发常规版会自动阻止）
  npm run version:security    # 安全紧急修复版（自动递增 -fixN）
  ```
  脚本原子同步 `package.json`、`package-lock.json`、`src-tauri/Cargo.toml`、`src-tauri/Cargo.lock`、`src-tauri/tauri.conf.json`、`harmony/AppScope/app.json5`（单调递增 `versionCode`），前端通过 Vite `__APP_VERSION__` 自动展示当前版本。

## 6 平台自动化发行矩阵

推送 `v*` 标签（如 `v26.12.16`）或在 GitHub Actions 手动触发 `.github/workflows/release.yml` 后，流水线会自动构建并将全部 6 个平台的客户端挂载到 GitHub Release：

| 平台 | GitHub Release 产物 | 最低版本 / 说明 |
| --- | --- | --- |
| **Windows** | `Pigeon_<tag>_windows_x64.msi` / `_setup.exe` | Windows 10/11 `x86_64` 原生 Tauri 2 安装包 |
| **Linux** | `Pigeon_<tag>_linux_x64.deb` / `.rpm` / `.AppImage` | `x86_64` Debian/Ubuntu/Fedora 与通用 Linux |
| **macOS** | `Pigeon_<tag>_macos_universal.dmg` / `_arm64.dmg` | macOS 13.0+（Apple Silicon + Intel 双架构与 arm64 单架构） |
| **Android** | `Pigeon_<tag>_android_arm64.apk` | Android `arm64-v8a`（正式 `v*` 标签推送强制要求配置 `ANDROID_KEYSTORE_B64` 等正式签名 Secrets；配置可选 `ANDROID_SIGNING_CERT_SHA256` 时同步强制核验签名证书 SHA-256 指纹；仅手动预发布流水线允许生成隔离包名 `app.pigeon.desktop.test` 的 `_test_signed.apk`） |
| **iOS** | `Pigeon_<tag>_ios_arm64_unsigned.ipa` & `.xcarchive.tar.gz` | iOS 16.4+ 真机未签名测试包（可用 AltStore / Sideloadly / Xcode 个人证书重签安装） |
| **鸿蒙 HarmonyOS & Web PWA** | `Pigeon_<tag>_harmony_project.zip` & `Pigeon_<tag>_web_pwa.zip` | 鸿蒙 ArkWeb 工程已内置最新 `rawfile/dist`，DevEco Studio 打开即可构建 `.hap`（配置 `HARMONY_CLI_URL` Secret 可自动出 `.hap`）；Web PWA 离线可用、IndexedDB 持久化 |

## 一、Serverless 单房间一键部署

`pigeon-room/cloudflare` 与 `pigeon-room/vercel` 均已完全自包含核心协议代码（通过 `cd pigeon-room && npm run sync:core` 从 `pigeon-room/core/src/` 同步并在 CI 中做漂移校验），可直接通过仓库 README 中的官方按钮一键克隆部署，无需任何外部 monorepo 上级目录。

## 二、本机编译桌面与移动端

### macOS（Universal + arm64）

```bash
npm ci
npm run tauri -- build --bundles app --target universal-apple-darwin
npm run tauri -- build --bundles app --target aarch64-apple-darwin
# 使用 hdiutil 打包并校验（避免无头环境 AppleScript bundle_dmg.sh 挂起）
```

### Linux（本机容器）

```bash
docker build -f Dockerfile.linux-build -t pigeon-linux-build .
docker run --rm -v "$PWD/dist-linux:/out" pigeon-linux-build
```

### iOS（最低要求 iOS 16.4+）

```bash
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
export PATH="/Applications/Xcode.app/Contents/Developer/usr/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
brew install cocoapods
rustup target add aarch64-apple-ios
rustup component add llvm-tools
IPHONEOS_DEPLOYMENT_TARGET=16.4 npm run tauri -- ios init --ci
node scripts/sync-mobile-icons.mjs --ios
IPHONEOS_DEPLOYMENT_TARGET=16.4 npm run tauri -- ios build --target aarch64 --no-sign --archive-only --ci
```

### Android

```bash
scripts/build-android.sh   # 需 Java 17 + Android SDK 34 + NDK 26+
```

### 鸿蒙 HarmonyOS

```bash
./harmony/build.sh         # 编译 dist/ 并同步进 harmony/entry/src/main/resources/rawfile/dist/
# 用 DevEco Studio 打开 harmony/ 目录 → Build Hap(s)
```

## 三、签名与公证（正式发行 vs 测试分发）

> **签名提示**：正式 `v*` 标签推送流水线默认强制要求正式 Android 签名凭据（未配置则 fail-closed 失败）；仅手动 `workflow_dispatch` 且显式关闭 `require_release_signing` 时才会以独立测试包名 `app.pigeon.desktop.test` 生成预发布 `_test_signed.apk`。若未配置 Apple/Windows 正式签名凭据，自动构建产出的 macOS `.dmg` 与 iOS `.ipa` 为**未签名测试分发构建**。面向外部公众正式发布前请配置正式签名与公证凭据：

- **macOS 正式签名与公证**：配置 `APPLE_SIGNING_IDENTITY`、`APPLE_ID`、`APPLE_PASSWORD`、`APPLE_TEAM_ID`，签名后使用 `codesign --verify --deep --strict` 与 `xcrun notarytool submit` / `xcrun stapler staple`。
- **Windows**：配置代码签名证书（EV / Azure Trusted Signing）。
- **Android**：在 GitHub Secrets 配置 `ANDROID_KEYSTORE_B64`、`ANDROID_KEYSTORE_PASS`、`ANDROID_KEY_ALIAS`、`ANDROID_KEY_PASS`（推荐同时配置 `ANDROID_SIGNING_CERT_SHA256` 开启签名证书 SHA-256 指纹强校验）。
- **iOS**：使用 Apple Developer 证书与 Provisioning Profile 导出已签名 `.ipa`（TestFlight / App Store / Ad-Hoc）。
- **鸿蒙**：在 DevEco Studio 中配置 HarmonyOS 应用签名证书（`.p12` / `.cer` / `.p7b`）导出正式 `.hap`，或在 GitHub Secrets 配置 `HARMONY_CLI_URL` 启用无头 `.hap` 构建。
