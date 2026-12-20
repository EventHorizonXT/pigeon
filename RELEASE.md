# 密鸽 Pigeon 全平台发行指南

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
