#!/bin/bash
# Android 本地构建脚本（在满足以下条件的机器上执行）：
#   - Java 17+、Node ≥ 20、Rust stable
#   - ANDROID_HOME 指向 Android SDK（含 platform-tools / platforms;android-34 / build-tools;34 / ndk;26+）
#   - rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# 产出：debug 签名 APK（可直接安装体验）；正式发布请在 Gradle 配置上传签名密钥。
set -euo pipefail
cd "$(dirname "$0")/.."

: "${ANDROID_HOME:?请设置 ANDROID_HOME 环境变量（Android SDK 路径）}"
export PATH="$ANDROID_HOME/platform-tools:$PATH"

echo "==> Rust Android targets"
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android

echo "==> 初始化 Android 工程（首次）"
npm run tauri -- android init || true

echo "==> 同步并校验 Android 图标资源"
node scripts/sync-mobile-icons.mjs --android

echo "==> 注入 Android 备份排除与 Keystore 桥接"
node scripts/patch-android-security.mjs

echo "==> 构建 APK (arm64)"
npm run tauri -- android build --apk --target aarch64

echo "==> 产物："
find src-tauri/gen/android -name "*.apk" -exec ls -lh {} \;
