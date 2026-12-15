#!/bin/bash
# 构建鸿蒙版：先打前端 dist，复制进 rawfile，再用 DevEco 的 hvigor 构建 HAP
set -e
cd "$(dirname "$0")/.."
npm ci || npm install
npm run build
mkdir -p harmony/entry/src/main/resources/rawfile/dist
rm -rf harmony/entry/src/main/resources/rawfile/dist/*
cp -r dist/* harmony/entry/src/main/resources/rawfile/dist/
echo "前端资源已复制到 rawfile/dist"
echo "请用 DevEco Studio 打开 harmony/ 目录（或 hvigorw assembleHap）完成 HAP 构建"
