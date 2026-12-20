// 将仓库内已生成的信封小鸽图标同步到 Tauri Android / iOS 原生工程目录，并做逐文件 SHA-256 校验。
// 用法：
//   node scripts/sync-mobile-icons.mjs            # 自动同步当前存在的 gen/android 与 gen/apple
//   node scripts/sync-mobile-icons.mjs --android  # 强制同步并校验 Android 图标（目标目录不存在则失败）
//   node scripts/sync-mobile-icons.mjs --ios      # 强制同步并校验 iOS 图标（目标目录不存在则失败）
import { createHash } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
} from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const androidSourceRoot = join(root, "src-tauri/icons/android");
const iosSourceRoot = join(root, "src-tauri/icons/ios");
const defaultAndroidResDir = join(root, "src-tauri/gen/android/app/src/main/res");
const defaultIosAppIconDir = join(
  root,
  "src-tauri/gen/apple/Assets.xcassets/AppIcon.appiconset",
);

const STALE_ANDROID_TEMPLATE_FILES = [
  "drawable/ic_launcher_background.xml",
  "drawable-v24/ic_launcher_foreground.xml",
];

function sha256File(filePath) {
  return createHash("sha256").update(readFileSync(filePath)).digest("hex");
}

function collectFiles(dir, baseDir = dir) {
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === ".DS_Store") continue;
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectFiles(fullPath, baseDir));
    } else if (entry.isFile()) {
      results.push(relative(baseDir, fullPath));
    }
  }
  return results.sort();
}

function assertEqualHash(srcPath, dstPath, label) {
  if (!existsSync(dstPath)) {
    throw new Error(`[sync-mobile-icons] 缺少目标文件 (${label}): ${dstPath}`);
  }
  const srcHash = sha256File(srcPath);
  const dstHash = sha256File(dstPath);
  if (srcHash !== dstHash) {
    throw new Error(
      `[sync-mobile-icons] 图标哈希校验失败 (${label}): 期望 ${srcHash}，实际 ${dstHash}`,
    );
  }
}

export function syncAndroidIcons(resDir = defaultAndroidResDir) {
  if (!existsSync(androidSourceRoot) || !statSync(androidSourceRoot).isDirectory()) {
    throw new Error(`[sync-mobile-icons] 缺少 Android 源图标目录: ${androidSourceRoot}`);
  }
  if (!existsSync(resDir) || !statSync(resDir).isDirectory()) {
    throw new Error(
      `[sync-mobile-icons] 未找到 Android res 目录（请先运行 tauri android init）: ${resDir}`,
    );
  }

  const files = collectFiles(androidSourceRoot);
  if (files.length === 0) {
    throw new Error(`[sync-mobile-icons] Android 源图标目录为空: ${androidSourceRoot}`);
  }

  for (const staleRel of STALE_ANDROID_TEMPLATE_FILES) {
    const stalePath = join(resDir, staleRel);
    if (existsSync(stalePath)) {
      rmSync(stalePath, { force: true });
    }
  }

  for (const rel of files) {
    const src = join(androidSourceRoot, rel);
    const dst = join(resDir, rel);
    mkdirSync(dirname(dst), { recursive: true });
    copyFileSync(src, dst);
    assertEqualHash(src, dst, `android/${rel}`);
  }

  const adaptiveXmlPath = join(resDir, "mipmap-anydpi-v26/ic_launcher.xml");
  const adaptiveXml = readFileSync(adaptiveXmlPath, "utf8");
  if (
    !adaptiveXml.includes("@mipmap/ic_launcher_foreground") ||
    !adaptiveXml.includes("@color/ic_launcher_background")
  ) {
    throw new Error(
      `[sync-mobile-icons] Android 自适应图标配置异常: ${adaptiveXmlPath}`,
    );
  }

  const bgXmlPath = join(resDir, "values/ic_launcher_background.xml");
  const bgXml = readFileSync(bgXmlPath, "utf8");
  if (!bgXml.toLowerCase().includes("#faf9f5")) {
    throw new Error(
      `[sync-mobile-icons] Android 自适应图标底色异常（期望 #faf9f5）: ${bgXmlPath}`,
    );
  }

  return { target: resDir, count: files.length };
}

export function syncIosIcons(appIconSetDir = defaultIosAppIconDir) {
  if (!existsSync(iosSourceRoot) || !statSync(iosSourceRoot).isDirectory()) {
    throw new Error(`[sync-mobile-icons] 缺少 iOS 源图标目录: ${iosSourceRoot}`);
  }
  if (!existsSync(appIconSetDir) || !statSync(appIconSetDir).isDirectory()) {
    throw new Error(
      `[sync-mobile-icons] 未找到 iOS AppIcon.appiconset 目录（请先运行 tauri ios init）: ${appIconSetDir}`,
    );
  }

  const sourcePngs = collectFiles(iosSourceRoot).filter((rel) => rel.endsWith(".png"));
  if (sourcePngs.length === 0) {
    throw new Error(`[sync-mobile-icons] iOS 源图标目录为空: ${iosSourceRoot}`);
  }

  for (const rel of sourcePngs) {
    const src = join(iosSourceRoot, rel);
    const dst = join(appIconSetDir, rel);
    mkdirSync(dirname(dst), { recursive: true });
    copyFileSync(src, dst);
    assertEqualHash(src, dst, `ios/${rel}`);
  }

  const contentsPath = join(appIconSetDir, "Contents.json");
  if (!existsSync(contentsPath)) {
    throw new Error(`[sync-mobile-icons] 缺少 iOS AppIcon Contents.json: ${contentsPath}`);
  }
  const contents = JSON.parse(readFileSync(contentsPath, "utf8"));
  const declaredNames = [
    ...new Set(
      (contents.images ?? [])
        .map((img) => img?.filename)
        .filter((name) => typeof name === "string" && name.length > 0),
    ),
  ];
  if (declaredNames.length === 0) {
    throw new Error(`[sync-mobile-icons] iOS Contents.json 未声明任何图标文件名`);
  }
  for (const filename of declaredNames) {
    const src = join(iosSourceRoot, filename);
    const dst = join(appIconSetDir, filename);
    if (!existsSync(src)) {
      throw new Error(
        `[sync-mobile-icons] Contents.json 引用的图标在源目录不存在: ${filename}`,
      );
    }
    assertEqualHash(src, dst, `ios/Contents.json:${filename}`);
  }

  return { target: appIconSetDir, count: sourcePngs.length, verifiedInContents: declaredNames.length };
}

function parseCliArgs(argv) {
  const opts = {
    android: false,
    ios: false,
    androidResDir: defaultAndroidResDir,
    iosAppIconDir: defaultIosAppIconDir,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--android") {
      opts.android = true;
    } else if (arg === "--ios") {
      opts.ios = true;
    } else if (arg === "--android-res") {
      const next = argv[i + 1];
      if (!next) throw new Error("--android-res 需要提供目录路径");
      opts.androidResDir = next;
      opts.android = true;
      i += 1;
    } else if (arg === "--ios-appiconset") {
      const next = argv[i + 1];
      if (!next) throw new Error("--ios-appiconset 需要提供目录路径");
      opts.iosAppIconDir = next;
      opts.ios = true;
      i += 1;
    } else {
      throw new Error(`未知参数: ${arg}`);
    }
  }
  return opts;
}

const isDirectRun =
  process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];

if (isDirectRun) {
  const opts = parseCliArgs(process.argv.slice(2));
  const explicit = opts.android || opts.ios;
  let ran = 0;

  if (opts.android || (!explicit && existsSync(opts.androidResDir))) {
    const res = syncAndroidIcons(opts.androidResDir);
    console.log(`[sync-mobile-icons] Android 图标同步并校验通过（${res.count} 个文件）: ${res.target}`);
    ran += 1;
  }
  if (opts.ios || (!explicit && existsSync(opts.iosAppIconDir))) {
    const res = syncIosIcons(opts.iosAppIconDir);
    console.log(
      `[sync-mobile-icons] iOS 图标同步并校验通过（${res.count} 个文件，Contents.json 核验 ${res.verifiedInContents} 项）: ${res.target}`,
    );
    ran += 1;
  }
  if (!explicit && ran === 0) {
    console.log("[sync-mobile-icons] 当前未检测到 src-tauri/gen/{android,apple} 目录，跳过同步。");
  }
}
