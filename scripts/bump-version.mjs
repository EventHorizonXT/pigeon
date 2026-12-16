#!/usr/bin/env node
// 密鸽 Pigeon CalVer 日期版本号管理工具
// 规则：
//   - 功能性更新：YY.M.D（如 26.12.15；个位月/日遵循 SemVer/Cargo 规范去前导零，如 27.1.5），一天最多发行 1 次
//   - 安全性紧急更新：YY.M.D-fixN（如 26.12.15-fix1），不受每日一次限制
// 用法：
//   node scripts/bump-version.mjs                 # 按今日日期（Asia/Shanghai）生成日常版
//   node scripts/bump-version.mjs --security      # 生成今日安全修复版（自动递增 -fix1, -fix2...）
//   node scripts/bump-version.mjs --date 26.12.15 # 指定日期
//   node scripts/bump-version.mjs --dry-run       # 仅预览不写文件
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const argv = process.argv.slice(2);
const isSecurity = argv.includes("--security");
const dryRun = argv.includes("--dry-run");
const dateFlagIdx = argv.indexOf("--date");
const explicitDate = dateFlagIdx >= 0 ? argv[dateFlagIdx + 1] : null;

function todayCalVerAsiaShanghai() {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: "Asia/Shanghai",
    year: "2-digit",
    month: "numeric",
    day: "numeric",
  }).formatToParts(new Date());
  const y = Number(parts.find((p) => p.type === "year")?.value);
  const m = Number(parts.find((p) => p.type === "month")?.value);
  const d = Number(parts.find((p) => p.type === "day")?.value);
  return `${y}.${m}.${d}`;
}

function parseBaseDate(raw) {
  const match = /^(\d{2})\.(\d{1,2})\.(\d{1,2})$/.exec(raw.trim());
  if (!match) {
    throw new Error(`日期格式无效 "${raw}"，期望 YY.M.D（例如 26.12.15）`);
  }
  const yy = Number(match[1]);
  const mm = Number(match[2]);
  const dd = Number(match[3]);
  // P2-08: 严格校验真实公历日期，拒绝如 27.2.31 等非法日期
  const fullYear = 2000 + yy;
  const check = new Date(Date.UTC(fullYear, mm - 1, dd));
  if (
    check.getUTCFullYear() !== fullYear ||
    check.getUTCMonth() !== mm - 1 ||
    check.getUTCDate() !== dd
  ) {
    throw new Error(`公历日期不存在 "${raw}"`);
  }
  return { yy, mm, dd, canonical: `${yy}.${mm}.${dd}` };
}

function listExistingTags(prefix) {
  // P2-08: git 命令失败必须 fail-closed 报错，禁止静默返回空数组导致重复发版
  const out = execFileSync("git", ["tag", "-l", `${prefix}*`], { cwd: root, encoding: "utf8" });
  return out
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
}

const base = parseBaseDate(explicitDate ?? todayCalVerAsiaShanghai());
const tags = listExistingTags(`v${base.canonical}`);
const hasRegularTagToday = tags.includes(`v${base.canonical}`);

let fixNum = 0;
if (isSecurity) {
  const existingFixes = tags
    .map((t) => {
      const m = new RegExp(`^v${base.canonical.replace(/\./g, "\\.")}-fix(\\d+)$`).exec(t);
      return m ? Number(m[1]) : 0;
    })
    .filter((n) => n > 0);
  fixNum = (existingFixes.length ? Math.max(...existingFixes) : 0) + 1;
  if (fixNum > 99) {
    throw new Error(`当日安全补丁序号 ${fixNum} 超出 1–99 上限（会溢出 versionCode）`);
  }
} else if (hasRegularTagToday) {
  console.error(
    `[bump-version] 今日常规版本 v${base.canonical} 已发行。按规范功能性更新每日最多发行一次；如为安全性紧急修复，请加 --security 生成 ${base.canonical}-fix1。`,
  );
  process.exit(1);
}

const nextVersion = fixNum > 0 ? `${base.canonical}-fix${fixNum}` : base.canonical;
// P1-25: 跨平台单调整数构建号（HarmonyOS versionCode / Android versionCode / Apple CFBundleVersion）：YYMMDD00 + fixNum
const nextVersionCode = base.yy * 1_000_000 + base.mm * 10_000 + base.dd * 100 + fixNum;

if (dryRun) {
  console.log(`[bump-version] dry-run -> version=${nextVersion}, tag=v${nextVersion}, versionCode=${nextVersionCode}`);
  process.exit(0);
}

// P2-08: 先在内存中完成全部 6 处清单变更与正则断言，再统一落盘；任一写入失败立即回滚已写文件
const plannedWrites = [];

function stageEdit(relPath, transform) {
  const absPath = join(root, relPath);
  const original = readFileSync(absPath, "utf8");
  const next = transform(original);
  plannedWrites.push({ relPath, absPath, original, next });
}

// 1. package.json
stageEdit("package.json", (raw) => {
  const pkg = JSON.parse(raw);
  pkg.version = nextVersion;
  return JSON.stringify(pkg, null, 2) + "\n";
});

// 2. package-lock.json
stageEdit("package-lock.json", (raw) => {
  const lock = JSON.parse(raw);
  lock.version = nextVersion;
  if (lock.packages && lock.packages[""]) {
    lock.packages[""].version = nextVersion;
  }
  return JSON.stringify(lock, null, 2) + "\n";
});

// 3. src-tauri/Cargo.toml（仅替换 [package] 段内首个 version 字段，并幂等校验）
stageEdit("src-tauri/Cargo.toml", (raw) => {
  const re = /^version\s*=\s*"[^"]+"/m;
  if (!re.test(raw)) {
    throw new Error("未能在 src-tauri/Cargo.toml 定位 version 字段");
  }
  return raw.replace(re, `version = "${nextVersion}"`);
});

// 4. src-tauri/Cargo.lock（同步主 crate pigeon 的 version，保证 --locked 构建一致）
stageEdit("src-tauri/Cargo.lock", (raw) => {
  const re = /(\[\[package\]\]\r?\nname = "pigeon"\r?\nversion = )"[^"]+"/;
  if (!re.test(raw)) {
    throw new Error("未能在 src-tauri/Cargo.lock 定位 pigeon 包 version 字段");
  }
  return raw.replace(re, `$1"${nextVersion}"`);
});

// 5. src-tauri/tauri.conf.json（同步 version 及 Android/iOS/macOS 单调构建号，P1-25）
stageEdit("src-tauri/tauri.conf.json", (raw) => {
  const conf = JSON.parse(raw);
  conf.version = nextVersion;
  conf.bundle = conf.bundle ?? {};
  conf.bundle.android = { ...(conf.bundle.android ?? {}), versionCode: nextVersionCode };
  conf.bundle.iOS = { ...(conf.bundle.iOS ?? {}), bundleVersion: String(nextVersionCode) };
  conf.bundle.macOS = { ...(conf.bundle.macOS ?? {}), bundleVersion: String(nextVersionCode) };
  return JSON.stringify(conf, null, 2) + "\n";
});

// 6. harmony/AppScope/app.json5
stageEdit("harmony/AppScope/app.json5", (raw) => {
  const codeRe = /"versionCode"\s*:\s*\d+/;
  const nameRe = /"versionName"\s*:\s*"[^"]+"/;
  if (!codeRe.test(raw) || !nameRe.test(raw)) {
    throw new Error("未能在 harmony/AppScope/app.json5 定位 versionCode 或 versionName 字段");
  }
  return raw
    .replace(codeRe, `"versionCode": ${nextVersionCode}`)
    .replace(nameRe, `"versionName": "${nextVersion}"`);
});

const written = [];
try {
  for (const item of plannedWrites) {
    writeFileSync(item.absPath, item.next, "utf8");
    written.push(item);
  }
} catch (err) {
  for (const item of written.reverse()) {
    try {
      writeFileSync(item.absPath, item.original, "utf8");
    } catch {
      // 尽量回滚
    }
  }
  throw err;
}

console.log(
  `[bump-version] 已原子同步全部 6 处版本号 -> ${nextVersion} (tag: v${nextVersion}, versionCode: ${nextVersionCode})`,
);
