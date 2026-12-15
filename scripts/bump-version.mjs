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
  if (mm < 1 || mm > 12 || dd < 1 || dd > 31) {
    throw new Error(`日期范围无效 "${raw}"`);
  }
  return { yy, mm, dd, canonical: `${yy}.${mm}.${dd}` };
}

function listExistingTags(prefix) {
  try {
    const out = execFileSync("git", ["tag", "-l", `${prefix}*`], { cwd: root, encoding: "utf8" });
    return out
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
  } catch {
    return [];
  }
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
} else if (hasRegularTagToday) {
  console.error(
    `[bump-version] 今日常规版本 v${base.canonical} 已发行。按规范功能性更新每日最多发行一次；如为安全性紧急修复，请加 --security 生成 ${base.canonical}-fix1。`,
  );
  process.exit(1);
}

const nextVersion = fixNum > 0 ? `${base.canonical}-fix${fixNum}` : base.canonical;
// 单调整数 versionCode（HarmonyOS / Android 均兼容）：YYMMDD00 + fixNum
const nextVersionCode = base.yy * 1_000_000 + base.mm * 10_000 + base.dd * 100 + fixNum;

if (dryRun) {
  console.log(`[bump-version] dry-run -> version=${nextVersion}, tag=v${nextVersion}, versionCode=${nextVersionCode}`);
  process.exit(0);
}

// 1. package.json
const pkgPath = join(root, "package.json");
const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
pkg.version = nextVersion;
writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + "\n", "utf8");

// 2. package-lock.json
const lockPath = join(root, "package-lock.json");
const lock = JSON.parse(readFileSync(lockPath, "utf8"));
lock.version = nextVersion;
if (lock.packages && lock.packages[""]) {
  lock.packages[""].version = nextVersion;
}
writeFileSync(lockPath, JSON.stringify(lock, null, 2) + "\n", "utf8");

// 3. src-tauri/Cargo.toml
const cargoPath = join(root, "src-tauri/Cargo.toml");
const cargoRaw = readFileSync(cargoPath, "utf8");
const cargoNext = cargoRaw.replace(/^version\s*=\s*"[^"]+"/m, `version = "${nextVersion}"`);
if (cargoNext === cargoRaw) {
  throw new Error("未能在 src-tauri/Cargo.toml 定位 version 字段");
}
writeFileSync(cargoPath, cargoNext, "utf8");

// 4. src-tauri/tauri.conf.json
const tauriConfPath = join(root, "src-tauri/tauri.conf.json");
const tauriConf = JSON.parse(readFileSync(tauriConfPath, "utf8"));
tauriConf.version = nextVersion;
writeFileSync(tauriConfPath, JSON.stringify(tauriConf, null, 2) + "\n", "utf8");

// 5. harmony/AppScope/app.json5
const harmonyPath = join(root, "harmony/AppScope/app.json5");
const harmonyRaw = readFileSync(harmonyPath, "utf8");
const harmonyNext = harmonyRaw
  .replace(/"versionCode"\s*:\s*\d+/, `"versionCode": ${nextVersionCode}`)
  .replace(/"versionName"\s*:\s*"[^"]+"/, `"versionName": "${nextVersion}"`);
writeFileSync(harmonyPath, harmonyNext, "utf8");

console.log(
  `[bump-version] 已同步全部 5 处版本号 -> ${nextVersion} (tag: v${nextVersion}, versionCode: ${nextVersionCode})`,
);
