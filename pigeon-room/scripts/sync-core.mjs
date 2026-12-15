#!/usr/bin/env node
// 将 pigeon-room/core/src/*.ts 同步到 cloudflare/src/core/ 与 vercel/src/core/
// 使 cloudflare/ 与 vercel/ 子目录可作为完全独立的仓库被 Cloudflare / Vercel 一键部署按钮克隆
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const srcDir = path.join(rootDir, "core", "src");
const targetDirs = [
  path.join(rootDir, "cloudflare", "src", "core"),
  path.join(rootDir, "vercel", "src", "core"),
];

const checkOnly = process.argv.includes("--check");

const sourceFiles = fs
  .readdirSync(srcDir)
  .filter((name) => name.endsWith(".ts"))
  .sort();

if (sourceFiles.length === 0) {
  console.error(`[sync-core] 未在 ${srcDir} 找到 .ts 源文件`);
  process.exit(1);
}

function expectedContent(fileName) {
  const raw = fs.readFileSync(path.join(srcDir, fileName), "utf8");
  return `// AUTO-SYNCED from pigeon-room/core/src/${fileName} — DO NOT EDIT DIRECTLY; run "npm run sync:core" in pigeon-room/\n${raw}`;
}

let drifted = false;

for (const targetDir of targetDirs) {
  const relTarget = path.relative(rootDir, targetDir);

  if (checkOnly) {
    if (!fs.existsSync(targetDir)) {
      console.error(`[sync-core] 缺失目标目录: ${relTarget}`);
      drifted = true;
      continue;
    }
    const existing = fs
      .readdirSync(targetDir)
      .filter((name) => name.endsWith(".ts"))
      .sort();

    if (JSON.stringify(existing) !== JSON.stringify(sourceFiles)) {
      console.error(
        `[sync-core] 文件列表不一致 (${relTarget}): 期望 [${sourceFiles.join(", ")}]，实际 [${existing.join(", ")}]`,
      );
      drifted = true;
    }

    for (const fileName of sourceFiles) {
      const targetPath = path.join(targetDir, fileName);
      const want = expectedContent(fileName);
      const got = fs.existsSync(targetPath) ? fs.readFileSync(targetPath, "utf8") : null;
      if (got !== want) {
        console.error(`[sync-core] 内容漂移: ${path.join(relTarget, fileName)}`);
        drifted = true;
      }
    }
  } else {
    fs.mkdirSync(targetDir, { recursive: true });
    for (const oldFile of fs.readdirSync(targetDir)) {
      if (oldFile.endsWith(".ts") && !sourceFiles.includes(oldFile)) {
        fs.unlinkSync(path.join(targetDir, oldFile));
      }
    }
    for (const fileName of sourceFiles) {
      fs.writeFileSync(path.join(targetDir, fileName), expectedContent(fileName), "utf8");
    }
    console.log(`[sync-core] 已同步 ${sourceFiles.length} 个文件 -> ${relTarget}`);
  }
}

if (checkOnly) {
  if (drifted) {
    console.error('[sync-core] 检测到漂移！请运行 "cd pigeon-room && npm run sync:core"');
    process.exit(1);
  }
  console.log(`[sync-core] 校验通过：${targetDirs.length} 个独立部署目录均与 core/src 完全同步 (${sourceFiles.length} 个文件)`);
}
