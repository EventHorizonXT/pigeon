// 从独立 SVG 生成各端图标。运行 node src-tauri/icons/gen-icon.mjs
import { execFileSync } from "node:child_process";
import { copyFileSync, cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const native = join(root, "src-tauri/icons");
const web = join(root, "public/icons");
const source = join(web, "pigeon.svg");
const tmp = mkdtempSync(join(tmpdir(), "pigeon-icons-"));
const paper = "#faf9f5";

function render(file, out, sizes = []) {
  execFileSync(process.execPath, [
    join(root, "node_modules/@tauri-apps/cli/tauri.js"), "icon", file,
    "--output", out, "--ios-color", paper, ...sizes.flatMap(size => ["--png", String(size)]),
  ], { cwd: root, stdio: "inherit" });
}

const raster = size => join(tmp, `${size}x${size}.png`);
// 原图中心 (15.5, 12.5)。为启动器的圆形裁剪和自适应前景预留边距。
function padded(side, background, sizes) {
  const file = join(tmp, "padded.svg");
  const x = 15.5 - side / 2, y = 12.5 - side / 2;
  const svg = readFileSync(source, "utf8").replace(/viewBox="[^"]+"/, `viewBox="${x} ${y} ${side} ${side}"`);
  writeFileSync(file, svg.replace("<defs>", background + "<defs>"));
  render(file, tmp, sizes);
}

try {
  // 直接写 icons 时 CLI 可能把 iOS 图标改写到已有 Xcode 工程，导致源目录仍是旧图。
  const generated = join(tmp, "native");
  render(source, generated);
  cpSync(generated, native, { recursive: true });
  // 显式渲染 hdpi 的 48dp 图标，和圆形版本保持相同的 1.5 倍像素密度。
  render(source, tmp, [72, 192, 1024]);
  copyFileSync(raster(72), join(native, "android/mipmap-hdpi/ic_launcher.png"));
  copyFileSync(raster(1024), join(native, "source-icon.png"));
  copyFileSync(raster(192), join(web, "icon-192.png"));
  copyFileSync(join(native, "icon.png"), join(web, "icon-512.png"));
  copyFileSync(join(native, "ios/AppIcon-60x60@3x.png"), join(web, "apple-touch-icon.png"));

  padded(44, `<rect x="-6.5" y="-9.5" width="44" height="44" fill="${paper}"/>`, [512, 1024]);
  copyFileSync(raster(512), join(web, "icon-maskable.png"));
  for (const dir of ["AppScope", "entry/src/main"]) {
    copyFileSync(raster(1024), join(root, "harmony", dir, "resources/base/media/app_icon.png"));
  }

  const densities = ["mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi"];
  const scales = [1, 1.5, 2, 3, 4];
  for (const [name, dp, side] of [["ic_launcher_foreground", 108, 56], ["ic_launcher_round", 48, 37]]) {
    const sizes = scales.map(scale => dp * scale);
    padded(side, dp === 48 ? `<circle cx="15.5" cy="12.5" r="18.5" fill="${paper}"/>` : "", sizes);
    densities.forEach((density, i) => {
      copyFileSync(raster(sizes[i]), join(native, "android", "mipmap-" + density, name + ".png"));
    });
  }

  const xcode = join(root, "src-tauri/gen/apple/Assets.xcassets/AppIcon.appiconset");
  const androidRes = join(root, "src-tauri/gen/android/app/src/main/res");
  if (existsSync(xcode) || existsSync(androidRes)) {
    execFileSync(process.execPath, [join(root, "scripts/sync-mobile-icons.mjs")], {
      cwd: root,
      stdio: "inherit",
    });
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
