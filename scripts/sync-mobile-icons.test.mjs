import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const rootDir = fileURLToPath(new URL("../", import.meta.url));
const syncScript = join(rootDir, "scripts/sync-mobile-icons.mjs");
const androidIconsDir = join(rootDir, "src-tauri/icons/android");
const iosIconsDir = join(rootDir, "src-tauri/icons/ios");

function sha256(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

test("syncs Android icons, removes stale Tauri vector templates, and matches SHA-256", () => {
  const resDir = mkdtempSync(join(tmpdir(), "pigeon-icon-sync-android-"));
  try {
    mkdirSync(join(resDir, "drawable"), { recursive: true });
    mkdirSync(join(resDir, "drawable-v24"), { recursive: true });
    mkdirSync(join(resDir, "mipmap-xxxhdpi"), { recursive: true });
    writeFileSync(join(resDir, "drawable/ic_launcher_background.xml"), "<vector/>");
    writeFileSync(join(resDir, "drawable-v24/ic_launcher_foreground.xml"), "<vector/>");
    writeFileSync(join(resDir, "mipmap-xxxhdpi/ic_launcher_foreground.png"), "stale-tauri-default");

    const out = execFileSync(process.execPath, [syncScript, "--android-res", resDir], {
      cwd: rootDir,
      encoding: "utf8",
    });

    assert.match(out, /Android 图标同步并校验通过/);
    assert.equal(existsSync(join(resDir, "drawable/ic_launcher_background.xml")), false);
    assert.equal(existsSync(join(resDir, "drawable-v24/ic_launcher_foreground.xml")), false);
    assert.equal(
      sha256(join(resDir, "mipmap-xxxhdpi/ic_launcher_foreground.png")),
      sha256(join(androidIconsDir, "mipmap-xxxhdpi/ic_launcher_foreground.png")),
    );
    assert.equal(
      sha256(join(resDir, "mipmap-anydpi-v26/ic_launcher.xml")),
      sha256(join(androidIconsDir, "mipmap-anydpi-v26/ic_launcher.xml")),
    );
    assert.match(readFileSync(join(resDir, "values/ic_launcher_background.xml"), "utf8"), /#faf9f5/i);
  } finally {
    rmSync(resDir, { recursive: true, force: true });
  }
});

test("syncs iOS AppIcon.appiconset and verifies every Contents.json filename", () => {
  const iconSetDir = mkdtempSync(join(tmpdir(), "pigeon-icon-sync-ios-"));
  try {
    writeFileSync(join(iconSetDir, "AppIcon-60x60@3x.png"), "stale-tauri-default");
    writeFileSync(
      join(iconSetDir, "Contents.json"),
      JSON.stringify({
        images: [
          { idiom: "iphone", size: "60x60", scale: "2x", filename: "AppIcon-60x60@2x.png" },
          { idiom: "iphone", size: "60x60", scale: "3x", filename: "AppIcon-60x60@3x.png" },
          { idiom: "ios-marketing", size: "1024x1024", scale: "1x", filename: "AppIcon-512@2x.png" },
        ],
        info: { version: 1, author: "xcode" },
      }),
    );

    const out = execFileSync(process.execPath, [syncScript, "--ios-appiconset", iconSetDir], {
      cwd: rootDir,
      encoding: "utf8",
    });

    assert.match(out, /iOS 图标同步并校验通过/);
    assert.equal(
      sha256(join(iconSetDir, "AppIcon-60x60@3x.png")),
      sha256(join(iosIconsDir, "AppIcon-60x60@3x.png")),
    );
    assert.equal(
      sha256(join(iconSetDir, "AppIcon-512@2x.png")),
      sha256(join(iosIconsDir, "AppIcon-512@2x.png")),
    );
  } finally {
    rmSync(iconSetDir, { recursive: true, force: true });
  }
});

test("fails closed when explicit Android or iOS target directory is missing", () => {
  const base = mkdtempSync(join(tmpdir(), "pigeon-icon-sync-missing-"));
  const missing = join(base, "does-not-exist");
  try {
    assert.throws(() =>
      execFileSync(process.execPath, [syncScript, "--android-res", missing], {
        cwd: rootDir,
        stdio: "pipe",
      }),
    );
    assert.throws(() =>
      execFileSync(process.execPath, [syncScript, "--ios-appiconset", missing], {
        cwd: rootDir,
        stdio: "pipe",
      }),
    );
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});
