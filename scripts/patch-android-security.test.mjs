import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const rootDir = fileURLToPath(new URL("../", import.meta.url));
const patchScript = join(rootDir, "scripts/patch-android-security.mjs");

function makeMockAndroidProject(packageName, manifestXml) {
  const base = mkdtempSync(join(tmpdir(), "pigeon-android-sec-"));
  const pkgRel = packageName.split(".").join("/");
  const javaDir = join(base, "app/src/main/java", pkgRel);
  mkdirSync(javaDir, { recursive: true });
  writeFileSync(
    join(base, "app/src/main/AndroidManifest.xml"),
    manifestXml ??
      `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application
        android:icon="@mipmap/ic_launcher"
        android:label="@string/app_name"
        android:allowBackup="true"
        android:theme="@style/Theme.App">
        <activity android:name=".MainActivity" android:exported="true" />
    </application>
</manifest>
`,
    "utf8",
  );
  writeFileSync(
    join(javaDir, "MainActivity.kt"),
    `package ${packageName}\n\nclass MainActivity : TauriActivity()\n`,
    "utf8",
  );
  return { base, javaDir };
}

for (const pkg of ["app.pigeon.desktop", "app.pigeon.desktop.test"]) {
  test(`patches manifest, backup rules, PigeonKeystoreBridge.kt, and R8 .pro rules idempotently for ${pkg}`, () => {
    const { base, javaDir } = makeMockAndroidProject(pkg);
    try {
      const out1 = execFileSync(process.execPath, [patchScript, "--android-dir", base], {
        cwd: rootDir,
        encoding: "utf8",
      });
      assert.match(out1, new RegExp(`package=${pkg.replaceAll(".", "\\.")}`));

      const manifest1 = readFileSync(join(base, "app/src/main/AndroidManifest.xml"), "utf8");
      const rules1 = readFileSync(
        join(base, "app/src/main/res/xml/pigeon_data_extraction_rules.xml"),
        "utf8",
      );
      const bridge1 = readFileSync(join(javaDir, "PigeonKeystoreBridge.kt"), "utf8");
      const proguard1 = readFileSync(join(base, "app/pigeon-keystore.pro"), "utf8");

      assert.match(manifest1, /android:allowBackup="false"/);
      assert.match(manifest1, /android:fullBackupContent="false"/);
      assert.match(
        manifest1,
        /android:dataExtractionRules="@xml\/pigeon_data_extraction_rules"/,
      );
      assert.doesNotMatch(manifest1, /android:allowBackup="true"/);

      for (const domain of ["root", "file", "database", "sharedpref"]) {
        assert.equal(
          (rules1.match(new RegExp(`<exclude domain="${domain}" path="\\."/>`, "g")) ?? []).length,
          2,
          `domain ${domain} must be excluded from both cloud-backup and device-transfer`,
        );
      }

      assert.match(bridge1, new RegExp(`^package ${pkg.replaceAll(".", "\\.")}$`, "m"));
      assert.match(
        bridge1,
        /fun wrapKey\(context: Context, alias: String, plaintext32: ByteArray\): ByteArray/,
      );
      assert.match(bridge1, /fun unwrapKey\(alias: String, blob: ByteArray\): ByteArray/);
      assert.match(bridge1, /fun deleteKey\(alias: String\): Boolean/);
      assert.match(bridge1, /cipher\.updateAAD\(buildAad\(alias, backendTag\)\)/);
      assert.match(bridge1, /cipher\.updateAAD\(buildAad\(alias, tag\)\)/);
      assert.match(bridge1, /km\?\.isDeviceSecure == true/);
      assert.match(bridge1, /setUnlockedDeviceRequired\(requireUnlocked\)/);
      assert.match(bridge1, /setIsStrongBoxBacked\(strongBox\)/);
      assert.match(bridge1, /StrongBoxUnavailableException/);

      // P0-2: verify exact R8 keep rules
      assert.match(
        proguard1,
        new RegExp(`-keep class ${pkg.replaceAll(".", "\\.")}\\.PigeonKeystoreBridge \\{`),
      );
      assert.match(
        proguard1,
        /public static byte\[\] wrapKey\(android\.content\.Context, java\.lang\.String, byte\[\]\);/,
      );
      assert.match(
        proguard1,
        /public static byte\[\] unwrapKey\(java\.lang\.String, byte\[\]\);/,
      );
      assert.match(proguard1, /public static boolean deleteKey\(java\.lang\.String\);/);

      // Second run must be byte-for-byte idempotent across all 4 artifacts
      execFileSync(process.execPath, [patchScript, "--android-dir", base], {
        cwd: rootDir,
        encoding: "utf8",
      });
      assert.equal(
        readFileSync(join(base, "app/src/main/AndroidManifest.xml"), "utf8"),
        manifest1,
      );
      assert.equal(
        readFileSync(join(base, "app/src/main/res/xml/pigeon_data_extraction_rules.xml"), "utf8"),
        rules1,
      );
      assert.equal(readFileSync(join(javaDir, "PigeonKeystoreBridge.kt"), "utf8"), bridge1);
      assert.equal(readFileSync(join(base, "app/pigeon-keystore.pro"), "utf8"), proguard1);
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });
}

test("P2-1: skips commented <application> tags and replaces single-quoted attributes without duplication", () => {
  const trickyManifest = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <!-- Example <application android:allowBackup="true" android:label="commented"> -->
    <application
        android:icon='@mipmap/ic_launcher'
        android:label="@string/app_name"
        android:allowBackup='true'
        android:fullBackupContent='@xml/old'
        android:dataExtractionRules='@xml/old_rules'
        android:theme="@style/Theme.App">
        <activity android:name=".MainActivity" android:exported="true" />
    </application>
</manifest>
`;
  const { base } = makeMockAndroidProject("app.pigeon.desktop", trickyManifest);
  try {
    execFileSync(process.execPath, [patchScript, "--android-dir", base], {
      cwd: rootDir,
      encoding: "utf8",
    });
    const out = readFileSync(join(base, "app/src/main/AndroidManifest.xml"), "utf8");
    // Comment must remain verbatim untouched
    assert.match(out, /<!-- Example <application android:allowBackup="true" android:label="commented"> -->/);
    // Real <application> tag must have exactly ONE occurrence of each attribute, all set to hardened values
    const realTag = out.slice(out.indexOf("-->") + 3);
    assert.equal((realTag.match(/android:allowBackup=/g) ?? []).length, 1);
    assert.equal((realTag.match(/android:fullBackupContent=/g) ?? []).length, 1);
    assert.equal((realTag.match(/android:dataExtractionRules=/g) ?? []).length, 1);
    assert.match(realTag, /android:allowBackup="false"/);
    assert.match(realTag, /android:fullBackupContent="false"/);
    assert.match(realTag, /android:dataExtractionRules="@xml\/pigeon_data_extraction_rules"/);
    assert.doesNotMatch(realTag, /android:allowBackup='true'/);
    // `$&` replacement safety check (no duplicate attribute or mangled text)
    assert.match(realTag, /android:icon='@mipmap\/ic_launcher'/);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("fails closed when target Android directory or manifest is missing", () => {
  const base = mkdtempSync(join(tmpdir(), "pigeon-android-sec-missing-"));
  try {
    assert.throws(() =>
      execFileSync(process.execPath, [patchScript, "--android-dir", join(base, "absent")], {
        cwd: rootDir,
        stdio: "pipe",
      }),
    );
    assert.throws(() =>
      execFileSync(process.execPath, [patchScript, "--android-dir", base], {
        cwd: rootDir,
        stdio: "pipe",
      }),
    );
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});
